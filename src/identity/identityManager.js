// Decentralized Cryptographic Identity Manager
// Uses Ed25519 (@libp2p/crypto) strictly for identity signing & PeerId derivation,
// separated from ephemeral session ECDH keys and PBKDF2+AES-GCM storage wrapping keys.

import {
  generateKeyPair,
  generateKeyPairFromSeed,
  privateKeyFromProtobuf,
  privateKeyToProtobuf,
  publicKeyFromProtobuf,
  publicKeyToProtobuf
} from '@libp2p/crypto/keys';
import { peerIdFromPrivateKey, peerIdFromPublicKey } from '@libp2p/peer-id';
import {
  uint8ToBase64,
  base64ToUint8,
  uint8ToHex,
  hexToUint8,
  formatFingerprint,
  sha256,
  canonicalJson
} from '../utils/encoding.js';
import { putRecord, getRecord, getAllRecords, deleteRecord } from './storage.js';

const DOMAIN_SIG_PREFIX = 'aether-v2-sig:';
const PBKDF2_ITERATIONS = 210000;
const ACTIVE_IDENTITY_SETTING = 'activeIdentityPeerId';

async function deriveStorageAesKey(passphrase, saltBytes) {
  if (!passphrase || passphrase.length < 8) {
    throw new Error('Passphrase must be at least 8 characters.');
  }
  const baseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return globalThis.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256'
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function buildIdentityObject(privateKey, { seq = 1, createdAt = new Date().toISOString(), rotatedFrom = null } = {}) {
  const peerId = peerIdFromPrivateKey(privateKey).toString();
  const pubProto = publicKeyToProtobuf(privateKey.publicKey);
  const fpDigest = await sha256(pubProto);
  return {
    peerId,
    publicKeyB64: uint8ToBase64(pubProto),
    fingerprint: formatFingerprint(fpDigest),
    privateKey,
    seq,
    createdAt,
    rotatedFrom
  };
}

export async function generateLocalIdentity(options = {}) {
  const privateKey = await generateKeyPair('Ed25519');
  return buildIdentityObject(privateKey, options);
}

export async function identityFromSeedHex(seedHex) {
  const seed = hexToUint8(seedHex);
  if (seed.length !== 32) {
    throw new Error('Recovery seed must be exactly 32 bytes (64 hex chars).');
  }
  const privateKey = await generateKeyPairFromSeed('Ed25519', seed);
  return buildIdentityObject(privateKey);
}

export function exportRecoverySeedHex(identity) {
  // Ed25519 raw key in @libp2p/crypto is 64 bytes: 32-byte seed || 32-byte public key
  const raw = identity.privateKey.raw;
  return uint8ToHex(raw.subarray(0, 32));
}

export async function signWithIdentity(identity, payload) {
  const rawBytes = payload instanceof Uint8Array
    ? payload
    : new TextEncoder().encode(typeof payload === 'string' ? payload : canonicalJson(payload));
  const prefix = new TextEncoder().encode(DOMAIN_SIG_PREFIX);
  const message = new Uint8Array(prefix.length + rawBytes.length);
  message.set(prefix, 0);
  message.set(rawBytes, prefix.length);
  const sigBytes = await identity.privateKey.sign(message);
  return uint8ToBase64(sigBytes);
}

export async function verifyPeerSignature(publicKeyB64, expectedPeerId, payload, signatureB64) {
  try {
    const pubProto = base64ToUint8(publicKeyB64);
    const publicKey = publicKeyFromProtobuf(pubProto);
    const derivedPeerId = peerIdFromPublicKey(publicKey).toString();
    if (derivedPeerId !== expectedPeerId) {
      return false;
    }
    const rawBytes = payload instanceof Uint8Array
      ? payload
      : new TextEncoder().encode(typeof payload === 'string' ? payload : canonicalJson(payload));
    const prefix = new TextEncoder().encode(DOMAIN_SIG_PREFIX);
    const message = new Uint8Array(prefix.length + rawBytes.length);
    message.set(prefix, 0);
    message.set(rawBytes, prefix.length);
    const sigBytes = base64ToUint8(signatureB64);
    return await publicKey.verify(message, sigBytes);
  } catch {
    return false;
  }
}

export async function exportEncryptedIdentity(identity, passphrase) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await deriveStorageAesKey(passphrase, salt);

  const secretPayload = JSON.stringify({
    privateKeyB64: uint8ToBase64(privateKeyToProtobuf(identity.privateKey)),
    seq: identity.seq,
    createdAt: identity.createdAt,
    rotatedFrom: identity.rotatedFrom || null
  });

  const aad = new TextEncoder().encode(`aether-id-v2:${identity.peerId}`);
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    new TextEncoder().encode(secretPayload)
  );

  return {
    format: 'aether-identity-bundle',
    version: 2,
    algorithm: 'Ed25519',
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: PBKDF2_ITERATIONS, saltB64: uint8ToBase64(salt) },
    cipher: { name: 'AES-GCM', ivB64: uint8ToBase64(iv) },
    peerId: identity.peerId,
    publicKeyB64: identity.publicKeyB64,
    fingerprint: identity.fingerprint,
    ciphertextB64: uint8ToBase64(new Uint8Array(ciphertext))
  };
}

export async function importEncryptedIdentity(bundle, passphrase) {
  if (!bundle || bundle.format !== 'aether-identity-bundle' || bundle.version !== 2) {
    throw new Error('Unsupported or corrupted identity bundle format.');
  }
  const salt = base64ToUint8(bundle.kdf.saltB64);
  const iv = base64ToUint8(bundle.cipher.ivB64);
  const aesKey = await deriveStorageAesKey(passphrase, salt);
  const aad = new TextEncoder().encode(`aether-id-v2:${bundle.peerId}`);

  const plainBuffer = await globalThis.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad },
    aesKey,
    base64ToUint8(bundle.ciphertextB64)
  );

  const secret = JSON.parse(new TextDecoder().decode(plainBuffer));
  const privateKey = privateKeyFromProtobuf(base64ToUint8(secret.privateKeyB64));
  const identity = await buildIdentityObject(privateKey, {
    seq: secret.seq || 1,
    createdAt: secret.createdAt,
    rotatedFrom: secret.rotatedFrom || null
  });

  if (identity.peerId !== bundle.peerId) {
    throw new Error('Identity integrity check failed: PeerId mismatch.');
  }
  return identity;
}

export async function persistLocalIdentity(identity, passphrase = null) {
  const record = {
    peerId: identity.peerId,
    publicKeyB64: identity.publicKeyB64,
    fingerprint: identity.fingerprint,
    seq: identity.seq,
    createdAt: identity.createdAt,
    rotatedFrom: identity.rotatedFrom || null,
    encrypted: Boolean(passphrase)
  };
  if (passphrase) {
    record.bundle = await exportEncryptedIdentity(identity, passphrase);
  } else {
    // Device-local persistence when user has not configured a vault passphrase
    record.privateKeyB64 = uint8ToBase64(privateKeyToProtobuf(identity.privateKey));
  }
  await putRecord('identities', record);
  await putRecord('settings', { key: ACTIVE_IDENTITY_SETTING, value: identity.peerId });
  return record;
}

export async function loadActiveLocalIdentity(passphrase = null) {
  const activeSetting = await getRecord('settings', ACTIVE_IDENTITY_SETTING);
  const all = await getAllRecords('identities');
  const record = activeSetting
    ? all.find((r) => r.peerId === activeSetting.value) || all[0]
    : all[0];

  if (!record) return null;
  if (record.encrypted) {
    if (!passphrase) {
      return { locked: true, peerId: record.peerId, fingerprint: record.fingerprint, publicKeyB64: record.publicKeyB64 };
    }
    return importEncryptedIdentity(record.bundle, passphrase);
  }

  const privateKey = privateKeyFromProtobuf(base64ToUint8(record.privateKeyB64));
  return buildIdentityObject(privateKey, {
    seq: record.seq,
    createdAt: record.createdAt,
    rotatedFrom: record.rotatedFrom
  });
}

export async function loadOrCreateLocalIdentity() {
  const loaded = await loadActiveLocalIdentity();
  if (loaded) return loaded;
  const fresh = await generateLocalIdentity();
  await persistLocalIdentity(fresh);
  return fresh;
}

export async function rotateIdentityKey(currentIdentity, passphrase = null) {
  const nextIdentity = await generateLocalIdentity({
    seq: (currentIdentity.seq || 1) + 1,
    rotatedFrom: currentIdentity.peerId
  });

  const certBody = {
    type: 'aether-key-rotation',
    version: 2,
    prevPeerId: currentIdentity.peerId,
    prevPublicKeyB64: currentIdentity.publicKeyB64,
    newPeerId: nextIdentity.peerId,
    newPublicKeyB64: nextIdentity.publicKeyB64,
    seq: nextIdentity.seq,
    timestamp: new Date().toISOString()
  };

  const prevSigB64 = await signWithIdentity(currentIdentity, certBody);
  const newSigB64 = await signWithIdentity(nextIdentity, certBody);

  await persistLocalIdentity(nextIdentity, passphrase);

  return {
    identity: nextIdentity,
    certificate: {
      ...certBody,
      prevSigB64,
      newSigB64
    }
  };
}

export async function verifyKeyRotationCertificate(cert) {
  if (!cert || cert.type !== 'aether-key-rotation' || cert.version !== 2) return false;
  const body = {
    type: cert.type,
    version: cert.version,
    prevPeerId: cert.prevPeerId,
    prevPublicKeyB64: cert.prevPublicKeyB64,
    newPeerId: cert.newPeerId,
    newPublicKeyB64: cert.newPublicKeyB64,
    seq: cert.seq,
    timestamp: cert.timestamp
  };
  const validOld = await verifyPeerSignature(cert.prevPublicKeyB64, cert.prevPeerId, body, cert.prevSigB64);
  const validNew = await verifyPeerSignature(cert.newPublicKeyB64, cert.newPeerId, body, cert.newSigB64);
  return validOld && validNew;
}

export async function recordOrVerifyContact(peerId, publicKeyB64, { markVerified = null, alias = null } = {}) {
  const pubProto = base64ToUint8(publicKeyB64);
  const pubKey = publicKeyFromProtobuf(pubProto);
  if (peerIdFromPublicKey(pubKey).toString() !== peerId) {
    throw new Error('PeerId does not match supplied public key.');
  }
  const fp = formatFingerprint(await sha256(pubProto));
  const existing = await getRecord('contacts', peerId);

  if (existing && existing.publicKeyB64 !== publicKeyB64) {
    throw new Error(`Key mismatch for ${peerId}: possible impersonation or unverified key change.`);
  }

  const now = new Date().toISOString();
  const updated = {
    peerId,
    publicKeyB64,
    fingerprint: fp,
    alias: alias ?? existing?.alias ?? null,
    trustState: markVerified === true
      ? 'verified'
      : markVerified === false
        ? 'tofu'
        : existing?.trustState || 'tofu',
    firstSeenAt: existing?.firstSeenAt || now,
    lastSeenAt: now
  };
  await putRecord('contacts', updated);
  return updated;
}

export async function applyKeyRotationToContact(cert) {
  const valid = await verifyKeyRotationCertificate(cert);
  if (!valid) {
    throw new Error('Invalid key rotation certificate signatures.');
  }
  const prevContact = await getRecord('contacts', cert.prevPeerId);
  if (!prevContact) {
    throw new Error(`Unknown previous peer ${cert.prevPeerId}.`);
  }
  if (prevContact.publicKeyB64 !== cert.prevPublicKeyB64) {
    throw new Error('Rotation certificate previous public key does not match trusted contact.');
  }

  const pubProto = base64ToUint8(cert.newPublicKeyB64);
  const fp = formatFingerprint(await sha256(pubProto));
  const nextContact = {
    peerId: cert.newPeerId,
    publicKeyB64: cert.newPublicKeyB64,
    fingerprint: fp,
    alias: prevContact.alias,
    trustState: prevContact.trustState,
    firstSeenAt: prevContact.firstSeenAt,
    lastSeenAt: new Date().toISOString(),
    rotatedFrom: cert.prevPeerId
  };
  await deleteRecord('contacts', cert.prevPeerId);
  await putRecord('contacts', nextContact);
  return nextContact;
}
