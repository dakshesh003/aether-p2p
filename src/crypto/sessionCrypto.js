// Authenticated ECDH + HKDF-SHA256 + Directional AES-GCM-256 Session Cryptography
// Provides:
// - Ed25519-authenticated ephemeral ECDH (P-256) handshake (anti-MITM)
// - HKDF-SHA256 directional key derivation (txKey != rxKey, anti-reflection)
// - Deterministic monotonic counter IV + AAD binding + sliding-window replay protection
// - Forward-secret epoch rekeying

import { signWithIdentity, verifyPeerSignature, recordOrVerifyContact } from '../identity/identityManager.js';
import { uint8ToBase64, base64ToUint8, sha256, formatFingerprint, createNonceReplayCache } from '../utils/encoding.js';

const REPLAY_WINDOW_SIZE = 128;
const seenKexNonces = createNonceReplayCache(5 * 60 * 1000, 1024);

export async function generateEphemeralEcdh() {
  return globalThis.crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
}

export async function createAuthenticatedKeyExchange({ identity, role, ecdhKeyPair, sessionNonce, epoch = 1 }) {
  const rawPub = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', ecdhKeyPair.publicKey));
  const unsigned = {
    type: 'aether-kex-v2',
    role,
    peerId: identity.peerId,
    publicKeyB64: identity.publicKeyB64,
    ecdhPubB64: uint8ToBase64(rawPub),
    sessionNonce,
    epoch,
    timestamp: Date.now()
  };
  const sigB64 = await signWithIdentity(identity, unsigned);
  return { ...unsigned, sigB64 };
}

function buildIv(epoch, seq) {
  const iv = new Uint8Array(12);
  const view = new DataView(iv.buffer);
  view.setUint32(0, epoch >>> 0, false);
  view.setBigUint64(4, BigInt(seq), false);
  return iv;
}

function buildAad(senderPeerId, epoch, seq, msgType) {
  return new TextEncoder().encode(`aether-v2:${senderPeerId}:${epoch}:${seq}:${msgType}`);
}

export async function establishSecureSession({
  localIdentity,
  localRole,
  localEcdhKeyPair,
  localNonce,
  remoteKex,
  enforceTrustStore = true,
  epoch = 1
}) {
  if (!remoteKex || remoteKex.type !== 'aether-kex-v2' || !remoteKex.sigB64) {
    throw new Error('Malformed key-exchange payload.');
  }
  if (remoteKex.role === localRole) {
    throw new Error(`Role collision: both peers claimed "${localRole}".`);
  }
  const age = Math.abs(Date.now() - Number(remoteKex.timestamp || 0));
  if (!Number.isFinite(age) || age > 5 * 60 * 1000) {
    throw new Error('Stale key-exchange timestamp.');
  }

  const { sigB64, ...unsigned } = remoteKex;
  const sigValid = await verifyPeerSignature(remoteKex.publicKeyB64, remoteKex.peerId, unsigned, sigB64);
  if (!sigValid) {
    throw new Error('Peer key-exchange signature failed Ed25519 authentication (possible MITM).');
  }
  if (!remoteKex.sessionNonce || !seenKexNonces.consume(`${remoteKex.peerId}:${remoteKex.epoch}:${remoteKex.sessionNonce}`)) {
    throw new Error('Replayed or duplicate key-exchange nonce rejected.');
  }

  let contactRecord = null;
  if (enforceTrustStore) {
    contactRecord = await recordOrVerifyContact(remoteKex.peerId, remoteKex.publicKeyB64);
  }

  const peerEcdhPub = await globalThis.crypto.subtle.importKey(
    'raw',
    base64ToUint8(remoteKex.ecdhPubB64),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerEcdhPub },
    localEcdhKeyPair.privateKey,
    256
  );

  const hkdfBaseKey = await globalThis.crypto.subtle.importKey(
    'raw',
    sharedBits,
    'HKDF',
    false,
    ['deriveKey', 'deriveBits']
  );

  const sortedIds = [localIdentity.peerId, remoteKex.peerId].sort().join('|');
  const hostNonce = localRole === 'host' ? localNonce : remoteKex.sessionNonce;
  const joinerNonce = localRole === 'joiner' ? localNonce : remoteKex.sessionNonce;
  const salt = await sha256(`${sortedIds}:${hostNonce}:${joinerNonce}:${epoch}`);

  const h2jKey = await globalThis.crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(`aether-v2-h2j-${epoch}`) },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const j2hKey = await globalThis.crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(`aether-v2-j2h-${epoch}`) },
    hkdfBaseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const sasBits = await globalThis.crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(`aether-v2-sas-${epoch}`) },
    hkdfBaseKey,
    256
  );

  const sasView = new DataView(sasBits);
  const codeNum = (sasView.getUint32(0, false) >>> 0) % 1000000;
  const safetyCode = String(codeNum).padStart(6, '0').replace(/(\d{3})(\d{3})/, '$1-$2');
  const fingerprint = formatFingerprint(sasBits);

  const txKey = localRole === 'host' ? h2jKey : j2hKey;
  const rxKey = localRole === 'host' ? j2hKey : h2jKey;

  let currentEpoch = epoch;
  let currentTxKey = txKey;
  let currentRxKey = rxKey;
  let txSeq = 0;
  let rxHighestSeq = -1;
  const seenInWindow = new Set();

  function isReplayOrOutOfOrder(seq) {
    if (!Number.isInteger(seq) || seq < 0) return true;
    if (seq > rxHighestSeq) return false;
    if (rxHighestSeq - seq >= REPLAY_WINDOW_SIZE) return true;
    return seenInWindow.has(seq);
  }

  function recordRxSeq(seq) {
    if (seq > rxHighestSeq) {
      rxHighestSeq = seq;
      for (const s of seenInWindow) {
        if (rxHighestSeq - s >= REPLAY_WINDOW_SIZE) seenInWindow.delete(s);
      }
    }
    seenInWindow.add(seq);
  }

  async function encryptMessage(payloadObj) {
    const seq = txSeq++;
    const msgType = String(payloadObj?.type || 'data');
    const iv = buildIv(currentEpoch, seq);
    const aad = buildAad(localIdentity.peerId, currentEpoch, seq, msgType);
    const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));

    const ciphertext = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      currentTxKey,
      plaintext
    );

    return {
      v: 2,
      epoch: currentEpoch,
      seq,
      msgType,
      ciphertextB64: uint8ToBase64(new Uint8Array(ciphertext))
    };
  }

  async function decryptMessage(envelope) {
    if (!envelope || envelope.v !== 2 || envelope.epoch !== currentEpoch) {
      throw new Error(`Invalid or mismatched session epoch (expected ${currentEpoch}, got ${envelope?.epoch}).`);
    }
    if (isReplayOrOutOfOrder(envelope.seq)) {
      throw new Error(`Replay or out-of-window packet detected (seq=${envelope.seq}).`);
    }

    const iv = buildIv(envelope.epoch, envelope.seq);
    const aad = buildAad(remoteKex.peerId, envelope.epoch, envelope.seq, envelope.msgType);
    const plainBuffer = await globalThis.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: aad },
      currentRxKey,
      base64ToUint8(envelope.ciphertextB64)
    );

    recordRxSeq(envelope.seq);
    const decoded = JSON.parse(new TextDecoder().decode(plainBuffer));
    if (String(decoded?.type || 'data') !== envelope.msgType) {
      throw new Error('Envelope msgType does not match decrypted payload type.');
    }
    return decoded;
  }

  async function rekeyEpoch({ newLocalEcdhKeyPair, newLocalNonce, newRemoteKex }) {
    const nextEpoch = currentEpoch + 1;
    const next = await establishSecureSession({
      localIdentity,
      localRole,
      localEcdhKeyPair: newLocalEcdhKeyPair,
      localNonce: newLocalNonce,
      remoteKex: newRemoteKex,
      enforceTrustStore,
      epoch: nextEpoch
    });
    currentEpoch = next.epoch;
    currentTxKey = next._keys.txKey;
    currentRxKey = next._keys.rxKey;
    txSeq = 0;
    rxHighestSeq = -1;
    seenInWindow.clear();
    return { epoch: currentEpoch, safetyCode: next.safetyCode };
  }

  return {
    epoch: currentEpoch,
    remotePeerId: remoteKex.peerId,
    remotePublicKeyB64: remoteKex.publicKeyB64,
    contactTrustState: contactRecord?.trustState || 'unverified',
    safetyCode,
    fingerprint,
    encryptMessage,
    decryptMessage,
    rekeyEpoch,
    _keys: { txKey: currentTxKey, rxKey: currentRxKey }
  };
}
