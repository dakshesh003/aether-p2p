// @vitest-environment node
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { clearAllVaultData } from '../src/identity/storage.js';
import { generateLocalIdentity } from '../src/identity/identityManager.js';
import {
  generateEphemeralEcdh,
  createAuthenticatedKeyExchange,
  establishSecureSession
} from '../src/crypto/sessionCrypto.js';
import { createFileTransferManager } from '../src/crypto/fileTransfer.js';
import { uint8ToHex } from '../src/utils/encoding.js';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

async function createPairedSessions(aliceId, bobId) {
  const [aliceEcdh, bobEcdh] = await Promise.all([generateEphemeralEcdh(), generateEphemeralEcdh()]);
  const aliceNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const bobNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));

  const aliceKex = await createAuthenticatedKeyExchange({
    identity: aliceId,
    role: 'host',
    ecdhKeyPair: aliceEcdh,
    sessionNonce: aliceNonce
  });
  const bobKex = await createAuthenticatedKeyExchange({
    identity: bobId,
    role: 'joiner',
    ecdhKeyPair: bobEcdh,
    sessionNonce: bobNonce
  });

  const aliceSession = await establishSecureSession({
    localIdentity: aliceId,
    localRole: 'host',
    localEcdhKeyPair: aliceEcdh,
    localNonce: aliceNonce,
    remoteKex: bobKex
  });
  const bobSession = await establishSecureSession({
    localIdentity: bobId,
    localRole: 'joiner',
    localEcdhKeyPair: bobEcdh,
    localNonce: bobNonce,
    remoteKex: aliceKex
  });

  return { aliceSession, bobSession };
}

describe('Phase 10: Cryptographic Security, Anti-MITM, Replay Protection & File Integrity', () => {
  beforeEach(async () => {
    await clearAllVaultData();
  });

  it('establishes HKDF-derived directional keys with matching Safety Codes and prevents reflection & replay attacks', async () => {
    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();
    const { aliceSession, bobSession } = await createPairedSessions(aliceId, bobId);

    expect(aliceSession.safetyCode).toBe(bobSession.safetyCode);
    expect(aliceSession.fingerprint).toBe(bobSession.fingerprint);

    const env1 = await aliceSession.encryptMessage({ type: 'chat', content: 'Action over inertia.' });

    // Reflection attack: feeding Alice's ciphertext back to Alice must fail (directional keys + AAD)
    await expect(aliceSession.decryptMessage(env1)).rejects.toThrow();

    // Legitimate decryption by Bob succeeds
    const dec1 = await bobSession.decryptMessage(env1);
    expect(dec1.content).toBe('Action over inertia.');

    // Replay attack: re-delivering env1 to Bob must fail
    await expect(bobSession.decryptMessage(env1)).rejects.toThrow(/Replay/);
  });

  it('rejects replayed KEX handshakes with duplicate sessionNonce and epoch', async () => {
    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();
    const [aliceEcdh, bobEcdh] = await Promise.all([generateEphemeralEcdh(), generateEphemeralEcdh()]);
    const aliceNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    const bobNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));

    const bobKex = await createAuthenticatedKeyExchange({
      identity: bobId,
      role: 'joiner',
      ecdhKeyPair: bobEcdh,
      sessionNonce: bobNonce
    });

    await establishSecureSession({
      localIdentity: aliceId,
      localRole: 'host',
      localEcdhKeyPair: aliceEcdh,
      localNonce: aliceNonce,
      remoteKex: bobKex
    });

    // Replaying the exact same bobKex must be rejected
    await expect(establishSecureSession({
      localIdentity: aliceId,
      localRole: 'host',
      localEcdhKeyPair: aliceEcdh,
      localNonce: aliceNonce,
      remoteKex: bobKex
    })).rejects.toThrow(/Replayed|duplicate/i);
  });

  it('rejects MITM substitution of ephemeral ECDH keys lacking valid Ed25519 signature', async () => {
    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();
    const eveId = await generateLocalIdentity();
    const [aliceEcdh, eveEcdh] = await Promise.all([generateEphemeralEcdh(), generateEphemeralEcdh()]);

    const bobKex = await createAuthenticatedKeyExchange({
      identity: bobId,
      role: 'joiner',
      ecdhKeyPair: eveEcdh,
      sessionNonce: 'nonce-1'
    });
    // Attacker replaces ecdhPubB64 or publicKeyB64 without Bob's signature
    const tampered = { ...bobKex, publicKeyB64: eveId.publicKeyB64 };

    await expect(establishSecureSession({
      localIdentity: aliceId,
      localRole: 'host',
      localEcdhKeyPair: aliceEcdh,
      localNonce: 'nonce-0',
      remoteKex: tampered
    })).rejects.toThrow(/authentication|MITM/i);
  });

  it('supports forward-secret epoch rekeying and invalidates old epoch ciphertexts', async () => {
    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();
    const { aliceSession, bobSession } = await createPairedSessions(aliceId, bobId);

    const oldEnv = await aliceSession.encryptMessage({ type: 'chat', content: 'epoch1' });

    // Rekey to Epoch 2
    const [aliceEcdh2, bobEcdh2] = await Promise.all([generateEphemeralEcdh(), generateEphemeralEcdh()]);
    const kexA2 = await createAuthenticatedKeyExchange({ identity: aliceId, role: 'host', ecdhKeyPair: aliceEcdh2, sessionNonce: 'n2a', epoch: 2 });
    const kexB2 = await createAuthenticatedKeyExchange({ identity: bobId, role: 'joiner', ecdhKeyPair: bobEcdh2, sessionNonce: 'n2b', epoch: 2 });

    await aliceSession.rekeyEpoch({ newLocalEcdhKeyPair: aliceEcdh2, newLocalNonce: 'n2a', newRemoteKex: kexB2 });
    await bobSession.rekeyEpoch({ newLocalEcdhKeyPair: bobEcdh2, newLocalNonce: 'n2b', newRemoteKex: kexA2 });

    // Epoch 1 ciphertext cannot be replayed into Epoch 2
    await expect(bobSession.decryptMessage(oldEnv)).rejects.toThrow(/epoch/i);

    const newEnv = await aliceSession.encryptMessage({ type: 'chat', content: 'epoch2' });
    expect((await bobSession.decryptMessage(newEnv)).content).toBe('epoch2');
  });

  it('recovers interrupted multi-chunk file transfers without corruption and detects tampered chunks', async () => {
    const sender = createFileTransferManager({ chunkSize: 1024 });
    const receiver = createFileTransferManager({ chunkSize: 1024 });

    const payload = new Uint8Array(3500);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 7) & 0xff;

    const meta = await sender.prepareOutgoingFile(payload, { fileId: 'f-01', name: 'blueprint.bin' });
    receiver.registerIncomingMeta(meta);

    // Deliver chunks 0, 1, 3 (drop chunk 2 to simulate network interruption)
    await receiver.receiveIncomingChunk(await sender.getOutgoingChunkPacket('f-01', 0));
    await receiver.receiveIncomingChunk(await sender.getOutgoingChunkPacket('f-01', 1));
    await receiver.receiveIncomingChunk(await sender.getOutgoingChunkPacket('f-01', 3));

    const missing = receiver.getMissingChunkIndices('f-01');
    expect(missing).toEqual([2]);

    // Corrupted chunk 2 is rejected
    const chunk2 = await sender.getOutgoingChunkPacket('f-01', 2);
    const corrupted = { ...chunk2, dataB64: 'AAAA' };
    await expect(receiver.receiveIncomingChunk(corrupted)).rejects.toThrow(/mismatch/i);

    // Re-send valid chunk 2 -> transfer completes and passes whole-file SHA-256 verification
    const finalRes = await receiver.receiveIncomingChunk(chunk2);
    expect(finalRes.done).toBe(true);
    expect(finalRes.verified).toBe(true);
    expect(Buffer.compare(Buffer.from(finalRes.bytes), Buffer.from(payload))).toBe(0);
  });
});
