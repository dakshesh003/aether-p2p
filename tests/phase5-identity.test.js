// @vitest-environment node
import 'fake-indexeddb/auto';
import { describe, it, expect, beforeEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { clearAllVaultData } from '../src/identity/storage.js';
import {
  generateLocalIdentity,
  identityFromSeedHex,
  exportRecoverySeedHex,
  signWithIdentity,
  verifyPeerSignature,
  exportEncryptedIdentity,
  importEncryptedIdentity,
  persistLocalIdentity,
  loadActiveLocalIdentity,
  loadOrCreateLocalIdentity,
  rotateIdentityKey,
  verifyKeyRotationCertificate,
  recordOrVerifyContact,
  applyKeyRotationToContact
} from '../src/identity/identityManager.js';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

describe('Phase 5: Decentralized Cryptographic Identity', () => {
  beforeEach(async () => {
    await clearAllVaultData();
  });

  it('generates local Ed25519 identity and derives deterministic libp2p PeerId & fingerprint', async () => {
    const id = await generateLocalIdentity();
    expect(id.peerId).toMatch(/^12D3KooW/);
    expect(id.fingerprint.split(':').length).toBe(32);

    const seedHex = exportRecoverySeedHex(id);
    expect(seedHex.length).toBe(64);
    const restored = await identityFromSeedHex(seedHex);
    expect(restored.peerId).toBe(id.peerId);
    expect(restored.fingerprint).toBe(id.fingerprint);
  });

  it('authenticates payloads and rejects forged PeerIds or tampered messages', async () => {
    const alice = await generateLocalIdentity();
    const eve = await generateLocalIdentity();
    const msg = { action: 'handshake', nonce: 'abc123' };
    const sig = await signWithIdentity(alice, msg);

    expect(await verifyPeerSignature(alice.publicKeyB64, alice.peerId, msg, sig)).toBe(true);
    expect(await verifyPeerSignature(alice.publicKeyB64, eve.peerId, msg, sig)).toBe(false);
    expect(await verifyPeerSignature(alice.publicKeyB64, alice.peerId, { action: 'handshake', nonce: 'tampered' }, sig)).toBe(false);
  });

  it('exports passphrase-encrypted identity bundle and rejects wrong passphrases', async () => {
    const id = await generateLocalIdentity();
    const bundle = await exportEncryptedIdentity(id, 'correct-horse-battery-staple');
    expect(bundle.format).toBe('aether-identity-bundle');
    expect(JSON.stringify(bundle)).not.toContain(exportRecoverySeedHex(id));

    await expect(importEncryptedIdentity(bundle, 'wrong-passphrase')).rejects.toThrow();
    const restored = await importEncryptedIdentity(bundle, 'correct-horse-battery-staple');
    expect(restored.peerId).toBe(id.peerId);
    expect(restored.publicKeyB64).toBe(id.publicKeyB64);
  });

  it('persists identity across restarts and locks cleanly when passphrase-protected', async () => {
    const first = await loadOrCreateLocalIdentity();
    const second = await loadOrCreateLocalIdentity();
    expect(second.peerId).toBe(first.peerId);

    // Enable passphrase lock
    await persistLocalIdentity(first, 'sovereign-pass-2026');
    const locked = await loadActiveLocalIdentity();
    expect(locked.locked).toBe(true);
    expect(locked.peerId).toBe(first.peerId);

    const unlocked = await loadActiveLocalIdentity('sovereign-pass-2026');
    expect(unlocked.peerId).toBe(first.peerId);
  });

  it('supports dual-signed key rotation and blocks unauthenticated key substitution', async () => {
    const aliceV1 = await generateLocalIdentity();
    const eve = await generateLocalIdentity();

    await recordOrVerifyContact(aliceV1.peerId, aliceV1.publicKeyB64, { markVerified: true, alias: 'Alice' });

    // Attacker tries to substitute public key under Alice's PeerId
    await expect(recordOrVerifyContact(aliceV1.peerId, eve.publicKeyB64)).rejects.toThrow();

    // Legitimate rotation
    const { identity: aliceV2, certificate } = await rotateIdentityKey(aliceV1);
    expect(aliceV2.peerId).not.toBe(aliceV1.peerId);
    expect(await verifyKeyRotationCertificate(certificate)).toBe(true);

    const updatedContact = await applyKeyRotationToContact(certificate);
    expect(updatedContact.peerId).toBe(aliceV2.peerId);
    expect(updatedContact.trustState).toBe('verified');
    expect(updatedContact.alias).toBe('Alice');

    // Forged rotation certificate fails verification
    const forged = { ...certificate, newPeerId: eve.peerId, newPublicKeyB64: eve.publicKeyB64 };
    expect(await verifyKeyRotationCertificate(forged)).toBe(false);
  });
});
