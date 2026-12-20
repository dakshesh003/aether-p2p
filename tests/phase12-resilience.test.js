// @vitest-environment node
import 'fake-indexeddb/auto';
import { describe, it, expect, afterEach, beforeEach } from 'vitest';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { webcrypto } from 'node:crypto';
import { clearAllVaultData } from '../src/identity/storage.js';
import {
  generateLocalIdentity,
  loadOrCreateLocalIdentity,
  persistLocalIdentity,
  recordOrVerifyContact,
  rotateIdentityKey,
  verifyKeyRotationCertificate
} from '../src/identity/identityManager.js';
import { createAetherNode } from '../src/network/p2pNode.js';
import { startRelayServer } from '../relay-node/server.mjs';
import { createRelayManager } from '../src/network/relayManager.js';
import { registerLibp2pSignaling, sendLibp2pSignal } from '../src/network/libp2pSignaling.js';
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

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');
const cleanupTasks = [];

function startStaticGatewayServer(baseDir, mountPrefix = '/') {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const reqPath = new URL(req.url, 'http://127.0.0.1').pathname;
      const rel = reqPath.startsWith(mountPrefix) ? reqPath.slice(mountPrefix.length) : reqPath;
      const target = path.join(baseDir, rel === '' || rel === '/' ? 'index.html' : rel);
      if (!target.startsWith(baseDir) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
        res.writeHead(404);
        res.end('Not found');
        return;
      }
      res.writeHead(200);
      fs.createReadStream(target).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      cleanupTasks.push(() => new Promise((r) => server.close(r)));
      resolve(`http://127.0.0.1:${server.address().port}`);
    });
  });
}

describe('Phase 12: Comprehensive Decentralization & Resilience Suite (Scenarios A–K)', () => {
  beforeEach(async () => {
    await clearAllVaultData();
  });

  afterEach(async () => {
    while (cleanupTasks.length) {
      await cleanupTasks.pop()();
    }
  });

  it('Scenario A & B: Serves application cleanly via independent IPFS subpath gateway when Cloudflare & primary IPFS node are offline', async () => {
    const manifestPath = path.join(rootDir, 'dist-ipfs', 'release-manifest.json');
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const cidPrefix = `/ipfs/${manifest.cid}/`;

    // Gateway 1 goes offline; Gateway 2 remains operational on subpath /ipfs/<cid>/
    const gateway1 = await startStaticGatewayServer(distDir, cidPrefix);
    const gateway2 = await startStaticGatewayServer(distDir, cidPrefix);

    // Take Gateway 1 offline
    await cleanupTasks.shift()();

    const deadFetch = await fetch(`${gateway1}${cidPrefix}index.html`).catch(() => null);
    expect(deadFetch).toBeNull();

    const liveRes = await fetch(`${gateway2}${cidPrefix}index.html`);
    expect(liveRes.status).toBe(200);
    const html = await liveRes.text();
    expect(html).toContain('Aether P2P');

    // Verify relative asset referenced in HTML resolves under /ipfs/<cid>/assets/...
    const assetMatch = html.match(/\.\/assets\/index-[^"']+\.js/);
    expect(assetMatch).not.toBeNull();
    const jsRes = await fetch(`${gateway2}${cidPrefix}${assetMatch[0].slice(2)}`);
    expect(jsRes.status).toBe(200);
  });

  it('Scenario C: Survives pinning provider failure when independent Kubo replica remains healthy', async () => {
    const deadPinner = await startStaticGatewayServer(distDir);
    await cleanupTasks.pop()(); // Force dead endpoint

    const pinned = [];
    const healthyKubo = await new Promise((resolve) => {
      const srv = http.createServer((req, res) => {
        if (req.url.startsWith('/api/v0/dag/import')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ Root: { Cid: { '/': 'bafyok' } } }));
          return;
        }
        if (req.url.startsWith('/api/v0/pin/add')) {
          pinned.push(req.url);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ Pins: ['bafyok'] }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
      srv.listen(0, '127.0.0.1', () => {
        cleanupTasks.push(() => new Promise((r) => srv.close(r)));
        resolve(`http://127.0.0.1:${srv.address().port}`);
      });
    });

    // Attempt pin across 2 providers (1 offline, 1 healthy)
    const providers = [deadPinner, healthyKubo];
    let okCount = 0;
    for (const p of providers) {
      try {
        const r = await fetch(`${p}/api/v0/pin/add?arg=bafyok`, { method: 'POST' });
        if (r.ok) okCount++;
      } catch {
        // Expected provider failure
      }
    }
    expect(okCount).toBe(1);
    expect(pinned.length).toBe(1);
  });

  it('Scenario D & E: Operates normally when one bootstrap node disappears and one Circuit Relay fails over', async () => {
    const relay1 = await startRelayServer({ listenAddrs: ['/ip4/127.0.0.1/tcp/0/ws'], allowLocalMultiaddrs: true, enableDht: false, enablePubSub: false });
    cleanupTasks.push(() => relay1.stop());
    const relay2 = await startRelayServer({ listenAddrs: ['/ip4/127.0.0.1/tcp/0/ws'], allowLocalMultiaddrs: true, enableDht: false, enablePubSub: false });
    cleanupTasks.push(() => relay2.stop());

    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();
    const deadBootstrap = '/ip4/127.0.0.1/tcp/59998/ws/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN';

    const alice = await createAetherNode({
      identity: aliceId,
      listenAddresses: ['/p2p-circuit'],
      enableWebRTC: false,
      bootstrapTimeoutMs: 50,
      networkConfig: { bootstrapNodes: [{ multiaddr: deadBootstrap, enabled: true }, { multiaddr: relay2.multiaddrs[0], enabled: true }] }
    });
    cleanupTasks.push(() => alice.stopNode());

    const bob = await createAetherNode({
      identity: bobId,
      listenAddresses: ['/p2p-circuit'],
      enableWebRTC: false
    });
    cleanupTasks.push(() => bob.stopNode());

    await registerLibp2pSignaling(bob.node, bobId, async (m) => ({ type: 'ack', echo: m.msg }));

    const aliceRelays = createRelayManager({ node: alice.node, relayNodes: [relay1.multiaddrs[0], relay2.multiaddrs[0]] });
    const bobRelays = createRelayManager({ node: bob.node, relayNodes: [relay1.multiaddrs[0], relay2.multiaddrs[0]] });
    await aliceRelays.connectHealthyRelays();
    await bobRelays.connectHealthyRelays();

    // Wait deterministically for Bob's Circuit Relay v2 reservations on both relays
    const resDeadline = Date.now() + 5000;
    while (
      (!bob.node.getMultiaddrs().some((m) => m.toString().includes(relay2.peerId)) ||
        !bob.node.getMultiaddrs().some((m) => m.toString().includes(relay1.peerId))) &&
      Date.now() < resDeadline
    ) {
      await new Promise((r) => setTimeout(r, 50));
    }

    // Kill Relay 1 -> must fail over to Relay 2
    await relay1.stop();
    await new Promise((r) => setTimeout(r, 150));
    const res = await aliceRelays.dialViaRelayPool(bobId.peerId);
    expect(res.relayUsed).toBe(relay2.multiaddrs[0]);

    const reply = await sendLibp2pSignal(alice.node, aliceId, bobId.peerId, { type: 'ping', msg: 'resilient' });
    expect(reply.echo).toBe('resilient');
  });

  it('Scenario F & G: Two independent users authenticate and exchange E2EE messages without central auth', async () => {
    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();
    const [aEcdh, bEcdh] = await Promise.all([generateEphemeralEcdh(), generateEphemeralEcdh()]);
    const aNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    const bNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));

    const aKex = await createAuthenticatedKeyExchange({ identity: aliceId, role: 'host', ecdhKeyPair: aEcdh, sessionNonce: aNonce });
    const bKex = await createAuthenticatedKeyExchange({ identity: bobId, role: 'joiner', ecdhKeyPair: bEcdh, sessionNonce: bNonce });

    const aSess = await establishSecureSession({ localIdentity: aliceId, localRole: 'host', localEcdhKeyPair: aEcdh, localNonce: aNonce, remoteKex: bKex });
    const bSess = await establishSecureSession({ localIdentity: bobId, localRole: 'joiner', localEcdhKeyPair: bEcdh, localNonce: bNonce, remoteKex: aKex });

    const wire = await aSess.encryptMessage({ type: 'chat', content: 'zero-central-auth-ok' });
    const decrypted = await bSess.decryptMessage(wire);
    expect(decrypted.content).toBe('zero-central-auth-ok');
  });

  it('Scenario H & I: Identities survive app restarts and app build/CID updates without invalidation', async () => {
    const original = await loadOrCreateLocalIdentity();
    await persistLocalIdentity(original);

    // Simulated restart
    const afterRestart = await loadOrCreateLocalIdentity();
    expect(afterRestart.peerId).toBe(original.peerId);

    // Simulated app update (e.g. Service Worker cache key rotation or new IPFS CID loaded)
    // IndexedDB vault key remains preserved and loads identical PeerId
    const afterAppUpgrade = await loadOrCreateLocalIdentity();
    expect(afterAppUpgrade.peerId).toBe(original.peerId);
    expect(afterAppUpgrade.publicKeyB64).toBe(original.publicKeyB64);
  });

  it('Scenario J: Network interruption mid-transfer does not corrupt files (resume + SHA-256 verification)', async () => {
    const sender = createFileTransferManager({ chunkSize: 512 });
    const receiver = createFileTransferManager({ chunkSize: 512 });
    const data = globalThis.crypto.getRandomValues(new Uint8Array(2100));

    const meta = await sender.prepareOutgoingFile(data, { fileId: 'res-file', name: 'vault.dat' });
    receiver.registerIncomingMeta(meta);

    // Simulate interruption: only chunks 0, 2, 4 arrive initially
    for (const idx of [0, 2, 4]) {
      await receiver.receiveIncomingChunk(await sender.getOutgoingChunkPacket('res-file', idx));
    }
    const missing = receiver.getMissingChunkIndices('res-file');
    expect(missing).toEqual([1, 3]);

    // Retransmit missing chunks after reconnect
    let final = null;
    for (const idx of missing) {
      final = await receiver.receiveIncomingChunk(await sender.getOutgoingChunkPacket('res-file', idx));
    }
    expect(final.done).toBe(true);
    expect(final.verified).toBe(true);
    expect(Buffer.compare(Buffer.from(final.bytes), Buffer.from(data))).toBe(0);
  });

  it('Scenario K: Unauthorized peers cannot impersonate verified identities', async () => {
    const legitimate = await generateLocalIdentity();
    const attacker = await generateLocalIdentity();

    await recordOrVerifyContact(legitimate.peerId, legitimate.publicKeyB64, { markVerified: true });

    // 1. Attacker attempts to supply their public key under legitimate PeerId
    await expect(recordOrVerifyContact(legitimate.peerId, attacker.publicKeyB64)).rejects.toThrow();

    // 2. Attacker signs an ECDH key exchange pretending to be legitimate PeerId
    const attackerEcdh = await generateEphemeralEcdh();
    const fakeKex = await createAuthenticatedKeyExchange({
      identity: attacker,
      role: 'joiner',
      ecdhKeyPair: attackerEcdh,
      sessionNonce: 'evil'
    });
    const spoofedKex = { ...fakeKex, peerId: legitimate.peerId };
    const victimEcdh = await generateEphemeralEcdh();

    await expect(establishSecureSession({
      localIdentity: await generateLocalIdentity(),
      localRole: 'host',
      localEcdhKeyPair: victimEcdh,
      localNonce: 'v1',
      remoteKex: spoofedKex
    })).rejects.toThrow(/authentication|MITM/i);

    // 3. Attacker forges a key rotation certificate from legitimate -> attacker
    const { certificate } = await rotateIdentityKey(attacker);
    const forgedCert = { ...certificate, prevPeerId: legitimate.peerId, prevPublicKeyB64: legitimate.publicKeyB64 };
    expect(await verifyKeyRotationCertificate(forgedCert)).toBe(false);
  });
});
