// @vitest-environment node
import { describe, it, expect, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { generateLocalIdentity, signWithIdentity } from '../src/identity/identityManager.js';
import { createAetherNode } from '../src/network/p2pNode.js';
import { createDiscoveryManager, deriveBlindedRendezvousTopic } from '../src/network/discoveryManager.js';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const activeNodes = [];

async function spawnDiscoveryNode(opts = {}) {
  const identity = await generateLocalIdentity();
  const handle = await createAetherNode({
    identity,
    listenAddresses: ['/ip4/127.0.0.1/tcp/0/ws'],
    enableWebRTC: false,
    enableDht: true,
    dhtClientMode: false,
    enablePubSub: true,
    ...opts
  });
  activeNodes.push(handle);
  return { identity, ...handle };
}

describe('Phase 7: Privacy-Preserving Decentralized Discovery', () => {
  afterEach(async () => {
    while (activeNodes.length) {
      const h = activeNodes.pop();
      await h.stopNode();
    }
  });

  it('blinds rendezvous topics so raw room secrets and user identities are never broadcast', async () => {
    const secret = 'obsidian-citadel-42';
    const topic = await deriveBlindedRendezvousTopic(secret);
    expect(topic).toMatch(/^aether\/rv\/v2\/[0-9a-f]{40}$/);
    expect(topic).not.toContain('obsidian');

    const nodeA = await spawnDiscoveryNode();
    const discA = createDiscoveryManager({ node: nodeA.node, identity: nodeA.identity });
    expect(discA.getActiveTopics()).toEqual([]);
  });

  it('discovers peer addresses via Kademlia DHT through an independent mesh router', async () => {
    const router = await spawnDiscoveryNode();
    const alice = await spawnDiscoveryNode();
    const bob = await spawnDiscoveryNode();

    const routerAddr = router.getNetworkStatus().listenMultiaddrs[0];
    await alice.dialWithFailover(routerAddr);
    await bob.dialWithFailover(routerAddr);

    // Allow DHT routing tables and Identify to converge
    await new Promise((r) => setTimeout(r, 400));

    const discAlice = createDiscoveryManager({ node: alice.node, identity: alice.identity });
    const found = await discAlice.findPeerViaDht(bob.identity.peerId);
    expect(found.peerId).toBe(bob.identity.peerId);
    expect(found.multiaddrs.length).toBeGreaterThan(0);
  });

  it('discovers authenticated peers via scoped GossipSub rendezvous and rejects spoofed announcements', async () => {
    const relayRouter = await spawnDiscoveryNode();
    const alice = await spawnDiscoveryNode();
    const bob = await spawnDiscoveryNode();

    const routerAddr = relayRouter.getNetworkStatus().listenMultiaddrs[0];
    await alice.dialWithFailover(routerAddr);
    await bob.dialWithFailover(routerAddr);

    const discAlice = createDiscoveryManager({ node: alice.node, identity: alice.identity });
    const discBob = createDiscoveryManager({ node: bob.node, identity: bob.identity });

    const discovered = [];
    const secret = 'private-session-alpha-99';
    const topic = await discAlice.joinRendezvous(secret, (peer) => discovered.push(peer));
    await discBob.joinRendezvous(secret, () => {});
    // Mesh forwarder subscribes to the blinded hash topic (never learns room secret)
    relayRouter.node.services.pubsub.subscribe(topic);

    // Wait for GossipSub subscription propagation across mesh
    const subDeadline = Date.now() + 4000;
    while (
      (bob.node.services.pubsub.getSubscribers(topic).length === 0 ||
        alice.node.services.pubsub.getSubscribers(topic).length === 0) &&
      Date.now() < subDeadline
    ) {
      await new Promise((r) => setTimeout(r, 100));
    }
    await new Promise((r) => setTimeout(r, 1100));

    // Inject a forged announcement purporting to be Bob from an attacker key
    const eve = await generateLocalIdentity();
    const forgedPayload = {
      type: 'aether-rv-announce',
      topic,
      peerId: bob.identity.peerId,
      publicKeyB64: eve.publicKeyB64,
      multiaddrs: ['/ip4/127.0.0.1/tcp/1234/ws'],
      timestamp: Date.now(),
      nonce: 'deadbeef'
    };
    const eveSig = await signWithIdentity(eve, forgedPayload);
    await bob.node.services.pubsub.publish(
      topic,
      new TextEncoder().encode(JSON.stringify({ ...forgedPayload, sigB64: eveSig }))
    );

    // Valid announcement from Bob
    await discBob.announceToRendezvous(secret);

    const deadline = Date.now() + 2500;
    while (discovered.length === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }

    expect(discovered.length).toBe(1);
    expect(discovered[0].peerId).toBe(bob.identity.peerId);
    expect(discovered[0].publicKeyB64).toBe(bob.identity.publicKeyB64);
  });
});
