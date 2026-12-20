// @vitest-environment node
import { describe, it, expect, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { startRelayServer } from '../relay-node/server.mjs';
import { generateLocalIdentity } from '../src/identity/identityManager.js';
import { createAetherNode } from '../src/network/p2pNode.js';
import { createRelayManager } from '../src/network/relayManager.js';
import { registerLibp2pSignaling, sendLibp2pSignal } from '../src/network/libp2pSignaling.js';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const cleanupFns = [];

describe('Phase 9: Distributed Multi-Operator Relay Infrastructure & Failover', () => {
  afterEach(async () => {
    while (cleanupFns.length) {
      await cleanupFns.pop()();
    }
  });

  it('fails over seamlessly to a second independent Circuit Relay v2 node when Relay 1 goes offline', async () => {
    const relay1 = await startRelayServer({
      listenAddrs: ['/ip4/127.0.0.1/tcp/0/ws'],
      allowLocalMultiaddrs: true,
      enableDht: false,
      enablePubSub: false
    });
    cleanupFns.push(() => relay1.stop());

    const relay2 = await startRelayServer({
      listenAddrs: ['/ip4/127.0.0.1/tcp/0/ws'],
      allowLocalMultiaddrs: true,
      enableDht: false,
      enablePubSub: false
    });
    cleanupFns.push(() => relay2.stop());

    const aliceId = await generateLocalIdentity();
    const bobId = await generateLocalIdentity();

    const alice = await createAetherNode({
      identity: aliceId,
      listenAddresses: ['/p2p-circuit'],
      enableWebRTC: false
    });
    cleanupFns.push(() => alice.stopNode());

    const bob = await createAetherNode({
      identity: bobId,
      listenAddresses: ['/p2p-circuit'],
      enableWebRTC: false
    });
    cleanupFns.push(() => bob.stopNode());

    let receivedPing = null;
    await registerLibp2pSignaling(bob.node, bobId, async (msg) => {
      receivedPing = msg.note;
      return { type: 'relay-pong', ok: true };
    });

    const relayList = [relay1.multiaddrs[0], relay2.multiaddrs[0]];
    const aliceRelays = createRelayManager({ node: alice.node, relayNodes: relayList });
    const bobRelays = createRelayManager({ node: bob.node, relayNodes: relayList });

    await aliceRelays.connectHealthyRelays();
    await bobRelays.connectHealthyRelays();

    // Wait briefly for Circuit Relay v2 STOP reservations on both relays
    await new Promise((r) => setTimeout(r, 400));
    expect(aliceRelays.getRelaySummary().healthy).toBe(2);

    // Take Relay 1 completely offline
    await relay1.stop();
    await new Promise((r) => setTimeout(r, 200));

    // Alice dials Bob via relay pool -> Relay 1 fails -> automatically fails over to Relay 2
    const dialResult = await aliceRelays.dialViaRelayPool(bobId.peerId);
    expect(dialResult.relayUsed).toBe(relay2.multiaddrs[0]);
    expect(dialResult.remoteAddr).toContain('/p2p-circuit');

    const reply = await sendLibp2pSignal(alice.node, aliceId, bobId.peerId, {
      type: 'relay-ping',
      note: 'survived-relay1-outage'
    });
    expect(reply.ok).toBe(true);
    expect(receivedPing).toBe('survived-relay1-outage');
  });
});
