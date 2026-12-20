// @vitest-environment node
import { describe, it, expect, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { generateLocalIdentity } from '../src/identity/identityManager.js';
import { createAetherNode } from '../src/network/p2pNode.js';
import { isValidMultiaddr, normalizeNodeList } from '../src/network/networkConfig.js';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const activeNodes = [];

async function spawnTestNode(opts = {}) {
  const identity = await generateLocalIdentity();
  const handle = await createAetherNode({
    identity,
    listenAddresses: ['/ip4/127.0.0.1/tcp/0/ws'],
    enableWebRTC: false,
    ...opts
  });
  activeNodes.push(handle);
  return { identity, ...handle };
}

describe('Phase 6: js-libp2p Peer Networking Architecture', () => {
  afterEach(async () => {
    while (activeNodes.length) {
      const h = activeNodes.pop();
      await h.stopNode();
    }
  });

  it('binds libp2p PeerId directly to Aether Ed25519 identity and operates with 0 bootstrap nodes', async () => {
    const a = await spawnTestNode();
    const status = a.getNetworkStatus();
    expect(status.started).toBe(true);
    expect(status.peerId).toBe(a.identity.peerId);
    expect(status.listenMultiaddrs.some((m) => m.includes('/ws'))).toBe(true);
  });

  it('establishes Noise-encrypted WebSocket connection and identifies peers', async () => {
    const a = await spawnTestNode();
    const b = await spawnTestNode();
    const bAddr = b.getNetworkStatus().listenMultiaddrs[0];

    const dialRes = await a.dialWithFailover(bAddr);
    expect(dialRes.transport).toBe('direct-ws');
    expect(dialRes.connection.remotePeer.toString()).toBe(b.identity.peerId);

    const statusA = a.getNetworkStatus();
    expect(statusA.connectionCount).toBeGreaterThanOrEqual(1);
    expect(statusA.directCount).toBeGreaterThanOrEqual(1);
  });

  it('fails over cleanly when one bootstrap/relay node disappears', async () => {
    const deadBootstrap = '/ip4/127.0.0.1/tcp/59999/ws/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN';
    const healthyPeer = await spawnTestNode();
    const healthyAddr = healthyPeer.getNetworkStatus().listenMultiaddrs[0];

    const connectedPeers = [];
    const client = await spawnTestNode({
      bootstrapTimeoutMs: 50,
      networkConfig: {
        bootstrapNodes: [
          { multiaddr: deadBootstrap, label: 'Dead Node', enabled: true },
          { multiaddr: healthyAddr, label: 'Healthy Node', enabled: true }
        ]
      },
      onPeerConnect: (peerId) => connectedPeers.push(peerId)
    });

    // Wait up to 3s for bootstrap dial & failover to complete
    const deadline = Date.now() + 3000;
    while (!connectedPeers.includes(healthyPeer.identity.peerId) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(connectedPeers).toContain(healthyPeer.identity.peerId);
    expect(client.getNetworkStatus().connectionCount).toBe(1);
  });

  it('validates multiaddrs and filters disabled bootstrap entries', () => {
    expect(isValidMultiaddr('/ip4/127.0.0.1/tcp/9000/ws')).toBe(true);
    expect(isValidMultiaddr('not-a-multiaddr')).toBe(false);
    const list = normalizeNodeList([
      { multiaddr: '/ip4/127.0.0.1/tcp/9000/ws', enabled: true },
      { multiaddr: '/ip4/127.0.0.1/tcp/9001/ws', enabled: false },
      { multiaddr: 'bad-addr', enabled: true }
    ]);
    expect(list).toEqual(['/ip4/127.0.0.1/tcp/9000/ws']);
  });
});
