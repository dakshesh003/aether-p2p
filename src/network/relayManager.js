import { multiaddr } from '@multiformats/multiaddr';
import { normalizeNodeList } from './networkConfig.js';

export function createRelayManager({ node, relayNodes = [], turnServers = [] } = {}) {
  const relayAddrs = normalizeNodeList(relayNodes);
  const relayHealth = new Map();

  for (const addr of relayAddrs) {
    relayHealth.set(addr, { addr, status: 'unknown', lastCheckedAt: null, error: null });
  }

  async function connectHealthyRelays() {
    const connected = [];
    const failed = [];

    for (const addr of relayAddrs) {
      try {
        await node.dial(multiaddr(addr));
        const info = { addr, status: 'healthy', lastCheckedAt: Date.now(), error: null };
        relayHealth.set(addr, info);
        connected.push(info);
      } catch (err) {
        const info = { addr, status: 'offline', lastCheckedAt: Date.now(), error: err.message };
        relayHealth.set(addr, info);
        failed.push(info);
      }
    }

    return { connected, failed };
  }

  function getOrderedRelays() {
    const all = Array.from(relayHealth.values());
    return [
      ...all.filter((r) => r.status === 'healthy'),
      ...all.filter((r) => r.status !== 'healthy')
    ];
  }

  async function dialViaRelayPool(targetPeerIdStr) {
    const ordered = getOrderedRelays();
    if (ordered.length === 0) {
      throw new Error('No Circuit Relay v2 servers configured.');
    }

    const errors = [];
    for (const entry of ordered) {
      const circuitStr = `${entry.addr.replace(/\/+$/, '')}/p2p-circuit/p2p/${targetPeerIdStr}`;
      try {
        const connection = await node.dial(multiaddr(circuitStr));
        relayHealth.set(entry.addr, { addr: entry.addr, status: 'healthy', lastCheckedAt: Date.now(), error: null });
        return {
          connection,
          relayUsed: entry.addr,
          remoteAddr: connection.remoteAddr.toString()
        };
      } catch (err) {
        relayHealth.set(entry.addr, { addr: entry.addr, status: 'offline', lastCheckedAt: Date.now(), error: err.message });
        errors.push({ relay: entry.addr, error: err.message });
      }
    }

    const err = new Error(`All ${ordered.length} relay(s) failed to reach ${targetPeerIdStr}`);
    err.attempts = errors;
    throw err;
  }

  function buildIceServers(baseStunServers = []) {
    const validTurn = (turnServers || []).filter((t) => t && t.urls);
    return [...baseStunServers, ...validTurn];
  }

  function getRelaySummary() {
    const entries = Array.from(relayHealth.values());
    return {
      total: entries.length,
      healthy: entries.filter((e) => e.status === 'healthy').length,
      offline: entries.filter((e) => e.status === 'offline').length,
      relays: entries
    };
  }

  return {
    connectHealthyRelays,
    dialViaRelayPool,
    buildIceServers,
    getRelaySummary
  };
}
