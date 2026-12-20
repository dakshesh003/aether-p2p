import { createLibp2p } from 'libp2p';
import { noise } from '@libp2p/noise';
import { yamux } from '@libp2p/yamux';
import { webSockets } from '@libp2p/websockets';
import { webRTC } from '@libp2p/webrtc';
import { circuitRelayTransport } from '@libp2p/circuit-relay-v2';
import { bootstrap } from '@libp2p/bootstrap';
import { identify } from '@libp2p/identify';
import { ping } from '@libp2p/ping';
import { kadDHT, passthroughMapper, removePrivateAddressesMapper } from '@libp2p/kad-dht';
import { gossipsub } from '@libp2p/gossipsub';
import { multiaddr } from '@multiformats/multiaddr';
import { normalizeNodeList } from './networkConfig.js';

export const AETHER_SIGNAL_PROTOCOL = '/aether/signal/2.0.0';
export const AETHER_CHAT_PROTOCOL = '/aether/chat/2.0.0';

export function classifyConnectionTransport(connection) {
  const addr = connection?.remoteAddr?.toString() || '';
  if (addr.includes('/p2p-circuit')) {
    return 'relayed';
  }
  if (addr.includes('/webrtc')) {
    return 'direct-webrtc';
  }
  if (addr.includes('/ws') || addr.includes('/wss')) {
    return 'direct-ws';
  }
  return 'direct';
}

export async function createAetherNode({
  identity,
  networkConfig = {},
  rtcConfiguration = undefined,
  listenAddresses = null,
  enableWebRTC = typeof globalThis.RTCPeerConnection !== 'undefined',
  allowLocalMultiaddrs = true,
  bootstrapTimeoutMs = 200,
  enableDht = false,
  dhtClientMode = true,
  enablePubSub = false,
  extraServices = {},
  onPeerConnect = null,
  onPeerDisconnect = null,
  onSignalStream = null
} = {}) {
  if (!identity || !identity.privateKey) {
    throw new Error('Cryptographic identity with Ed25519 privateKey is required to start Aether libp2p node.');
  }

  const bootstrapList = normalizeNodeList(networkConfig.bootstrapNodes);
  const relayList = normalizeNodeList(networkConfig.relayNodes);
  const seedList = Array.from(new Set([...bootstrapList, ...relayList]));

  const transports = [
    webSockets(),
    circuitRelayTransport()
  ];
  if (enableWebRTC) {
    transports.push(webRTC({ rtcConfiguration }));
  }

  const peerDiscovery = [];
  if (seedList.length > 0) {
    peerDiscovery.push(bootstrap({ list: seedList, timeout: bootstrapTimeoutMs }));
  }

  const defaultListen = enableWebRTC ? ['/p2p-circuit', '/webrtc'] : ['/p2p-circuit'];

  const services = {
    identify: identify(),
    ping: ping(),
    ...extraServices
  };

  if (enableDht) {
    services.dht = kadDHT({
      protocol: '/aether/kad/1.0.0',
      clientMode: dhtClientMode,
      peerInfoMapper: allowLocalMultiaddrs ? passthroughMapper : removePrivateAddressesMapper
    });
  }

  if (enablePubSub) {
    services.pubsub = gossipsub({
      allowPublishToZeroTopicPeers: true,
      emitSelf: false
    });
  }

  const node = await createLibp2p({
    privateKey: identity.privateKey,
    addresses: {
      listen: listenAddresses ?? defaultListen
    },
    transports,
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    peerDiscovery,
    connectionGater: allowLocalMultiaddrs
      ? { denyDialMultiaddr: () => false }
      : undefined,
    services
  });

  const reconnectTimers = new Map();
  const knownPeerAddrs = new Map();

  if (onSignalStream) {
    await node.handle(AETHER_SIGNAL_PROTOCOL, async (stream, connection) => {
      await onSignalStream(stream, connection);
    }, { runOnLimitedConnection: true });
  }

  node.addEventListener('peer:connect', (evt) => {
    const peerId = evt.detail.toString();
    const timer = reconnectTimers.get(peerId);
    if (timer) {
      clearTimeout(timer);
      reconnectTimers.delete(peerId);
    }
    const conns = node.getConnections(evt.detail);
    for (const c of conns) {
      if (!knownPeerAddrs.has(peerId)) knownPeerAddrs.set(peerId, new Set());
      knownPeerAddrs.get(peerId).add(c.remoteAddr.toString());
    }
    onPeerConnect?.(peerId, conns.map((c) => ({
      remoteAddr: c.remoteAddr.toString(),
      transport: classifyConnectionTransport(c)
    })));
  });

  node.addEventListener('peer:disconnect', (evt) => {
    const peerId = evt.detail.toString();
    onPeerDisconnect?.(peerId);
  });

  async function dialWithFailover(target) {
    const candidates = [];
    const targetStr = String(target).trim();

    if (targetStr.startsWith('/')) {
      candidates.push(targetStr);
    } else {
      const remembered = knownPeerAddrs.get(targetStr);
      if (remembered) {
        for (const a of remembered) candidates.push(a);
      }
      for (const relayAddr of relayList) {
        const cleanRelay = relayAddr.replace(/\/+$/, '');
        candidates.push(`${cleanRelay}/p2p-circuit/p2p/${targetStr}`);
      }
    }

    if (candidates.length === 0) {
      throw new Error(`No dialable multiaddr or relay available for target ${targetStr}`);
    }

    const errors = [];
    for (const addrStr of candidates) {
      try {
        const conn = await node.dial(multiaddr(addrStr));
        return {
          connection: conn,
          remoteAddr: conn.remoteAddr.toString(),
          transport: classifyConnectionTransport(conn)
        };
      } catch (err) {
        errors.push({ addrStr, error: err.message });
      }
    }

    const err = new Error(`All ${candidates.length} dial attempt(s) failed for ${targetStr}`);
    err.attempts = errors;
    throw err;
  }

  function scheduleReconnect(peerId, attempt = 1) {
    const maxAttempts = networkConfig.maxReconnectAttempts ?? 5;
    if (attempt > maxAttempts || reconnectTimers.has(peerId)) return false;
    const delayMs = Math.min(1000 * 2 ** (attempt - 1), 16000);
    const timer = setTimeout(async () => {
      reconnectTimers.delete(peerId);
      try {
        await dialWithFailover(peerId);
      } catch {
        scheduleReconnect(peerId, attempt + 1);
      }
    }, delayMs);
    reconnectTimers.set(peerId, timer);
    return true;
  }

  function getNetworkStatus() {
    const conns = node.getConnections();
    const peers = conns.map((c) => ({
      peerId: c.remotePeer.toString(),
      remoteAddr: c.remoteAddr.toString(),
      transport: classifyConnectionTransport(c)
    }));
    return {
      started: node.status === 'started',
      peerId: node.peerId.toString(),
      listenMultiaddrs: node.getMultiaddrs().map((m) => m.toString()),
      connectionCount: conns.length,
      directCount: peers.filter((p) => p.transport !== 'relayed').length,
      relayedCount: peers.filter((p) => p.transport === 'relayed').length,
      peers
    };
  }

  async function stopNode() {
    for (const t of reconnectTimers.values()) clearTimeout(t);
    reconnectTimers.clear();
    await node.stop();
  }

  return {
    node,
    dialWithFailover,
    scheduleReconnect,
    getNetworkStatus,
    stopNode
  };
}
