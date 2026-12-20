import fs from 'node:fs';
import path from 'node:path';
import { createLibp2p } from 'libp2p';
import { noise } from '@libp2p/noise';
import { yamux } from '@libp2p/yamux';
import { webSockets } from '@libp2p/websockets';
import { circuitRelayServer, circuitRelayTransport } from '@libp2p/circuit-relay-v2';
import { identify } from '@libp2p/identify';
import { ping } from '@libp2p/ping';
import { kadDHT, passthroughMapper, removePrivateAddressesMapper } from '@libp2p/kad-dht';
import { gossipsub } from '@libp2p/gossipsub';
import { generateKeyPair, privateKeyFromProtobuf, privateKeyToProtobuf } from '@libp2p/crypto/keys';

async function loadOrCreateRelayKey(keyPath) {
  if (keyPath && fs.existsSync(keyPath)) {
    const raw = fs.readFileSync(keyPath);
    return privateKeyFromProtobuf(new Uint8Array(raw));
  }
  const priv = await generateKeyPair('Ed25519');
  if (keyPath) {
    fs.mkdirSync(path.dirname(keyPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(keyPath, privateKeyToProtobuf(priv), { mode: 0o600 });
    try {
      fs.chmodSync(keyPath, 0o600);
    } catch {
      // Ignore on filesystems without POSIX chmod support
    }
  }
  return priv;
}

export async function startRelayServer({
  listenAddrs = ['/ip4/0.0.0.0/tcp/9090/ws'],
  announceAddrs = [],
  keyPath = null,
  maxReservations = 64,
  defaultDurationLimit = 2 * 60 * 1000,
  defaultDataLimit = BigInt(1024 * 1024),
  allowLocalMultiaddrs = false,
  enableDht = true,
  dhtClientMode = false,
  enablePubSub = true
} = {}) {
  const privateKey = await loadOrCreateRelayKey(keyPath);

  const services = {
    identify: identify(),
    ping: ping(),
    circuitRelay: circuitRelayServer({
      reservations: {
        maxReservations,
        applyDefaultLimit: true,
        defaultDurationLimit,
        defaultDataLimit
      }
    })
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
    privateKey,
    addresses: {
      listen: listenAddrs,
      announce: announceAddrs
    },
    transports: [
      webSockets(),
      circuitRelayTransport()
    ],
    connectionEncrypters: [noise()],
    streamMuxers: [yamux()],
    connectionGater: allowLocalMultiaddrs ? { denyDialMultiaddr: () => false } : undefined,
    services
  });

  return {
    node,
    peerId: node.peerId.toString(),
    multiaddrs: node.getMultiaddrs().map((m) => m.toString()),
    stop: () => node.stop()
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.AETHER_RELAY_PORT || 9090);
  const host = process.env.AETHER_RELAY_HOST || '0.0.0.0';
  const keyPath = process.env.AETHER_RELAY_KEY_PATH || path.resolve(process.cwd(), 'relay-node', 'relay-key.pb');
  const announce = process.env.AETHER_RELAY_ANNOUNCE
    ? process.env.AETHER_RELAY_ANNOUNCE.split(',').map((s) => s.trim()).filter(Boolean)
    : [];

  startRelayServer({
    listenAddrs: [`/ip4/${host}/tcp/${port}/ws`],
    announceAddrs: announce,
    keyPath
  }).then((srv) => {
    console.log(JSON.stringify({
      status: 'running',
      peerId: srv.peerId,
      multiaddrs: srv.multiaddrs
    }, null, 2));

    const shutdown = async () => {
      await srv.stop();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  }).catch((err) => {
    console.error('Relay startup failed:', err);
    process.exit(1);
  });
}
