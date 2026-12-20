import { peerIdFromString } from '@libp2p/peer-id';
import { sha256, uint8ToHex, createNonceReplayCache } from '../utils/encoding.js';
import { signWithIdentity, verifyPeerSignature } from '../identity/identityManager.js';

const RENDEZVOUS_MAX_AGE_MS = 5 * 60 * 1000;
const seenAnnounceNonces = createNonceReplayCache(RENDEZVOUS_MAX_AGE_MS, 2048);

export async function deriveBlindedRendezvousTopic(roomSecret) {
  if (!roomSecret || String(roomSecret).trim().length < 6) {
    throw new Error('Rendezvous secret must be at least 6 characters.');
  }
  const digest = await sha256(`aether-rv-v2:${String(roomSecret).trim()}`);
  return `aether/rv/v2/${uint8ToHex(digest).slice(0, 40)}`;
}

export function createDiscoveryManager({ node, identity }) {
  const activeTopics = new Map();

  async function findPeerViaDht(targetPeerIdStr) {
    const targetPeerId = peerIdFromString(targetPeerIdStr);
    const peerInfo = await node.peerRouting.findPeer(targetPeerId);
    return {
      peerId: peerInfo.id.toString(),
      multiaddrs: peerInfo.multiaddrs.map((m) => m.toString())
    };
  }

  async function joinRendezvous(roomSecret, onPeerAnnounced) {
    const pubsub = node.services?.pubsub;
    if (!pubsub) {
      throw new Error('GossipSub pubsub service is not enabled on this node.');
    }
    const topic = await deriveBlindedRendezvousTopic(roomSecret);
    if (activeTopics.has(topic)) {
      return topic;
    }

    const handler = async (evt) => {
      if (evt.detail.topic !== topic) return;
      try {
        const msg = JSON.parse(new TextDecoder().decode(evt.detail.data));
        if (msg?.type !== 'aether-rv-announce' || !msg.peerId || !msg.publicKeyB64 || !msg.sigB64) {
          return;
        }
        if (msg.peerId === identity.peerId) return;
        const age = Math.abs(Date.now() - Number(msg.timestamp || 0));
        if (!Number.isFinite(age) || age > RENDEZVOUS_MAX_AGE_MS) {
          return;
        }

        const unsigned = {
          type: msg.type,
          topic: msg.topic,
          peerId: msg.peerId,
          publicKeyB64: msg.publicKeyB64,
          multiaddrs: msg.multiaddrs,
          timestamp: msg.timestamp,
          nonce: msg.nonce
        };
        const valid = await verifyPeerSignature(msg.publicKeyB64, msg.peerId, unsigned, msg.sigB64);
        if (!valid) return;
        if (!msg.nonce || !seenAnnounceNonces.consume(`${msg.peerId}:${msg.nonce}`)) return;

        onPeerAnnounced?.({
          peerId: msg.peerId,
          publicKeyB64: msg.publicKeyB64,
          multiaddrs: Array.isArray(msg.multiaddrs) ? msg.multiaddrs : [],
          timestamp: msg.timestamp
        });
      } catch {
        // Ignore malformed discovery messages
      }
    };

    pubsub.addEventListener('message', handler);
    pubsub.subscribe(topic);
    activeTopics.set(topic, handler);
    return topic;
  }

  async function announceToRendezvous(roomSecret, extraMultiaddrs = []) {
    const pubsub = node.services?.pubsub;
    if (!pubsub) {
      throw new Error('GossipSub pubsub service is not enabled on this node.');
    }
    const topic = await deriveBlindedRendezvousTopic(roomSecret);
    const listenAddrs = node.getMultiaddrs().map((m) => m.toString());
    const unsigned = {
      type: 'aether-rv-announce',
      topic,
      peerId: identity.peerId,
      publicKeyB64: identity.publicKeyB64,
      multiaddrs: Array.from(new Set([...listenAddrs, ...extraMultiaddrs])),
      timestamp: Date.now(),
      nonce: uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)))
    };
    const sigB64 = await signWithIdentity(identity, unsigned);
    const encoded = new TextEncoder().encode(JSON.stringify({ ...unsigned, sigB64 }));
    await pubsub.publish(topic, encoded);
    return topic;
  }

  function leaveRendezvous(topic) {
    const pubsub = node.services?.pubsub;
    const handler = activeTopics.get(topic);
    if (pubsub && handler) {
      pubsub.removeEventListener('message', handler);
      pubsub.unsubscribe(topic);
    }
    activeTopics.delete(topic);
  }

  function getActiveTopics() {
    return Array.from(activeTopics.keys());
  }

  return {
    findPeerViaDht,
    joinRendezvous,
    announceToRendezvous,
    leaveRendezvous,
    getActiveTopics
  };
}
