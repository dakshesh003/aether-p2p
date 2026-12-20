import { peerIdFromString } from '@libp2p/peer-id';
import { signWithIdentity, verifyPeerSignature } from '../identity/identityManager.js';
import { uint8ToHex, createNonceReplayCache } from '../utils/encoding.js';

export const AETHER_SIGNAL_PROTOCOL = '/aether/signal/2.0.0';
export const AETHER_DATA_FALLBACK_PROTOCOL = '/aether/data-fallback/2.0.0';
const seenSignalNonces = createNonceReplayCache(5 * 60 * 1000, 2048);

async function readStreamJson(stream) {
  const chunks = [];
  let total = 0;
  for await (const chunk of stream) {
    const arr = chunk instanceof Uint8Array ? chunk : chunk.subarray();
    chunks.push(arr);
    total += arr.byteLength;
    if (total > 1024 * 1024) {
      throw new Error('Signaling payload exceeded 1 MiB limit.');
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(merged));
}

export async function createSignedSignal(identity, body) {
  const unsigned = {
    ...body,
    senderPeerId: identity.peerId,
    publicKeyB64: identity.publicKeyB64,
    timestamp: Date.now(),
    nonce: uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)))
  };
  const sigB64 = await signWithIdentity(identity, unsigned);
  return { ...unsigned, sigB64 };
}

export async function verifySignedSignal(envelope, expectedRemotePeerId = null) {
  if (!envelope || !envelope.senderPeerId || !envelope.publicKeyB64 || !envelope.sigB64 || !envelope.nonce) {
    return false;
  }
  if (expectedRemotePeerId && envelope.senderPeerId !== expectedRemotePeerId) {
    return false;
  }
  const age = Math.abs(Date.now() - Number(envelope.timestamp || 0));
  if (!Number.isFinite(age) || age > 5 * 60 * 1000) {
    return false;
  }
  const { sigB64, ...unsigned } = envelope;
  const sigOk = await verifyPeerSignature(envelope.publicKeyB64, envelope.senderPeerId, unsigned, sigB64);
  if (!sigOk) return false;
  return seenSignalNonces.consume(`${envelope.senderPeerId}:${envelope.nonce}`);
}

export async function sendLibp2pSignal(node, identity, targetPeerIdStr, body) {
  const targetPeerId = peerIdFromString(targetPeerIdStr);
  const envelope = await createSignedSignal(identity, body);
  const stream = await node.dialProtocol(targetPeerId, AETHER_SIGNAL_PROTOCOL, {
    runOnLimitedConnection: true
  });
  stream.send(new TextEncoder().encode(JSON.stringify(envelope)));
  await stream.close();

  const reply = await readStreamJson(stream);
  const validReply = await verifySignedSignal(reply, targetPeerIdStr);
  if (!validReply) {
    throw new Error('Remote signaling reply failed Ed25519 signature verification.');
  }
  return reply;
}

export async function registerLibp2pSignaling(node, identity, onSignal) {
  await node.handle(AETHER_SIGNAL_PROTOCOL, async (stream, connection) => {
    try {
      const remotePeerId = connection?.remotePeer?.toString() || null;
      const incoming = await readStreamJson(stream);
      const valid = await verifySignedSignal(incoming, remotePeerId);
      if (!valid) {
        const errEnvelope = await createSignedSignal(identity, {
          type: 'signal-error',
          error: 'Invalid or mismatched peer signature'
        });
        stream.send(new TextEncoder().encode(JSON.stringify(errEnvelope)));
        await stream.close();
        return;
      }

      const responseBody = (await onSignal(incoming, connection)) || { type: 'signal-ack' };
      const signedResponse = await createSignedSignal(identity, responseBody);
      stream.send(new TextEncoder().encode(JSON.stringify(signedResponse)));
      await stream.close();
    } catch {
      try {
        await stream.close();
      } catch {
        // Ignore close error
      }
    }
  }, { runOnLimitedConnection: true });
}
