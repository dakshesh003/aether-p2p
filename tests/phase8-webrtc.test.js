// @vitest-environment node
import { describe, it, expect, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { generateLocalIdentity } from '../src/identity/identityManager.js';
import { createAetherNode } from '../src/network/p2pNode.js';
import { registerLibp2pSignaling, verifySignedSignal, createSignedSignal } from '../src/network/libp2pSignaling.js';
import {
  initiateWebRtcViaLibp2p,
  handleIncomingWebRtcOffer,
  inspectConnectionPath,
  attemptIceRestart,
  compressHandshake,
  decompressHandshake
} from '../src/network/webrtcTransport.js';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

const activeNodes = [];

async function spawnSignalNode() {
  const identity = await generateLocalIdentity();
  const handle = await createAetherNode({
    identity,
    listenAddresses: ['/ip4/127.0.0.1/tcp/0/ws'],
    enableWebRTC: false
  });
  activeNodes.push(handle);
  return { identity, ...handle };
}

function installMockRtc({ statsEntries = [] } = {}) {
  const created = [];
  globalThis.RTCSessionDescription = function (d) { return d; };
  globalThis.RTCPeerConnection = class {
    constructor(cfg) {
      this.config = cfg;
      this.iceGatheringState = 'complete';
      this.connectionState = 'new';
      this.signalingState = 'stable';
      this.restarted = false;
      created.push(this);
    }
    createDataChannel(label) {
      return { label, bufferedAmountLowThreshold: 0, readyState: 'open' };
    }
    async createOffer() { return { type: 'offer', sdp: 'v=0\r\noffer-sdp\r\n' }; }
    async createAnswer() { return { type: 'answer', sdp: 'v=0\r\nanswer-sdp\r\n' }; }
    async setLocalDescription(d) { this.localDescription = d; }
    async setRemoteDescription(d) { this.remoteDescription = d; }
    addEventListener() {}
    removeEventListener() {}
    restartIce() { this.restarted = true; }
    async getStats() {
      const m = new Map();
      for (const [k, v] of statsEntries) m.set(k, v);
      return m;
    }
  };
  return created;
}

describe('Phase 8: WebRTC Integration, Libp2p Signaling & Path Inspection', () => {
  afterEach(async () => {
    while (activeNodes.length) {
      await activeNodes.pop().stopNode();
    }
  });

  it('negotiates WebRTC offer/answer over Noise-encrypted libp2p stream with Ed25519 signatures', async () => {
    installMockRtc();
    const alice = await spawnSignalNode();
    const bob = await spawnSignalNode();

    let bobPc = null;
    await registerLibp2pSignaling(bob.node, bob.identity, async (signal) => {
      if (signal.type === 'webrtc-offer') {
        const res = await handleIncomingWebRtcOffer({
          offerSignal: signal,
          rtcConfig: { iceServers: [] }
        });
        bobPc = res.pc;
        return res.responseBody;
      }
      return { type: 'unknown' };
    });

    await alice.dialWithFailover(bob.getNetworkStatus().listenMultiaddrs[0]);

    const { pc: alicePc } = await initiateWebRtcViaLibp2p({
      node: alice.node,
      identity: alice.identity,
      targetPeerId: bob.identity.peerId,
      rtcConfig: { iceServers: [] }
    });

    expect(alicePc.remoteDescription.sdp).toContain('answer-sdp');
    expect(bobPc.remoteDescription.sdp).toContain('offer-sdp');
  });

  it('rejects unsigned or peer-mismatched signaling envelopes', async () => {
    const alice = await generateLocalIdentity();
    const bob = await generateLocalIdentity();
    expect(await verifySignedSignal({ senderPeerId: alice.peerId, type: 'webrtc-offer' })).toBe(false);
    expect(await verifySignedSignal({
      senderPeerId: alice.peerId,
      publicKeyB64: bob.publicKeyB64,
      sigB64: 'AAAA',
      nonce: '01',
      timestamp: Date.now()
    }, alice.peerId)).toBe(false);

    // Valid signal accepted once, then replayed signal rejected
    const validEnv = await createSignedSignal(alice, { type: 'webrtc-offer', sdp: 'v=0' });
    expect(await verifySignedSignal(validEnv, alice.peerId)).toBe(true);
    expect(await verifySignedSignal(validEnv, alice.peerId)).toBe(false);
  });

  it('classifies direct-host, direct-stun, and relayed-turn paths via RTCPeerConnection.getStats()', async () => {
    const makePc = (localType, remoteType) => ({
      getStats: async () => new Map([
        ['t1', { type: 'transport', selectedCandidatePairId: 'cp1' }],
        ['cp1', { type: 'candidate-pair', id: 'cp1', state: 'succeeded', localCandidateId: 'lc', remoteCandidateId: 'rc', currentRoundTripTime: 0.024 }],
        ['lc', { type: 'local-candidate', candidateType: localType, protocol: 'udp' }],
        ['rc', { type: 'remote-candidate', candidateType: remoteType, protocol: 'udp' }]
      ])
    });

    const hostPath = await inspectConnectionPath(makePc('host', 'host'));
    expect(hostPath.pathType).toBe('direct-host');
    expect(hostPath.isRelayed).toBe(false);
    expect(hostPath.rttMs).toBe(24);

    const stunPath = await inspectConnectionPath(makePc('srflx', 'prflx'));
    expect(stunPath.pathType).toBe('direct-stun');
    expect(stunPath.isRelayed).toBe(false);

    const turnPath = await inspectConnectionPath(makePc('relay', 'srflx'));
    expect(turnPath.pathType).toBe('relayed-turn');
    expect(turnPath.isRelayed).toBe(true);
  });

  it('supports ICE restart and preserves manual compressed SDP handshake', async () => {
    const created = installMockRtc();
    const pc = new RTCPeerConnection({ iceServers: [] });
    expect(attemptIceRestart(pc)).toBe(true);
    expect(created[0].restarted).toBe(true);

    const raw = JSON.stringify({ type: 'offer', sdp: 'v=0\r\nmanual-airgap' });
    const compressed = await compressHandshake(raw);
    const roundTrip = JSON.parse(await decompressHandshake(compressed));
    expect(roundTrip.sdp).toContain('manual-airgap');
  });
});
