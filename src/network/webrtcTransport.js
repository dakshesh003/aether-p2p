// Lazy-loaded libp2p signaling to keep air-gapped & manual WebRTC boot lightweight

export async function compressHandshake(jsonString) {
  if (typeof CompressionStream !== 'undefined' && typeof Blob !== 'undefined') {
    try {
      const stream = new Blob([jsonString]).stream();
      if (stream && typeof stream.pipeThrough === 'function') {
        const compressedStream = stream.pipeThrough(new CompressionStream('deflate'));
        const compressedBlob = await new Response(compressedStream).blob();
        const bytes = new Uint8Array(await compressedBlob.arrayBuffer());
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
          binary += String.fromCharCode(bytes[i]);
        }
        return 'aether:z:' + btoa(binary);
      }
    } catch {
      // Fallback to plain base64
    }
  }
  return btoa(jsonString);
}

export async function decompressHandshake(rawString) {
  const trimmed = String(rawString).trim().replace(/\s+/g, '');
  if (trimmed.startsWith('aether:z:')) {
    const base64Data = trimmed.substring(9);
    const binary = atob(base64Data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    const stream = new Blob([bytes]).stream();
    const decompressedStream = stream.pipeThrough(new DecompressionStream('deflate'));
    const decompressedBlob = await new Response(decompressedStream).blob();
    return await decompressedBlob.text();
  }
  return atob(trimmed);
}

export function waitForIceGathering(pc, timeoutMs = 4000) {
  return new Promise((resolve) => {
    if (pc.iceGatheringState === 'complete') {
      resolve();
      return;
    }
    let timer = null;
    const done = () => {
      if (timer) clearTimeout(timer);
      pc.removeEventListener('icegatheringstatechange', checkState);
      resolve();
    };
    const checkState = () => {
      if (pc.iceGatheringState === 'complete') done();
    };
    pc.addEventListener('icegatheringstatechange', checkState);
    timer = setTimeout(done, timeoutMs);
  });
}

export async function inspectConnectionPath(pc) {
  if (!pc || typeof pc.getStats !== 'function') {
    return { pathType: 'unknown', isRelayed: false, localType: 'unknown', remoteType: 'unknown', rttMs: null };
  }
  try {
    const stats = await pc.getStats();
    let selectedPair = null;
    let selectedPairId = null;

    stats.forEach((report) => {
      if (report.type === 'transport' && report.selectedCandidatePairId) {
        selectedPairId = report.selectedCandidatePairId;
      }
    });

    stats.forEach((report) => {
      if (report.type !== 'candidate-pair') return;
      if (selectedPairId && report.id === selectedPairId) {
        selectedPair = report;
      } else if (!selectedPair && (report.nominated || report.state === 'succeeded')) {
        selectedPair = report;
      }
    });

    if (!selectedPair) {
      return { pathType: 'unknown', isRelayed: false, localType: 'unknown', remoteType: 'unknown', rttMs: null };
    }

    const localCand = stats.get(selectedPair.localCandidateId);
    const remoteCand = stats.get(selectedPair.remoteCandidateId);
    const localType = localCand?.candidateType || 'unknown';
    const remoteType = remoteCand?.candidateType || 'unknown';
    const isRelayed = localType === 'relay' || remoteType === 'relay';

    let pathType = 'unknown';
    if (isRelayed) {
      pathType = 'relayed-turn';
    } else if (localType === 'host' && remoteType === 'host') {
      pathType = 'direct-host';
    } else if (localType !== 'unknown' || remoteType !== 'unknown') {
      pathType = 'direct-stun';
    }

    return {
      pathType,
      isRelayed,
      localType,
      remoteType,
      localProtocol: localCand?.protocol || null,
      remoteProtocol: remoteCand?.protocol || null,
      rttMs: typeof selectedPair.currentRoundTripTime === 'number'
        ? Math.round(selectedPair.currentRoundTripTime * 1000)
        : null
    };
  } catch {
    return { pathType: 'unknown', isRelayed: false, localType: 'unknown', remoteType: 'unknown', rttMs: null };
  }
}

export function attemptIceRestart(pc) {
  if (!pc || pc.signalingState === 'closed') return false;
  if (typeof pc.restartIce === 'function') {
    pc.restartIce();
    return true;
  }
  return false;
}

export async function initiateWebRtcViaLibp2p({
  node,
  identity,
  targetPeerId,
  rtcConfig,
  onDataChannel,
  onConnectionState,
  onPathInspected
}) {
  const pc = new RTCPeerConnection(rtcConfig);
  const channel = pc.createDataChannel('aether-secure-channel', { ordered: true });
  channel.bufferedAmountLowThreshold = 65536;
  onDataChannel?.(channel, pc);

  pc.onconnectionstatechange = async () => {
    onConnectionState?.(pc.connectionState, pc);
    if (pc.connectionState === 'connected') {
      const pathInfo = await inspectConnectionPath(pc);
      onPathInspected?.(pathInfo);
    } else if (pc.connectionState === 'disconnected') {
      attemptIceRestart(pc);
    }
  };

  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await waitForIceGathering(pc);

  const { sendLibp2pSignal } = await import('./libp2pSignaling.js');
  const reply = await sendLibp2pSignal(node, identity, targetPeerId, {
    type: 'webrtc-offer',
    sdp: pc.localDescription.sdp,
    sdpType: pc.localDescription.type
  });

  if (reply.type !== 'webrtc-answer' || !reply.sdp) {
    throw new Error(`Unexpected signaling reply type: ${reply?.type}`);
  }

  await pc.setRemoteDescription(new RTCSessionDescription({ type: 'answer', sdp: reply.sdp }));
  return { pc, channel };
}

export async function handleIncomingWebRtcOffer({
  offerSignal,
  rtcConfig,
  onDataChannel,
  onConnectionState,
  onPathInspected
}) {
  const pc = new RTCPeerConnection(rtcConfig);
  pc.ondatachannel = (evt) => {
    const ch = evt.channel;
    ch.bufferedAmountLowThreshold = 65536;
    onDataChannel?.(ch, pc);
  };

  pc.onconnectionstatechange = async () => {
    onConnectionState?.(pc.connectionState, pc);
    if (pc.connectionState === 'connected') {
      const pathInfo = await inspectConnectionPath(pc);
      onPathInspected?.(pathInfo);
    }
  };

  await pc.setRemoteDescription(new RTCSessionDescription({ type: 'offer', sdp: offerSignal.sdp }));
  const answer = await pc.createAnswer();
  await pc.setLocalDescription(answer);
  await waitForIceGathering(pc);

  return {
    pc,
    responseBody: {
      type: 'webrtc-answer',
      sdp: pc.localDescription.sdp,
      sdpType: pc.localDescription.type
    }
  };
}
