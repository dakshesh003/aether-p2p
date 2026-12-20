// Aether P2P — Decentralized Communication & File-Sharing Orchestrator

import { uint8ToBase64, base64ToUint8, uint8ToHex } from './utils/encoding.js';
import {
  loadOrCreateLocalIdentity,
  loadActiveLocalIdentity,
  exportEncryptedIdentity,
  importEncryptedIdentity,
  persistLocalIdentity,
  rotateIdentityKey
} from './identity/identityManager.js';
import { clearAllVaultData, getAllRecords } from './identity/storage.js';
import { loadNetworkConfig, saveNetworkConfig } from './network/networkConfig.js';
import {
  compressHandshake,
  decompressHandshake,
  waitForIceGathering,
  inspectConnectionPath,
  attemptIceRestart,
  initiateWebRtcViaLibp2p,
  handleIncomingWebRtcOffer
} from './network/webrtcTransport.js';
import {
  generateEphemeralEcdh,
  createAuthenticatedKeyExchange,
  establishSecureSession
} from './crypto/sessionCrypto.js';
import { createFileTransferManager } from './crypto/fileTransfer.js';

// Global Session State
let localConnection = null;
let dataChannel = null;
let ecdhKeyPair = null;
let localNonce = null;
let secureSession = null;
let isE2EEActive = false;
let isPeerVerified = false;
let currentSafetyCode = null;
let localRole = 'host';
let reconnectTimeout = null;
let statsInterval = null;
let keepaliveInterval = null;

// Decentralized Identity & Libp2p Node State
let localIdentity = null;
let p2pHandle = null;
let discoveryMgr = null;
let activeRendezvousTopic = null;
let activeRendezvousSecret = null;

const fileTransferMgr = createFileTransferManager();

// Network Sovereignty / ICE Settings State
const ICE_PRESETS = {
  community: {
    label: 'Community Mesh',
    servers: [
      { urls: 'stun:stun.nextcloud.com:443' },
      { urls: 'stun:stun.matrix.org:3478' },
      { urls: 'stun:stun.cloudflare.com:3478' },
      { urls: 'stun:stun.freeswitch.org:3478' }
    ]
  },
  airgap: {
    label: 'Zero STUN (Air-Gapped)',
    servers: []
  },
  custom: {
    label: 'Self-Hosted',
    servers: []
  },
  google: {
    label: 'Google STUN',
    servers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' }
    ]
  }
};

let currentIceMode = 'community';
let customIceConfig = { url: '', username: '', credential: '' };

// DOM References
const statusBadge = document.getElementById('connection-status');
const pathModeBadge = document.getElementById('path-mode-badge');
const securityIndicator = document.getElementById('chat-security-indicator');
const chatMessages = document.getElementById('chat-messages');
const chatForm = document.getElementById('chat-form');
const chatInput = document.getElementById('chat-input');
const btnSendMessage = document.getElementById('btn-send-message');
const fileDropZone = document.getElementById('file-drop-zone');
const fileInput = document.getElementById('file-input');
const transferList = document.getElementById('transfer-list');
const cryptoFingerprint = document.getElementById('crypto-fingerprint');
const cipherStreamLog = document.getElementById('cipher-stream-log');
const sessionEpochLabel = document.getElementById('session-epoch-label');
const inspectorLocalPeerId = document.getElementById('inspector-local-peer-id');
const inspectorPathDetails = document.getElementById('inspector-path-details');
const btnRekeySession = document.getElementById('btn-rekey-session');

// Header & Modal Elements
const labelIceMode = document.getElementById('label-ice-mode');
const labelIdentityBadge = document.getElementById('label-identity-badge');
const labelMeshStatus = document.getElementById('label-mesh-status');
const btnOpenIceSettings = document.getElementById('btn-open-ice-settings');
const iceSettingsModal = document.getElementById('ice-settings-modal');
const btnCloseIceModal = document.getElementById('btn-close-ice-modal');
const btnSaveIceSettings = document.getElementById('btn-save-ice-settings');
const customIceInputs = document.getElementById('custom-ice-inputs');
const customStunUrl = document.getElementById('custom-stun-url');
const customStunUsername = document.getElementById('custom-stun-username');
const customStunCredential = document.getElementById('custom-stun-credential');
const btnExportStandalone = document.getElementById('btn-export-standalone');

// Identity Vault Modal Elements
const btnOpenIdentityModal = document.getElementById('btn-open-identity-modal');
const identityVaultModal = document.getElementById('identity-vault-modal');
const btnCloseIdentityModal = document.getElementById('btn-close-identity-modal');
const modalIdentityPeerId = document.getElementById('modal-identity-peerid');
const modalIdentityFingerprint = document.getElementById('modal-identity-fingerprint');
const identityPassphraseInput = document.getElementById('identity-passphrase');
const btnExportIdentity = document.getElementById('btn-export-identity');
const btnRotateIdentity = document.getElementById('btn-rotate-identity');
const inputImportIdentity = document.getElementById('input-import-identity');
const btnExportAuditData = document.getElementById('btn-export-audit-data');
const btnWipeLocalVault = document.getElementById('btn-wipe-local-vault');

// Mesh Modal & Discovery Elements
const btnOpenMeshModal = document.getElementById('btn-open-mesh-modal');
const meshSettingsModal = document.getElementById('mesh-settings-modal');
const btnCloseMeshModal = document.getElementById('btn-close-mesh-modal');
const meshBootstrapInput = document.getElementById('mesh-bootstrap-input');
const meshRelayInput = document.getElementById('mesh-relay-input');
const btnSaveMeshSettings = document.getElementById('btn-save-mesh-settings');
const btnStopMesh = document.getElementById('btn-stop-mesh');
const remotePeerTargetInput = document.getElementById('remote-peer-target');
const btnDialLibp2pPeer = document.getElementById('btn-dial-libp2p-peer');
const rendezvousRoomSecretInput = document.getElementById('rendezvous-room-secret');
const btnJoinRendezvous = document.getElementById('btn-join-rendezvous');
const btnAnnounceRendezvous = document.getElementById('btn-announce-rendezvous');
const rendezvousPeerList = document.getElementById('rendezvous-peer-list');

// Out-Of-Band Safety Verification Elements
const safetyCodeNumber = document.getElementById('safety-code-number');
const safetyVerificationBadge = document.getElementById('safety-verification-badge');
const btnToggleVerifyPeer = document.getElementById('btn-toggle-verify-peer');

// Event Bindings
document.getElementById('btn-host-setup')?.addEventListener('click', setupHost);
document.getElementById('btn-join-setup')?.addEventListener('click', setupJoin);
document.getElementById('btn-finalize-host')?.addEventListener('click', finalizeHost);
document.getElementById('btn-accept-offer')?.addEventListener('click', acceptOffer);
document.getElementById('btn-reset-handshake')?.addEventListener('click', resetHandshake);

btnOpenIceSettings?.addEventListener('click', openIceModal);
btnCloseIceModal?.addEventListener('click', closeIceModal);
btnSaveIceSettings?.addEventListener('click', saveIceSettings);
btnExportStandalone?.addEventListener('click', exportStandaloneVault);
btnToggleVerifyPeer?.addEventListener('click', togglePeerVerification);
btnRekeySession?.addEventListener('click', initiateSessionRekey);

btnOpenIdentityModal?.addEventListener('click', openIdentityModal);
btnCloseIdentityModal?.addEventListener('click', () => identityVaultModal?.classList.remove('active'));
btnExportIdentity?.addEventListener('click', handleExportIdentity);
btnRotateIdentity?.addEventListener('click', handleRotateIdentity);
inputImportIdentity?.addEventListener('change', handleImportIdentity);
btnExportAuditData?.addEventListener('click', handleExportAuditData);
btnWipeLocalVault?.addEventListener('click', handleWipeLocalVault);

btnOpenMeshModal?.addEventListener('click', openMeshModal);
btnCloseMeshModal?.addEventListener('click', () => meshSettingsModal?.classList.remove('active'));
btnSaveMeshSettings?.addEventListener('click', handleSaveAndStartMesh);
btnStopMesh?.addEventListener('click', handleStopMesh);
btnDialLibp2pPeer?.addEventListener('click', handleDialLibp2pPeer);
btnJoinRendezvous?.addEventListener('click', handleJoinRendezvous);
btnAnnounceRendezvous?.addEventListener('click', handleAnnounceRendezvous);

document.querySelectorAll('[data-copy-target]').forEach((btn) => {
  btn.addEventListener('click', () => copyText(btn.getAttribute('data-copy-target')));
});

document.querySelectorAll('.radio-card').forEach((card) => {
  card.addEventListener('click', () => {
    const radio = card.querySelector('input[type="radio"]');
    if (radio) {
      radio.checked = true;
      updateRadioCardStyles();
    }
  });
});

// -----------------------------------------------------------------------------
// LOGGING & UI HELPERS
// -----------------------------------------------------------------------------

function copyText(elementId) {
  const textarea = document.getElementById(elementId);
  if (!textarea) return;
  textarea.select();
  textarea.setSelectionRange(0, 99999);
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(textarea.value).catch(() => {});
  }
  logToCipherStream('Handshake code copied to clipboard');
}

function logToCipherStream(msg, isCiphertext = false) {
  if (!cipherStreamLog) return;
  const time = new Date().toLocaleTimeString();
  const line = document.createElement('div');
  line.className = 'cipher-log-line';

  const timeSpan = document.createElement('span');
  timeSpan.className = 'cipher-log-time';
  timeSpan.textContent = `[${time}]`;

  const msgSpan = document.createElement('span');
  msgSpan.className = 'cipher-log-msg';
  msgSpan.textContent = msg;
  if (isCiphertext) {
    msgSpan.style.color = 'var(--color-accent)';
    msgSpan.style.fontFamily = 'var(--font-mono)';
  }

  line.appendChild(timeSpan);
  line.appendChild(msgSpan);
  cipherStreamLog.appendChild(line);
  cipherStreamLog.scrollTop = cipherStreamLog.scrollHeight;
}

function appendSystemMessage(text) {
  if (!chatMessages) return;
  const msg = document.createElement('div');
  msg.className = 'message-bubble system';
  msg.textContent = text;
  chatMessages.appendChild(msg);
  chatMessages.scrollTop = chatMessages.scrollHeight;
}

function updatePathBadge(pathInfo) {
  if (!pathModeBadge) return;
  if (!pathInfo || pathInfo.pathType === 'unknown') {
    pathModeBadge.textContent = 'PATH: IDLE';
    pathModeBadge.className = 'badge';
    if (inspectorPathDetails) inspectorPathDetails.textContent = 'Path: Idle (Awaiting P2P link)';
    return;
  }
  if (pathInfo.isRelayed) {
    pathModeBadge.textContent = 'PATH: RELAYED (TURN)';
    pathModeBadge.className = 'badge relayed';
  } else if (pathInfo.pathType === 'direct-host') {
    pathModeBadge.textContent = 'PATH: DIRECT (HOST)';
    pathModeBadge.className = 'badge connected';
  } else {
    pathModeBadge.textContent = 'PATH: DIRECT (STUN)';
    pathModeBadge.className = 'badge connected';
  }
  if (inspectorPathDetails) {
    const rttPart = pathInfo.rttMs != null ? ` | RTT: ${pathInfo.rttMs}ms` : '';
    inspectorPathDetails.textContent = `Path: ${pathInfo.pathType.toUpperCase()} (${pathInfo.localType} -> ${pathInfo.remoteType})${rttPart}`;
  }
}

function updateIdentityUI() {
  if (localIdentity?.locked) {
    if (labelIdentityBadge) labelIdentityBadge.textContent = 'ID: LOCKED';
    if (inspectorLocalPeerId) inspectorLocalPeerId.textContent = `Locked PeerId: ${localIdentity.peerId}`;
    return;
  }
  if (!localIdentity) return;
  const shortId = `${localIdentity.peerId.slice(0, 8)}...${localIdentity.peerId.slice(-4)}`;
  if (labelIdentityBadge) labelIdentityBadge.textContent = `ID: ${shortId}`;
  if (inspectorLocalPeerId) {
    inspectorLocalPeerId.textContent = `PeerId: ${localIdentity.peerId}\nFingerprint: ${localIdentity.fingerprint.slice(0, 35)}...`;
  }
  if (modalIdentityPeerId) modalIdentityPeerId.textContent = localIdentity.peerId;
  if (modalIdentityFingerprint) modalIdentityFingerprint.textContent = localIdentity.fingerprint;
}

function updateMeshUI() {
  if (!labelMeshStatus) return;
  if (!p2pHandle) {
    labelMeshStatus.textContent = 'MESH: STANDALONE';
    labelMeshStatus.className = 'badge badge-ice-mode';
    return;
  }
  const status = p2pHandle.getNetworkStatus();
  const suffix = status.relayedCount > 0 ? ' (RELAYED)' : '';
  labelMeshStatus.textContent = `MESH: ${status.connectionCount} PEERS${suffix}`;
  labelMeshStatus.className = status.connectionCount > 0 ? 'badge badge-ice-mode connected' : 'badge badge-ice-mode';
}

function enableWorkspace() {
  if (chatInput) {
    chatInput.disabled = false;
    chatInput.placeholder = 'Type an encrypted message...';
  }
  if (btnSendMessage) btnSendMessage.disabled = false;
  if (fileInput) fileInput.disabled = false;
  if (statusBadge) {
    statusBadge.textContent = 'CONNECTED';
    statusBadge.className = 'badge connected';
  }
  logToCipherStream('P2P Data Channel open. Initiating authenticated key agreement...');
}

function disableWorkspace() {
  if (statsInterval) {
    clearInterval(statsInterval);
    statsInterval = null;
  }
  if (keepaliveInterval) {
    clearInterval(keepaliveInterval);
    keepaliveInterval = null;
  }
  if (chatInput) {
    chatInput.disabled = true;
    chatInput.placeholder = 'Establish WebRTC link to chat...';
  }
  if (btnSendMessage) btnSendMessage.disabled = true;
  if (fileInput) fileInput.disabled = true;
  if (btnRekeySession) btnRekeySession.disabled = true;
  if (statusBadge) {
    statusBadge.textContent = 'DISCONNECTED';
    statusBadge.className = 'badge';
  }
  if (securityIndicator) {
    securityIndicator.innerHTML = `
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      E2EE INACTIVE`;
    securityIndicator.style.color = 'var(--color-text-secondary)';
  }
  if (cryptoFingerprint) cryptoFingerprint.textContent = 'No keys exchanged yet';
  if (sessionEpochLabel) sessionEpochLabel.textContent = '1';
  isE2EEActive = false;
  secureSession = null;
  currentSafetyCode = null;
  isPeerVerified = false;
  updatePathBadge(null);
  updateVerificationUI();
}

// -----------------------------------------------------------------------------
// ICE & NETWORK SOVEREIGNTY SETTINGS
// -----------------------------------------------------------------------------

function updateRadioCardStyles() {
  document.querySelectorAll('.radio-card').forEach((card) => {
    const radio = card.querySelector('input[type="radio"]');
    if (radio && radio.checked) {
      card.classList.add('active');
      if (customIceInputs) {
        customIceInputs.style.display = radio.value === 'custom' ? 'flex' : 'none';
      }
    } else {
      card.classList.remove('active');
    }
  });
}

function openIceModal() {
  const targetRadio = document.querySelector(`input[name="ice-mode"][value="${currentIceMode}"]`);
  if (targetRadio) targetRadio.checked = true;
  if (customStunUrl) customStunUrl.value = customIceConfig.url || '';
  if (customStunUsername) customStunUsername.value = customIceConfig.username || '';
  if (customStunCredential) customStunCredential.value = customIceConfig.credential || '';
  updateRadioCardStyles();
  iceSettingsModal?.classList.add('active');
}

function closeIceModal() {
  iceSettingsModal?.classList.remove('active');
}

function saveIceSettings() {
  const selectedRadio = document.querySelector('input[name="ice-mode"]:checked');
  if (selectedRadio) {
    currentIceMode = selectedRadio.value;
    if (currentIceMode === 'custom') {
      customIceConfig.url = customStunUrl ? customStunUrl.value.trim() : '';
      customIceConfig.username = customStunUsername ? customStunUsername.value.trim() : '';
      customIceConfig.credential = customStunCredential ? customStunCredential.value.trim() : '';
    }
    saveIceConfig();
    updateIceModeBadge();
    closeIceModal();
    logToCipherStream(`Network Sovereignty updated: ICE mode set to [${ICE_PRESETS[currentIceMode]?.label || currentIceMode}].`);
  }
}

function updateIceModeBadge() {
  if (labelIceMode) {
    const label = ICE_PRESETS[currentIceMode] ? ICE_PRESETS[currentIceMode].label : 'Custom';
    labelIceMode.textContent = `ICE: ${label}`;
  }
}

function loadSavedIceConfig() {
  try {
    const saved = localStorage.getItem('aether_ice_config');
    if (saved) {
      const parsed = JSON.parse(saved);
      if (parsed.mode && ICE_PRESETS[parsed.mode]) currentIceMode = parsed.mode;
      if (parsed.custom) customIceConfig = parsed.custom;
    }
  } catch {
    // Ignore storage read errors
  }
  updateIceModeBadge();
}

function saveIceConfig() {
  try {
    localStorage.setItem('aether_ice_config', JSON.stringify({
      mode: currentIceMode,
      custom: customIceConfig
    }));
  } catch {
    // Ignore storage write errors
  }
}

function getEffectiveRtcConfig() {
  if (currentIceMode === 'airgap') return { iceServers: [] };
  if (currentIceMode === 'custom') {
    if (!customIceConfig.url) return { iceServers: ICE_PRESETS.community.servers };
    const serverObj = { urls: customIceConfig.url.trim() };
    if (customIceConfig.username) serverObj.username = customIceConfig.username.trim();
    if (customIceConfig.credential) serverObj.credential = customIceConfig.credential.trim();
    return { iceServers: [serverObj] };
  }
  if (ICE_PRESETS[currentIceMode]) {
    return { iceServers: ICE_PRESETS[currentIceMode].servers };
  }
  return { iceServers: ICE_PRESETS.community.servers };
}

// -----------------------------------------------------------------------------
// WEBRTC CONNECTION & HANDSHAKE (MANUAL + LIBP2P SIGNALING)
// -----------------------------------------------------------------------------

function createPeerConnection() {
  const rtcConfig = getEffectiveRtcConfig();
  localConnection = new RTCPeerConnection(rtcConfig);
  logToCipherStream(`PeerConnection initialized (ICE mode: ${currentIceMode}, servers: ${rtcConfig.iceServers.length}).`);

  localConnection.onconnectionstatechange = async () => {
    logToCipherStream(`WebRTC Connection State: ${localConnection.connectionState}`);

    if (localConnection.connectionState === 'connected') {
      if (reconnectTimeout) {
        clearTimeout(reconnectTimeout);
        reconnectTimeout = null;
        if (statusBadge) {
          statusBadge.textContent = 'CONNECTED';
          statusBadge.className = 'badge connected';
        }
        logToCipherStream('Reconnected successfully.');
        appendSystemMessage('Secure channel restored.');
      }
      if (!isE2EEActive) {
        enableWorkspace();
      }
      const pathInfo = await inspectConnectionPath(localConnection);
      updatePathBadge(pathInfo);
      if (!statsInterval) {
        statsInterval = setInterval(async () => {
          if (localConnection && localConnection.connectionState === 'connected') {
            updatePathBadge(await inspectConnectionPath(localConnection));
          }
        }, 5000);
      }
      if (!keepaliveInterval) {
        keepaliveInterval = setInterval(() => {
          if (isE2EEActive && dataChannel && dataChannel.readyState === 'open') {
            sendEncryptedPacket({ type: 'keepalive' }, true);
          }
        }, 15000);
      }
    } else if (localConnection.connectionState === 'disconnected') {
      if (statusBadge) {
        statusBadge.textContent = 'RECONNECTING';
        statusBadge.className = 'badge reconnecting';
      }
      if (p2pHandle) {
        attemptIceRestart(localConnection);
      }
      logToCipherStream('Link disconnected temporarily. Waiting for NAT/ICE recovery...');

      if (!reconnectTimeout) {
        reconnectTimeout = setTimeout(() => {
          disableWorkspace();
          appendSystemMessage('Secure channel lost (reconnection timeout).');
          reconnectTimeout = null;
        }, 20000);
      }
    } else if (localConnection.connectionState === 'failed' || localConnection.connectionState === 'closed') {
      if (reconnectTimeout) {
        clearTimeout(reconnectTimeout);
        reconnectTimeout = null;
      }
      if (statusBadge && localConnection.connectionState === 'failed') {
        statusBadge.textContent = 'FAILED';
        statusBadge.className = 'badge failed';
      }
      disableWorkspace();
      appendSystemMessage('Secure channel closed.');
    }
  };

  localConnection.oniceconnectionstatechange = () => {
    logToCipherStream(`ICE Connection State: ${localConnection.iceConnectionState}`);
  };
}

async function setupHost() {
  localRole = 'host';
  document.getElementById('session-setup').style.display = 'none';
  document.getElementById('host-step-1').style.display = 'block';
  document.getElementById('btn-reset-handshake').style.display = 'block';

  logToCipherStream('Setting up WebRTC Host...');
  createPeerConnection();

  dataChannel = localConnection.createDataChannel('aether-secure-channel', { ordered: true });
  dataChannel.bufferedAmountLowThreshold = 65536;
  setupDataChannelHandlers();

  try {
    await generateEcdhKeyPair();
    const offer = await localConnection.createOffer();
    await localConnection.setLocalDescription(offer);

    logToCipherStream('Gathering network routes (ICE Candidates)...');
    await waitForIceGathering(localConnection);

    const connectionPayload = {
      sdp: localConnection.localDescription.sdp,
      type: localConnection.localDescription.type
    };
    const code = await compressHandshake(JSON.stringify(connectionPayload));
    document.getElementById('local-offer-code').value = code;
    logToCipherStream('Host Handshake offer generated (compressed).');
  } catch (err) {
    logToCipherStream(`Host Setup Error: ${err.message}`);
  }
}

async function setupJoin() {
  localRole = 'joiner';
  document.getElementById('session-setup').style.display = 'none';
  document.getElementById('join-step-1').style.display = 'block';
  document.getElementById('btn-reset-handshake').style.display = 'block';

  logToCipherStream('Setting up WebRTC Joiner...');
  createPeerConnection();

  localConnection.ondatachannel = (event) => {
    dataChannel = event.channel;
    dataChannel.bufferedAmountLowThreshold = 65536;
    setupDataChannelHandlers();
  };

  await generateEcdhKeyPair();
}

async function acceptOffer() {
  const offerCodeRaw = document.getElementById('remote-offer-code').value.trim();
  if (!offerCodeRaw) {
    alert("Please paste the host's offer code first.");
    return;
  }

  try {
    const offerJsonString = await decompressHandshake(offerCodeRaw);
    const offerPayload = JSON.parse(offerJsonString);
    await localConnection.setRemoteDescription(new RTCSessionDescription(offerPayload));
    logToCipherStream('Remote offer description applied.');

    const answer = await localConnection.createAnswer();
    await localConnection.setLocalDescription(answer);

    logToCipherStream('Gathering network routes (ICE Candidates)...');
    document.getElementById('btn-accept-offer').disabled = true;
    await waitForIceGathering(localConnection);

    const answerPayload = {
      sdp: localConnection.localDescription.sdp,
      type: localConnection.localDescription.type
    };
    const answerCode = await compressHandshake(JSON.stringify(answerPayload));
    document.getElementById('local-answer-code').value = answerCode;
    document.getElementById('join-step-2').style.display = 'block';
    logToCipherStream('Joiner Handshake answer generated (compressed).');
  } catch (err) {
    logToCipherStream(`Accept Offer Error: ${err.message}`);
    alert('Invalid offer code. Please make sure you copied the full string.');
  }
}

async function finalizeHost() {
  const answerCodeRaw = document.getElementById('remote-answer-code').value.trim();
  if (!answerCodeRaw) {
    alert("Please paste the joiner's answer code first.");
    return;
  }

  try {
    const answerJsonString = await decompressHandshake(answerCodeRaw);
    const answerPayload = JSON.parse(answerJsonString);
    await localConnection.setRemoteDescription(new RTCSessionDescription(answerPayload));
    logToCipherStream('Remote answer description applied. Negotiating P2P path...');
    document.getElementById('btn-finalize-host').disabled = true;
  } catch (err) {
    logToCipherStream(`Finalize Connection Error: ${err.message}`);
    alert('Invalid answer code. Please make sure you copied the full string.');
  }
}

function resetHandshake() {
  if (localConnection) localConnection.close();
  disableWorkspace();

  document.getElementById('session-setup').style.display = 'block';
  document.getElementById('host-step-1').style.display = 'none';
  document.getElementById('join-step-1').style.display = 'none';
  document.getElementById('join-step-2').style.display = 'none';
  document.getElementById('btn-reset-handshake').style.display = 'none';
  document.getElementById('btn-finalize-host').disabled = false;
  document.getElementById('btn-accept-offer').disabled = false;
  document.getElementById('local-offer-code').value = '';
  document.getElementById('remote-answer-code').value = '';
  document.getElementById('remote-offer-code').value = '';
  document.getElementById('local-answer-code').value = '';

  logToCipherStream('Handshake state reset.');
}

// -----------------------------------------------------------------------------
// DATA CHANNEL & AUTHENTICATED E2EE PROTOCOL (PHASE 10)
// -----------------------------------------------------------------------------

function setupDataChannelHandlers() {
  dataChannel.onopen = () => {
    logToCipherStream('Data channel link opened.');
    sendPublicKey();
  };

  dataChannel.onclose = () => {
    logToCipherStream('Data channel link closed.');
    disableWorkspace();
    appendSystemMessage('Connection terminated.');
  };

  dataChannel.onmessage = async (event) => {
    try {
      const payload = JSON.parse(event.data);

      if (payload.type === 'aether-kex-v2') {
        await finalizeKeyAgreement(payload);
      } else if (payload.v === 2 && payload.ciphertextB64) {
        if (!isE2EEActive || !secureSession) {
          logToCipherStream('Dropped encrypted frame received prior to key agreement.');
          return;
        }
        logToCipherStream(`Ciphertext [epoch ${payload.epoch} seq ${payload.seq}]: ${payload.ciphertextB64.substring(0, 42)}...`, true);
        const data = await secureSession.decryptMessage(payload);
        await handleDecryptedMessage(data);
      }
    } catch (err) {
      logToCipherStream(`Data Channel Security Error: ${err.message}`);
    }
  };
}

async function generateEcdhKeyPair() {
  try {
    ecdhKeyPair = await generateEphemeralEcdh();
    localNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    logToCipherStream('Ephemeral ECDH P-256 keypair generated.');
  } catch (err) {
    logToCipherStream(`ECDH Keygen Error: ${err.message}`);
  }
}

async function ensureUnlockedIdentity() {
  if (localIdentity && !localIdentity.locked) return localIdentity;
  localIdentity = await loadOrCreateLocalIdentity();
  updateIdentityUI();
  return localIdentity;
}

async function sendPublicKey() {
  try {
    const id = await ensureUnlockedIdentity();
    if (!ecdhKeyPair) await generateEcdhKeyPair();
    const kex = await createAuthenticatedKeyExchange({
      identity: id,
      role: localRole,
      ecdhKeyPair,
      sessionNonce: localNonce,
      epoch: secureSession ? secureSession.epoch + 1 : 1
    });
    dataChannel.send(JSON.stringify(kex));
    logToCipherStream('Ed25519-signed ECDH public key transmitted.');
  } catch (err) {
    logToCipherStream(`Send Public Key Error: ${err.message}`);
  }
}

async function finalizeKeyAgreement(remoteKex) {
  try {
    const id = await ensureUnlockedIdentity();
    secureSession = await establishSecureSession({
      localIdentity: id,
      localRole,
      localEcdhKeyPair: ecdhKeyPair,
      localNonce,
      remoteKex,
      enforceTrustStore: true
    });

    currentSafetyCode = secureSession.safetyCode;
    isPeerVerified = secureSession.contactTrustState === 'verified';
    isE2EEActive = true;

    if (cryptoFingerprint) cryptoFingerprint.textContent = secureSession.fingerprint;
    if (sessionEpochLabel) sessionEpochLabel.textContent = String(secureSession.epoch);
    if (btnRekeySession) btnRekeySession.disabled = false;
    updateVerificationUI();

    logToCipherStream(`Authenticated HKDF-SHA256 E2EE active (Epoch ${secureSession.epoch}). Safety Code: ${currentSafetyCode}`);
    appendSystemMessage(`Authenticated E2EE established with ${remoteKex.peerId.slice(0, 12)}... Safety Code: ${currentSafetyCode}`);
  } catch (err) {
    logToCipherStream(`Key Exchange Error: ${err.message}`);
    appendSystemMessage(`Key agreement rejected: ${err.message}`);
  }
}

async function initiateSessionRekey() {
  if (!isE2EEActive || !secureSession || !dataChannel) return;
  try {
    const nextEcdh = await generateEphemeralEcdh();
    const nextNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    const id = await ensureUnlockedIdentity();
    const nextEpoch = secureSession.epoch + 1;
    const kex = await createAuthenticatedKeyExchange({
      identity: id,
      role: localRole,
      ecdhKeyPair: nextEcdh,
      sessionNonce: nextNonce,
      epoch: nextEpoch
    });
    await sendEncryptedPacket({ type: 'rekey-request', kex });
    ecdhKeyPair = nextEcdh;
    localNonce = nextNonce;
    logToCipherStream(`Initiated forward-secret rekey to Epoch ${nextEpoch}.`);
  } catch (err) {
    logToCipherStream(`Rekey failed: ${err.message}`);
  }
}

async function sendEncryptedPacket(dataObj, silent = false) {
  if (!isE2EEActive || !secureSession || !dataChannel) return;
  try {
    const envelope = await secureSession.encryptMessage(dataObj);
    dataChannel.send(JSON.stringify(envelope));
    if (!silent) {
      logToCipherStream(`Ciphertext sent [epoch ${envelope.epoch} seq ${envelope.seq}]: ${envelope.ciphertextB64.substring(0, 42)}...`, true);
    }
  } catch (err) {
    logToCipherStream(`Send Encryption Error: ${err.message}`);
  }
}

// -----------------------------------------------------------------------------
// CHAT & INTEGRITY-VERIFIED FILE SHARING
// -----------------------------------------------------------------------------

async function handleDecryptedMessage(data) {
  if (data.type === 'keepalive') {
    return;
  } else if (data.type === 'chat') {
    appendChatMessage('remote', data.content);
  } else if (data.type === 'file-meta') {
    fileTransferMgr.registerIncomingMeta(data);
    createTransferItem(data.fileId, data.name, 'Receiving (SHA-256 checking)');
    logToCipherStream(`Incoming file: ${data.name} (${data.size} bytes, sha256=${data.sha256.slice(0, 12)}...)`);
  } else if (data.type === 'file-chunk') {
    await handleIncomingFileChunk(data);
  } else if (data.type === 'file-resume-request') {
    for (const idx of data.missingIndices || []) {
      const chunkPacket = await fileTransferMgr.getOutgoingChunkPacket(data.fileId, idx);
      await sendEncryptedPacket(chunkPacket);
    }
  } else if (data.type === 'rekey-request' && data.kex) {
    const nextEcdh = await generateEphemeralEcdh();
    const nextNonce = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
    const id = await ensureUnlockedIdentity();
    const ackKex = await createAuthenticatedKeyExchange({
      identity: id,
      role: localRole,
      ecdhKeyPair: nextEcdh,
      sessionNonce: nextNonce,
      epoch: data.kex.epoch
    });
    await sendEncryptedPacket({ type: 'rekey-ack', kex: ackKex });
    const res = await secureSession.rekeyEpoch({
      newLocalEcdhKeyPair: nextEcdh,
      newLocalNonce: nextNonce,
      newRemoteKex: data.kex
    });
    currentSafetyCode = res.safetyCode;
    if (sessionEpochLabel) sessionEpochLabel.textContent = String(res.epoch);
    updateVerificationUI();
    logToCipherStream(`Session rekeyed to Epoch ${res.epoch}.`);
  } else if (data.type === 'rekey-ack' && data.kex) {
    const res = await secureSession.rekeyEpoch({
      newLocalEcdhKeyPair: ecdhKeyPair,
      newLocalNonce: localNonce,
      newRemoteKex: data.kex
    });
    currentSafetyCode = res.safetyCode;
    if (sessionEpochLabel) sessionEpochLabel.textContent = String(res.epoch);
    updateVerificationUI();
    logToCipherStream(`Session rekeyed to Epoch ${res.epoch}.`);
  }
}

function appendChatMessage(sender, content) {
  if (!chatMessages) return;
  const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  const bubble = document.createElement('div');
  bubble.className = `message-bubble ${sender}`;

  const textNode = document.createElement('div');
  textNode.textContent = content;

  const meta = document.createElement('div');
  meta.className = 'msg-meta';

  const timeSpan = document.createElement('span');
  timeSpan.textContent = time;

  const lockSpan = document.createElement('span');
  lockSpan.className = 'lock-icon';
  lockSpan.innerHTML = `
    <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
    Encrypted`;

  meta.appendChild(timeSpan);
  meta.appendChild(lockSpan);
  bubble.appendChild(textNode);
  bubble.appendChild(meta);

  chatMessages.appendChild(bubble);
  chatMessages.scrollTop = chatMessages.scrollHeight;
}

chatForm?.addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = chatInput.value.trim();
  if (!text) return;

  chatInput.value = '';
  appendChatMessage('local', text);
  await sendEncryptedPacket({ type: 'chat', content: text });
});

fileInput?.addEventListener('change', () => {
  const file = fileInput.files[0];
  if (file) sendFile(file);
});

fileDropZone?.addEventListener('dragover', (e) => {
  e.preventDefault();
  fileDropZone.classList.add('active');
});

fileDropZone?.addEventListener('dragleave', () => {
  fileDropZone.classList.remove('active');
});

fileDropZone?.addEventListener('drop', (e) => {
  e.preventDefault();
  fileDropZone.classList.remove('active');
  if (!isE2EEActive) return;
  const file = e.dataTransfer.files[0];
  if (file) sendFile(file);
});

async function sendFile(file) {
  logToCipherStream(`Preparing SHA-256 verified transfer: ${file.name} (${file.size} bytes)`);
  const fileId = uint8ToHex(globalThis.crypto.getRandomValues(new Uint8Array(6)));
  const fileBytes = new Uint8Array(await file.arrayBuffer());
  const meta = await fileTransferMgr.prepareOutgoingFile(fileBytes, {
    fileId,
    name: file.name,
    mimeType: file.type || 'application/octet-stream'
  });

  const transferItem = createTransferItem(fileId, file.name, 'Sending');
  const progressFill = transferItem.querySelector('.transfer-progress-fill');

  await sendEncryptedPacket(meta);

  for (let idx = 0; idx < meta.totalChunks; idx++) {
    if (dataChannel.bufferedAmount > 65536) {
      await new Promise((resolve) => {
        dataChannel.onbufferedamountlow = () => {
          dataChannel.onbufferedamountlow = null;
          resolve();
        };
      });
    }
    const packet = await fileTransferMgr.getOutgoingChunkPacket(fileId, idx);
    await sendEncryptedPacket(packet);
    const progress = Math.round(((idx + 1) / meta.totalChunks) * 100);
    progressFill.style.width = `${progress}%`;
  }

  progressFill.classList.add('completed');
  transferItem.querySelector('.transfer-info span').textContent = 'Completed (SHA-256)';
  logToCipherStream(`File transfer complete: ${file.name}`);
}

async function handleIncomingFileChunk(chunk) {
  const res = await fileTransferMgr.receiveIncomingChunk(chunk);
  const safeId = String(chunk.fileId).replace(/[^a-zA-Z0-9_-]/g, '');
  const transferItem = document.getElementById(`transfer-${safeId}`);
  if (!transferItem) return;

  const progressFill = transferItem.querySelector('.transfer-progress-fill');
  if (progressFill) progressFill.style.width = `${res.progress}%`;

  if (res.done && res.verified) {
    progressFill?.classList.add('completed');
    const statusSpan = transferItem.querySelector('.transfer-info span');
    if (statusSpan) statusSpan.textContent = 'Verified SHA-256';

    const fileBlob = new Blob([res.bytes], { type: res.meta.mimeType || 'application/octet-stream' });
    const downloadUrl = URL.createObjectURL(fileBlob);

    const downloadBtn = document.createElement('a');
    downloadBtn.href = downloadUrl;
    downloadBtn.download = res.meta.name;
    downloadBtn.className = 'file-download-btn';
    downloadBtn.textContent = `Download ${res.meta.name} (Verified)`;
    transferItem.appendChild(downloadBtn);
    logToCipherStream(`File verified (SHA-256): ${res.meta.name}`);
  }
}

function createTransferItem(id, name, status) {
  const safeId = String(id).replace(/[^a-zA-Z0-9_-]/g, '');
  const item = document.createElement('div');
  item.className = 'transfer-item';
  item.id = `transfer-${safeId}`;

  const infoDiv = document.createElement('div');
  infoDiv.className = 'transfer-info';

  const nameDiv = document.createElement('div');
  nameDiv.className = 'transfer-name';
  nameDiv.textContent = name;

  const statusSpan = document.createElement('span');
  statusSpan.textContent = status;

  infoDiv.appendChild(nameDiv);
  infoDiv.appendChild(statusSpan);

  const progressBar = document.createElement('div');
  progressBar.className = 'transfer-progress-bar';

  const progressFill = document.createElement('div');
  progressFill.className = 'transfer-progress-fill';
  progressBar.appendChild(progressFill);

  item.appendChild(infoDiv);
  item.appendChild(progressBar);

  transferList?.appendChild(item);
  return item;
}

// -----------------------------------------------------------------------------
// VERIFICATION, IDENTITY VAULT & MESH CONTROLS
// -----------------------------------------------------------------------------

function updateVerificationUI() {
  if (safetyCodeNumber) safetyCodeNumber.textContent = currentSafetyCode || '------';
  if (btnToggleVerifyPeer) {
    btnToggleVerifyPeer.disabled = !isE2EEActive;
    btnToggleVerifyPeer.textContent = isPeerVerified ? 'Peer Identity Verified (Click to Revoke)' : 'Mark Peer Identity as Verified';
    btnToggleVerifyPeer.className = isPeerVerified ? 'btn btn-primary btn-verify' : 'btn btn-secondary btn-verify';
  }
  if (safetyVerificationBadge) {
    if (!isE2EEActive) {
      safetyVerificationBadge.className = 'safety-badge-status unverified';
      safetyVerificationBadge.innerHTML = 'AWAITING KEY EXCHANGE';
    } else if (isPeerVerified) {
      safetyVerificationBadge.className = 'safety-badge-status verified';
      safetyVerificationBadge.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg> VERIFIED SECURE`;
    } else {
      safetyVerificationBadge.className = 'safety-badge-status unverified';
      safetyVerificationBadge.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg> UNVERIFIED PEER`;
    }
  }
  if (securityIndicator && isE2EEActive) {
    if (isPeerVerified) {
      securityIndicator.innerHTML = `
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--color-success)" stroke-width="2.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg>
        E2EE VERIFIED`;
      securityIndicator.style.color = 'var(--color-success)';
    } else {
      securityIndicator.innerHTML = `
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="var(--color-warning)" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
        E2EE (UNVERIFIED)`;
      securityIndicator.style.color = 'var(--color-warning)';
    }
  }
}

function togglePeerVerification() {
  if (!isE2EEActive) return;
  isPeerVerified = !isPeerVerified;
  updateVerificationUI();
  logToCipherStream(isPeerVerified
    ? `Peer verified! Anti-MITM safety code ${currentSafetyCode} confirmed.`
    : 'Peer verification revoked.');
}

async function openIdentityModal() {
  await ensureUnlockedIdentity().catch(() => {});
  updateIdentityUI();
  identityVaultModal?.classList.add('active');
}

async function handleExportIdentity() {
  const pass = identityPassphraseInput?.value || '';
  if (pass.length < 8) {
    alert('Enter a passphrase of at least 8 characters to encrypt your identity export.');
    return;
  }
  const id = await ensureUnlockedIdentity();
  const bundle = await exportEncryptedIdentity(id, pass);
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `aether-id-${id.peerId.slice(0, 10)}.aether-id.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  logToCipherStream('Encrypted Ed25519 identity bundle exported.');
}

async function handleImportIdentity(evt) {
  const file = evt.target.files?.[0];
  if (!file) return;
  const pass = identityPassphraseInput?.value || '';
  try {
    const bundle = JSON.parse(await file.text());
    const imported = await importEncryptedIdentity(bundle, pass);
    await persistLocalIdentity(imported);
    localIdentity = imported;
    updateIdentityUI();
    logToCipherStream(`Imported identity: ${imported.peerId}`);
    appendSystemMessage(`Active cryptographic identity switched to ${imported.peerId}`);
  } catch (err) {
    alert(`Identity import failed: ${err.message}`);
  }
}

async function handleRotateIdentity() {
  const id = await ensureUnlockedIdentity();
  const { identity: nextId, certificate } = await rotateIdentityKey(id);
  localIdentity = nextId;
  updateIdentityUI();
  const blob = new Blob([JSON.stringify(certificate, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `aether-rotation-${nextId.peerId.slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  logToCipherStream(`Identity key rotated to ${nextId.peerId}. Signed rotation certificate exported.`);
}

async function handleExportAuditData() {
  const contacts = await getAllRecords('contacts');
  const exportObj = {
    exportedAt: new Date().toISOString(),
    localPeerId: localIdentity?.peerId || null,
    localFingerprint: localIdentity?.fingerprint || null,
    trustedContacts: contacts
  };
  const blob = new Blob([JSON.stringify(exportObj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'aether-public-metadata.json';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function handleWipeLocalVault() {
  await clearAllVaultData();
  localStorage.clear();
  localIdentity = null;
  await ensureUnlockedIdentity();
  logToCipherStream('Local vault wiped and fresh cryptographic identity generated.');
}

async function openMeshModal() {
  const cfg = await loadNetworkConfig();
  if (meshBootstrapInput) {
    meshBootstrapInput.value = (cfg.bootstrapNodes || []).map((n) => n.multiaddr || n).join('\n');
  }
  if (meshRelayInput) {
    meshRelayInput.value = (cfg.relayNodes || []).map((n) => n.multiaddr || n).join('\n');
  }
  meshSettingsModal?.classList.add('active');
}

async function startLibp2pMesh(networkConfig) {
  if (p2pHandle) {
    await p2pHandle.stopNode();
    p2pHandle = null;
  }
  const [{ createAetherNode }, { createDiscoveryManager }, { registerLibp2pSignaling }] = await Promise.all([
    import('./network/p2pNode.js'),
    import('./network/discoveryManager.js'),
    import('./network/libp2pSignaling.js')
  ]);
  const id = await ensureUnlockedIdentity();
  p2pHandle = await createAetherNode({
    identity: id,
    networkConfig,
    rtcConfiguration: getEffectiveRtcConfig(),
    enableDht: true,
    enablePubSub: true,
    onPeerConnect: () => updateMeshUI(),
    onPeerDisconnect: () => updateMeshUI()
  });
  discoveryMgr = createDiscoveryManager({ node: p2pHandle.node, identity: id });

  await registerLibp2pSignaling(p2pHandle.node, id, async (signal) => {
    if (signal.type === 'webrtc-offer') {
      localRole = 'joiner';
      await generateEcdhKeyPair();
      const { pc, responseBody } = await handleIncomingWebRtcOffer({
        offerSignal: signal,
        rtcConfig: getEffectiveRtcConfig(),
        onDataChannel: (ch) => {
          dataChannel = ch;
          setupDataChannelHandlers();
        },
        onPathInspected: (pathInfo) => updatePathBadge(pathInfo)
      });
      localConnection = pc;
      return responseBody;
    }
    return { type: 'signal-ack' };
  });

  if (btnAnnounceRendezvous) btnAnnounceRendezvous.disabled = false;
  updateMeshUI();
  logToCipherStream(`Libp2p node started as ${id.peerId}`);
}

async function handleSaveAndStartMesh() {
  const bootstrapNodes = (meshBootstrapInput?.value || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((multiaddr) => ({ multiaddr, label: 'User Bootstrap', enabled: true }));
  const relayNodes = (meshRelayInput?.value || '')
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((multiaddr) => ({ multiaddr, label: 'User Relay', enabled: true }));

  const cfg = await saveNetworkConfig({ bootstrapNodes, relayNodes });
  meshSettingsModal?.classList.remove('active');
  await startLibp2pMesh(cfg);
}

async function handleStopMesh() {
  if (p2pHandle) {
    await p2pHandle.stopNode();
    p2pHandle = null;
    discoveryMgr = null;
    if (btnAnnounceRendezvous) btnAnnounceRendezvous.disabled = true;
    updateMeshUI();
    logToCipherStream('Libp2p mesh disconnected.');
  }
}

async function handleDialLibp2pPeer() {
  const target = remotePeerTargetInput?.value.trim();
  if (!target) return;
  if (!p2pHandle) {
    const cfg = await loadNetworkConfig();
    await startLibp2pMesh(cfg);
  }
  try {
    const dialRes = await p2pHandle.dialWithFailover(target);
    const targetPeerId = dialRes.connection.remotePeer.toString();
    localRole = 'host';
    await generateEcdhKeyPair();
    const { pc, channel } = await initiateWebRtcViaLibp2p({
      node: p2pHandle.node,
      identity: localIdentity,
      targetPeerId,
      rtcConfig: getEffectiveRtcConfig(),
      onDataChannel: (ch) => {
        dataChannel = ch;
        setupDataChannelHandlers();
      },
      onConnectionState: (state) => {
        if (state === 'connected') enableWorkspace();
      },
      onPathInspected: (pathInfo) => updatePathBadge(pathInfo)
    });
    localConnection = pc;
    dataChannel = channel;
    logToCipherStream(`Libp2p WebRTC signaling initiated with ${targetPeerId}`);
  } catch (err) {
    logToCipherStream(`Libp2p dial failed: ${err.message}`);
  }
}

async function handleJoinRendezvous() {
  const secret = rendezvousRoomSecretInput?.value.trim();
  if (!secret || secret.length < 6) {
    alert('Rendezvous secret must be at least 6 characters.');
    return;
  }
  if (!p2pHandle) {
    const cfg = await loadNetworkConfig();
    await startLibp2pMesh(cfg);
  }
  activeRendezvousSecret = secret;
  activeRendezvousTopic = await discoveryMgr.joinRendezvous(secret, (peer) => {
    if (!rendezvousPeerList) return;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'rendezvous-peer-btn';
    btn.textContent = `Dial ${peer.peerId.slice(0, 16)}...`;
    btn.addEventListener('click', () => {
      if (remotePeerTargetInput) remotePeerTargetInput.value = peer.multiaddrs[0] || peer.peerId;
      handleDialLibp2pPeer();
    });
    rendezvousPeerList.appendChild(btn);
  });
  logToCipherStream(`Joined blinded rendezvous topic: ${activeRendezvousTopic}`);
}

async function handleAnnounceRendezvous() {
  if (!discoveryMgr || !activeRendezvousSecret) return;
  await discoveryMgr.announceToRendezvous(activeRendezvousSecret);
  logToCipherStream('Signed presence announced on blinded rendezvous topic.');
}

// EXPORT VAULT AS AIR-GAPPED STANDALONE HTML FILE
async function exportStandaloneVault() {
  try {
    logToCipherStream('Generating standalone single-file vault...');
    const baseHref = window.location.href.split('#')[0];
    const htmlUrl = baseHref.endsWith('.html') ? baseHref : new URL('./index.html', baseHref).href;
    const htmlRes = await fetch(htmlUrl);
    let htmlText = await htmlRes.text();

    const styleLinks = Array.from(document.querySelectorAll('link[rel="stylesheet"][href]'));
    for (const link of styleLinks) {
      const rawHref = link.getAttribute('href');
      const cssRes = await fetch(new URL(rawHref, baseHref).href);
      const cssText = (await cssRes.text()).replace(/<\/style>/gi, '<\\/style>');
      const escapedHref = rawHref.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      htmlText = htmlText.replace(
        new RegExp(`<link[^>]*href=["']${escapedHref}["'][^>]*>`, 'i'),
        `<style>\n${cssText}\n</style>`
      );
    }

    const scriptTags = Array.from(document.querySelectorAll('script[src]'));
    for (const sTag of scriptTags) {
      const rawSrc = sTag.getAttribute('src');
      const jsRes = await fetch(new URL(rawSrc, baseHref).href);
      const jsText = (await jsRes.text()).replace(/<\/script>/gi, '<\\/script>');
      const isModule = sTag.getAttribute('type') === 'module';
      const escapedSrc = rawSrc.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      htmlText = htmlText.replace(
        new RegExp(`<script[^>]*src=["']${escapedSrc}["'][^>]*><\\/script>`, 'i'),
        `<script${isModule ? ' type="module"' : ''}>\n${jsText}\n</script>`
      );
    }

    htmlText = htmlText.replace(/<link[^>]*rel=["'](?:manifest|modulepreload)["'][^>]*>\s*/gi, '');

    const blob = new Blob([htmlText], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aether-vault-standalone.html';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    logToCipherStream('Standalone single-file vault exported successfully.');
    appendSystemMessage('Offline Vault generated! You can run this single .html file completely air-gapped.');
  } catch (err) {
    logToCipherStream(`Export failed: ${err.message}`);
    alert('Could not export standalone file automatically: ' + err.message);
  }
}

// Initial bootstrap
loadSavedIceConfig();
updateVerificationUI();
updatePathBadge(null);
updateMeshUI();

if (typeof window !== 'undefined' && !window.__AETHER_SKIP_IDENTITY_BOOT__) {
  loadActiveLocalIdentity()
    .then((existing) => existing || loadOrCreateLocalIdentity())
    .then((id) => {
      localIdentity = id;
      updateIdentityUI();
    })
    .catch(() => {
      // Non-fatal in restricted/test environments; lazily initialized on demand
    });
}

if ('serviceWorker' in navigator && window.location.protocol.startsWith('http')) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('./sw.js').then(() => {
      logToCipherStream('Offline PWA service worker registered.');
    }).catch(() => {});
  });
}

export {
  createPeerConnection,
  enableWorkspace,
  disableWorkspace,
  logToCipherStream,
  appendSystemMessage,
  copyText,
  getEffectiveRtcConfig,
  saveIceSettings,
  createTransferItem,
  uint8ToBase64,
  base64ToUint8,
  setupHost,
  compressHandshake,
  decompressHandshake,
  exportStandaloneVault,
  updatePathBadge,
  updateIdentityUI,
  updateMeshUI
};
