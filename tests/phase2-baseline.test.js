import { describe, it, expect, beforeEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { webcrypto } from 'node:crypto';

const rootDir = path.resolve(import.meta.dirname, '..');
const htmlContent = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');

async function loadAppInJsdom() {
  vi.resetModules();
  document.documentElement.innerHTML = htmlContent;

  const createdPeerConnections = [];
  class MockDataChannel {
    constructor(label) {
      this.label = label;
      this.readyState = 'open';
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this.sent = [];
    }
    send(msg) {
      this.sent.push(msg);
    }
    close() {
      this.readyState = 'closed';
    }
  }

  class MockRTCPeerConnection {
    constructor(config) {
      this.config = config;
      this.iceGatheringState = 'complete';
      this.connectionState = 'new';
      this.iceConnectionState = 'new';
      this.localDescription = null;
      this.remoteDescription = null;
      this.channels = [];
      createdPeerConnections.push(this);
    }
    createDataChannel(label) {
      const ch = new MockDataChannel(label);
      this.channels.push(ch);
      return ch;
    }
    async createOffer() {
      return { type: 'offer', sdp: 'v=0\r\no=- 123 2 IN IP4 127.0.0.1\r\n' };
    }
    async createAnswer() {
      return { type: 'answer', sdp: 'v=0\r\no=- 456 2 IN IP4 127.0.0.1\r\n' };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    addEventListener() {}
    removeEventListener() {}
    close() {
      this.connectionState = 'closed';
    }
  }

  globalThis.RTCPeerConnection = MockRTCPeerConnection;
  globalThis.RTCSessionDescription = function (d) { return d; };
  globalThis.alert = vi.fn();

  Object.defineProperty(window, 'crypto', {
    value: webcrypto,
    configurable: true
  });
  Object.defineProperty(globalThis, 'crypto', {
    value: webcrypto,
    configurable: true
  });

  const app = await import('../src/main.js');
  return { app, createdPeerConnections };
}

describe('Phase 2: Baseline Restoration & Security Fixes', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('restores all missing runtime functions from c176656 regression', async () => {
    const { app } = await loadAppInJsdom();
    expect(typeof app.createPeerConnection).toBe('function');
    expect(typeof app.enableWorkspace).toBe('function');
    expect(typeof app.disableWorkspace).toBe('function');
    expect(typeof app.logToCipherStream).toBe('function');
    expect(typeof app.appendSystemMessage).toBe('function');
    expect(typeof app.copyText).toBe('function');
  });

  it('wires getEffectiveRtcConfig into createPeerConnection across ICE modes', async () => {
    const { app, createdPeerConnections } = await loadAppInJsdom();
    app.createPeerConnection();
    expect(createdPeerConnections[0].config.iceServers.length).toBe(4);

    document.querySelector('input[name="ice-mode"][value="airgap"]').checked = true;
    app.saveIceSettings();
    app.createPeerConnection();
    expect(createdPeerConnections[1].config.iceServers).toEqual([]);
  });

  it('neutralizes XSS payloads in incoming file metadata names', async () => {
    const { app } = await loadAppInJsdom();
    const xssName = '<img src=x onerror="window.__xss=1">';
    const item = app.createTransferItem('file123', xssName, 'Receiving');
    expect(item.querySelector('img')).toBeNull();
    expect(item.querySelector('.transfer-name').textContent).toBe(xssName);
    expect(window.__xss).toBeUndefined();
  });

  it('encodes and decodes large buffers (>256KB) without stack overflow', async () => {
    const { app } = await loadAppInJsdom();
    const large = new Uint8Array(262144);
    for (let i = 0; i < large.length; i++) large[i] = i & 0xff;
    const b64 = app.uint8ToBase64(large);
    const decoded = app.base64ToUint8(b64);
    expect(decoded.length).toBe(large.length);
    expect(decoded[0]).toBe(0);
    expect(decoded[262143]).toBe(255);
  });

  it('removes inline onclick handlers from index.html for strict CSP', () => {
    expect(htmlContent).not.toMatch(/onclick=/i);
    const headersFile = fs.readFileSync(path.join(rootDir, '_headers'), 'utf8');
    const vercelFile = fs.readFileSync(path.join(rootDir, 'vercel.json'), 'utf8');
    expect(headersFile).not.toMatch(/script-src[^;]*'unsafe-inline'/);
    expect(vercelFile).not.toMatch(/script-src[^;]*'unsafe-inline'/);
  });

  it('host setup generates a compressed offer without ReferenceError', async () => {
    const { app } = await loadAppInJsdom();
    await app.setupHost();
    const offerVal = document.getElementById('local-offer-code').value;
    expect(offerVal.length).toBeGreaterThan(10);
    const jsonStr = await app.decompressHandshake(offerVal);
    const parsed = JSON.parse(jsonStr);
    expect(parsed.type).toBe('offer');
    expect(parsed.sdp).toContain('v=0');
  });
});
