import { describe, it, expect, beforeEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { webcrypto } from 'node:crypto';

const rootDir = path.resolve(import.meta.dirname, '..');
const htmlContent = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
const cssContent = fs.readFileSync(path.join(rootDir, 'styles.css'), 'utf8');

async function loadUiApp() {
  vi.resetModules();
  window.__AETHER_SKIP_IDENTITY_BOOT__ = true;
  document.documentElement.innerHTML = htmlContent;

  globalThis.RTCPeerConnection = class {
    constructor(cfg) { this.config = cfg; this.iceGatheringState = 'complete'; }
    createDataChannel() { return { bufferedAmountLowThreshold: 0 }; }
    addEventListener() {}
    removeEventListener() {}
    close() {}
  };
  globalThis.RTCSessionDescription = function (d) { return d; };
  Object.defineProperty(window, 'crypto', { value: webcrypto, configurable: true });
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });

  return await import('../src/main.js');
}

describe('Phase 11: Interface Indicators & Visual Identity Preservation', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('preserves original Supercut-inspired palette and typography tokens in styles.css', () => {
    expect(cssContent).toContain('--color-bg-base: #000000');
    expect(cssContent).toContain('--color-bg-surface: #100E0E');
    expect(cssContent).toContain('--color-accent: #FF0055');
    expect(cssContent).toContain('--color-text-primary: #FDFFF0');
  });

  it('renders clear direct-vs-relayed path indicators and RTT details', async () => {
    const app = await loadUiApp();
    const pathBadge = document.getElementById('path-mode-badge');
    const pathDetails = document.getElementById('inspector-path-details');

    expect(pathBadge.textContent).toBe('PATH: IDLE');

    app.updatePathBadge({ pathType: 'direct-host', isRelayed: false, localType: 'host', remoteType: 'host', rttMs: 12 });
    expect(pathBadge.textContent).toBe('PATH: DIRECT (HOST)');
    expect(pathBadge.className).toContain('connected');
    expect(pathDetails.textContent).toContain('DIRECT-HOST');

    app.updatePathBadge({ pathType: 'relayed-turn', isRelayed: true, localType: 'relay', remoteType: 'srflx', rttMs: 85 });
    expect(pathBadge.textContent).toBe('PATH: RELAYED (TURN)');
    expect(pathBadge.className).toContain('relayed');
    expect(pathDetails.textContent).toContain('RELAYED-TURN');
    expect(pathDetails.textContent).toContain('85ms');
  });

  it('includes Identity Vault and Mesh Infrastructure modals and controls', async () => {
    await loadUiApp();
    expect(document.getElementById('identity-vault-modal')).not.toBeNull();
    expect(document.getElementById('mesh-settings-modal')).not.toBeNull();
    expect(document.getElementById('btn-rekey-session')).not.toBeNull();
    expect(document.getElementById('btn-dial-libp2p-peer')).not.toBeNull();
    expect(document.getElementById('btn-join-rendezvous')).not.toBeNull();
  });
});
