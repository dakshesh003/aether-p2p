import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { buildIpfsCar } from '../scripts/build-ipfs-car.mjs';

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');
const ipfsCarBin = path.join(rootDir, 'node_modules', 'ipfs-car', 'bin.js');

describe('Phase 3: IPFS Content-Addressed Build & Gateway Compatibility', () => {
  it('builds dist/ with relative ./ paths (no root-absolute URLs) for IPFS subpath gateways', () => {
    const viteBin = path.join(rootDir, 'node_modules', 'vite', 'bin', 'vite.js');
    execFileSync(process.execPath, [viteBin, 'build'], { cwd: rootDir, stdio: 'pipe' });

    const distHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
    expect(distHtml).toContain('./assets/');
    expect(distHtml).toContain('./manifest.json');
    expect(distHtml).not.toMatch(/(?:href|src)=["']\/assets\//i);
    expect(distHtml).not.toMatch(/(?:href|src)=["']\/manifest\.json/i);

    expect(fs.existsSync(path.join(distDir, 'sw.js'))).toBe(true);
    expect(fs.existsSync(path.join(distDir, 'manifest.json'))).toBe(true);
    expect(fs.existsSync(path.join(distDir, '_headers'))).toBe(true);
  });

  it('packs dist/ into a verifiable CAR archive with index.html at UnixFS root and deterministic CIDv1', () => {
    const manifest = buildIpfsCar();
    expect(manifest.cid).toMatch(/^bafy/);
    expect(manifest.carSizeBytes).toBeGreaterThan(1000);
    expect(manifest.rootEntries.some((entry) => entry === 'index.html' || entry.endsWith('/index.html'))).toBe(true);

    // Unpack CAR with hash verification to temporary directory and confirm byte-for-byte parity
    const tmpUnpack = fs.mkdtempSync(path.join(os.tmpdir(), 'aether-car-verify-'));
    try {
      execFileSync(
        process.execPath,
        [ipfsCarBin, 'unpack', path.join(rootDir, manifest.carFile), '--verify', '--output', tmpUnpack],
        { cwd: rootDir, stdio: 'pipe' }
      );
      const unpackedEntries = fs.readdirSync(tmpUnpack);
      // ipfs-car unpack writes root directory contents or root CID dir depending on root wrapper
      const rootDirCandidate = fs.existsSync(path.join(tmpUnpack, 'index.html'))
        ? tmpUnpack
        : path.join(tmpUnpack, unpackedEntries[0]);
      const unpackedHtml = fs.readFileSync(path.join(rootDirCandidate, 'index.html'));
      const originalHtml = fs.readFileSync(path.join(distDir, 'index.html'));
      expect(Buffer.compare(unpackedHtml, originalHtml)).toBe(0);
    } finally {
      fs.rmSync(tmpUnpack, { recursive: true, force: true });
    }
  });
});
