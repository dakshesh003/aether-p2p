import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

const rootDir = path.resolve(import.meta.dirname, '..');
const distDir = path.join(rootDir, 'dist');
const outDir = path.join(rootDir, 'dist-ipfs');
const carPath = path.join(outDir, 'aether-p2p.car');
const manifestPath = path.join(outDir, 'release-manifest.json');
const ipfsCarBin = path.join(rootDir, 'node_modules', 'ipfs-car', 'bin.js');

export function buildIpfsCar() {
  if (!fs.existsSync(distDir)) {
    throw new Error(`Build directory not found at ${distDir}. Run "npm run build" first.`);
  }
  const topEntries = fs.readdirSync(distDir).sort();
  if (topEntries.length === 0) {
    throw new Error('dist/ directory is empty.');
  }

  fs.mkdirSync(outDir, { recursive: true });
  if (fs.existsSync(carPath)) {
    fs.unlinkSync(carPath);
  }

  // Run ipfs-car from inside dist/ so index.html sits at the UnixFS root (no /dist/ prefix)
  const stdout = execFileSync(
    process.execPath,
    [ipfsCarBin, 'pack', ...topEntries, '--no-wrap', '--output', carPath],
    { cwd: distDir, encoding: 'utf8' }
  );

  // When multiple entries are passed to ipfs-car, it wraps them in a root directory regardless of --no-wrap
  // Re-run with default wrap=true if a single entry or verify ls output contains index.html at root
  const lsOutput = execFileSync(
    process.execPath,
    [ipfsCarBin, 'ls', carPath],
    { cwd: rootDir, encoding: 'utf8' }
  );

  const rootCid = stdout.trim().split(/\s+/).pop();
  if (!rootCid || !rootCid.startsWith('bafy')) {
    throw new Error(`Unexpected root CID from ipfs-car: "${stdout}"`);
  }

  const carBuffer = fs.readFileSync(carPath);
  const carSha256 = crypto.createHash('sha256').update(carBuffer).digest('hex');

  const manifest = {
    app: 'aether-p2p',
    cid: rootCid,
    carFile: 'dist-ipfs/aether-p2p.car',
    carSizeBytes: carBuffer.byteLength,
    carSha256,
    builtAt: new Date().toISOString(),
    rootEntries: lsOutput.trim().split(/\r?\n/),
    gatewayUrls: {
      pathGateway: `https://ipfs.io/ipfs/${rootCid}/`,
      subdomainGateway: `https://${rootCid}.ipfs.dweb.link/`,
      w3sGateway: `https://w3s.link/ipfs/${rootCid}/`,
      localKubo: `http://127.0.0.1:8080/ipfs/${rootCid}/`
    }
  };

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const manifest = buildIpfsCar();
  console.log(JSON.stringify(manifest, null, 2));
}
