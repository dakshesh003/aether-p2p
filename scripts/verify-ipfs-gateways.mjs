import fs from 'node:fs';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');
const manifestPath = path.join(rootDir, 'dist-ipfs', 'release-manifest.json');
const defaultTargetsPath = path.join(rootDir, 'deploy', 'ipfs-targets.example.json');

export async function verifyGateways(cidArg) {
  const manifest = fs.existsSync(manifestPath)
    ? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    : null;
  const cid = cidArg || manifest?.cid;
  if (!cid) {
    throw new Error('No CID provided and dist-ipfs/release-manifest.json not found.');
  }

  const cfg = JSON.parse(fs.readFileSync(defaultTargetsPath, 'utf8'));
  const gateways = process.env.IPFS_GATEWAYS
    ? process.env.IPFS_GATEWAYS.split(',').map((g) => g.trim()).filter(Boolean)
    : cfg.gateways;

  const checks = await Promise.all(
    gateways.map(async (gw) => {
      const url = `${gw.replace(/\/+$/, '')}/ipfs/${cid}/index.html`;
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(8000) });
        const body = res.ok ? await res.text() : '';
        const validHtml = res.ok && body.includes('Aether P2P');
        return { gateway: gw, url, status: res.status, validHtml };
      } catch (err) {
        return { gateway: gw, url, status: 0, validHtml: false, error: err.message };
      }
    })
  );

  return { cid, healthyCount: checks.filter((c) => c.validHtml).length, checks };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  verifyGateways(process.argv[2])
    .then((res) => console.log(JSON.stringify(res, null, 2)))
    .catch((err) => {
      console.error(err.message);
      process.exit(1);
    });
}
