import fs from 'node:fs';
import path from 'node:path';
import { loadIpnsConfig } from './ipns-publish.mjs';

const rootDir = path.resolve(import.meta.dirname, '..');
const ipnsManifestPath = path.join(rootDir, 'dist-ipfs', 'ipns-manifest.json');

export async function verifyIpns({ ipnsNameArg = null, expectedCidArg = null, configOverride = null } = {}) {
  const cfg = configOverride || loadIpnsConfig();
  const manifest = fs.existsSync(ipnsManifestPath)
    ? JSON.parse(fs.readFileSync(ipnsManifestPath, 'utf8'))
    : null;

  const ipnsName = ipnsNameArg || manifest?.ipnsName;
  const expectedCid = expectedCidArg || manifest?.targetCid;
  if (!ipnsName) {
    throw new Error('No IPNS name provided and dist-ipfs/ipns-manifest.json not found.');
  }

  const resolutions = [];

  for (const rpcUrl of cfg.kuboRpcUrls || []) {
    const base = rpcUrl.replace(/\/+$/, '');
    try {
      const res = await fetch(
        `${base}/api/v0/name/resolve?arg=${encodeURIComponent(ipnsName)}`,
        { method: 'POST', signal: AbortSignal.timeout(8000) }
      );
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = await res.json();
      const resolvedPath = json.Path || '';
      const matches = expectedCid ? resolvedPath === `/ipfs/${expectedCid}` : resolvedPath.startsWith('/ipfs/');
      resolutions.push({ source: base, type: 'kubo-rpc', resolvedPath, matches });
    } catch (err) {
      resolutions.push({ source: base, type: 'kubo-rpc', resolvedPath: null, matches: false, error: err.message });
    }
  }

  for (const endpoint of cfg.delegatedRoutingEndpoints || []) {
    const base = endpoint.replace(/\/+$/, '');
    try {
      const res = await fetch(`${base}/routing/v1/ipns/${encodeURIComponent(ipnsName)}`, {
        headers: { Accept: 'application/vnd.ipfs.ipns-record' },
        signal: AbortSignal.timeout(8000)
      });
      resolutions.push({
        source: base,
        type: 'delegated-routing-v1',
        status: res.status,
        matches: res.ok
      });
    } catch (err) {
      resolutions.push({
        source: base,
        type: 'delegated-routing-v1',
        status: 0,
        matches: false,
        error: err.message
      });
    }
  }

  const healthyCount = resolutions.filter((r) => r.matches).length;
  return { ipnsName, expectedCid, healthyCount, resolutions };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  verifyIpns({ ipnsNameArg: process.argv[2], expectedCidArg: process.argv[3] })
    .then((res) => console.log(JSON.stringify(res, null, 2)))
    .catch((err) => {
      console.error(err.message);
      process.exit(1);
    });
}
