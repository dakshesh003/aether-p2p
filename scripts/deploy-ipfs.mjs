import fs from 'node:fs';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');
const manifestPath = path.join(rootDir, 'dist-ipfs', 'release-manifest.json');
const carPath = path.join(rootDir, 'dist-ipfs', 'aether-p2p.car');
const defaultTargetsPath = path.join(rootDir, 'deploy', 'ipfs-targets.example.json');
const localTargetsPath = path.join(rootDir, 'deploy', 'ipfs-targets.json');

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const minPinsArg = args.find((a) => a.startsWith('--min-pins='));
const minPinsOverride = minPinsArg ? Number(minPinsArg.split('=')[1]) : null;

function loadTargets() {
  const targetFile = fs.existsSync(localTargetsPath) ? localTargetsPath : defaultTargetsPath;
  const cfg = JSON.parse(fs.readFileSync(targetFile, 'utf8'));

  if (process.env.KUBO_RPC_URLS) {
    cfg.kuboNodes = process.env.KUBO_RPC_URLS.split(',')
      .map((u, idx) => ({ name: `env-kubo-${idx + 1}`, rpcUrl: u.trim(), enabled: true }))
      .filter((n) => n.rpcUrl);
  }
  return cfg;
}

async function importCarToKubo(node, cid, carBytes) {
  const base = node.rpcUrl.replace(/\/+$/, '');
  const form = new FormData();
  form.append('file', new Blob([carBytes], { type: 'application/vnd.ipld.car' }), 'aether-p2p.car');

  const importRes = await fetch(`${base}/api/v0/dag/import?pin-roots=true`, {
    method: 'POST',
    body: form
  });
  if (!importRes.ok) {
    throw new Error(`Kubo dag/import HTTP ${importRes.status}: ${await importRes.text()}`);
  }

  const pinRes = await fetch(`${base}/api/v0/pin/add?arg=${encodeURIComponent(cid)}`, {
    method: 'POST'
  });
  if (!pinRes.ok) {
    throw new Error(`Kubo pin/add HTTP ${pinRes.status}: ${await pinRes.text()}`);
  }
  return { provider: node.name, type: 'kubo', cid, status: 'pinned' };
}

function collectFiles(dir, base = dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectFiles(full, base));
    } else if (entry.isFile()) {
      out.push({ full, rel: path.relative(base, full).replace(/\\/g, '/') });
    }
  }
  return out;
}

async function pinViaPinata(service, cid, token) {
  const distDir = path.join(rootDir, 'dist');
  if (fs.existsSync(distDir)) {
    const files = collectFiles(distDir);
    const form = new FormData();
    const folderName = 'aether-p2p';
    for (const f of files) {
      const bytes = fs.readFileSync(f.full);
      form.append('file', new Blob([bytes]), `${folderName}/${f.rel}`);
    }
    form.append('pinataOptions', JSON.stringify({ cidVersion: 1 }));
    form.append('pinataMetadata', JSON.stringify({ name: `aether-p2p-${cid.slice(0, 12)}` }));

    const uploadRes = await fetch('https://api.pinata.cloud/pinning/pinFileToIPFS', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}` },
      body: form
    });
    if (!uploadRes.ok) {
      throw new Error(`Pinata upload HTTP ${uploadRes.status}: ${await uploadRes.text()}`);
    }
    const json = await uploadRes.json();
    return { provider: service.name, type: 'pinata', cid: json.IpfsHash || cid, status: 'pinned' };
  }

  const res = await fetch(service.endpoint, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`
    },
    body: JSON.stringify({
      hashToPin: cid,
      pinataMetadata: { name: `aether-p2p-${cid.slice(0, 12)}` }
    })
  });
  if (!res.ok) {
    throw new Error(`Pinata HTTP ${res.status}: ${await res.text()}`);
  }
  return { provider: service.name, type: 'pinata', cid, status: 'pinned' };
}

async function pinViaPsa(service, cid, token) {
  const base = service.endpoint.replace(/\/+$/, '');
  const res = await fetch(`${base}/pins`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`
    },
    body: JSON.stringify({
      cid,
      name: `aether-p2p-${cid.slice(0, 12)}`
    })
  });
  if (!res.ok) {
    throw new Error(`PSA HTTP ${res.status}: ${await res.text()}`);
  }
  return { provider: service.name, type: 'psa', cid, status: 'queued_or_pinned' };
}

export async function deployIpfs() {
  if (!fs.existsSync(manifestPath) || !fs.existsSync(carPath)) {
    throw new Error('CAR artifact missing. Run "npm run build && npm run ipfs:car" first.');
  }

  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const carBytes = fs.readFileSync(carPath);
  const targets = loadTargets();
  const minReplicas = minPinsOverride ?? targets.minReplicas ?? 1;

  const results = [];
  const errors = [];

  const activeKubo = (targets.kuboNodes || []).filter((n) => n.enabled);
  const activePinners = (targets.pinningServices || []).filter((s) => s.enabled || (s.tokenEnv && process.env[s.tokenEnv]));

  if (dryRun) {
    return {
      dryRun: true,
      cid: manifest.cid,
      plannedKuboNodes: activeKubo.map((n) => n.rpcUrl),
      plannedPinningServices: activePinners.map((s) => s.name),
      minReplicas
    };
  }

  for (const node of activeKubo) {
    try {
      results.push(await importCarToKubo(node, manifest.cid, carBytes));
    } catch (err) {
      errors.push({ provider: node.name, error: err.message });
    }
  }

  for (const service of activePinners) {
    const token = service.tokenEnv ? process.env[service.tokenEnv] : '';
    if (!token) {
      errors.push({ provider: service.name, error: `Missing env token ${service.tokenEnv}` });
      continue;
    }
    try {
      if (service.type === 'pinata') {
        results.push(await pinViaPinata(service, manifest.cid, token));
      } else {
        results.push(await pinViaPsa(service, manifest.cid, token));
      }
    } catch (err) {
      errors.push({ provider: service.name, error: err.message });
    }
  }

  const report = {
    cid: manifest.cid,
    replicasSucceeded: results.length,
    minReplicasRequired: minReplicas,
    results,
    errors
  };

  if (results.length < minReplicas) {
    const err = new Error(`Replication threshold not met (${results.length}/${minReplicas}).`);
    err.report = report;
    throw err;
  }

  return report;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  deployIpfs()
    .then((report) => console.log(JSON.stringify(report, null, 2)))
    .catch((err) => {
      if (err.report) console.error(JSON.stringify(err.report, null, 2));
      console.error(err.message);
      process.exit(1);
    });
}
