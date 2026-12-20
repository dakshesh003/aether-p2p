import fs from 'node:fs';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');
const releaseManifestPath = path.join(rootDir, 'dist-ipfs', 'release-manifest.json');
const ipnsManifestPath = path.join(rootDir, 'dist-ipfs', 'ipns-manifest.json');
const defaultConfigPath = path.join(rootDir, 'deploy', 'ipns-config.example.json');
const localConfigPath = path.join(rootDir, 'deploy', 'ipns-config.json');

export function loadIpnsConfig() {
  const cfgFile = fs.existsSync(localConfigPath) ? localConfigPath : defaultConfigPath;
  const cfg = JSON.parse(fs.readFileSync(cfgFile, 'utf8'));
  if (process.env.KUBO_RPC_URLS) {
    cfg.kuboRpcUrls = process.env.KUBO_RPC_URLS.split(',').map((u) => u.trim()).filter(Boolean);
  }
  if (process.env.IPNS_KEY_NAME) {
    cfg.keyName = process.env.IPNS_KEY_NAME.trim();
  }
  return cfg;
}

async function ensureKuboKey(rpcBase, keyName) {
  const listRes = await fetch(`${rpcBase}/api/v0/key/list`, { method: 'POST' });
  if (!listRes.ok) {
    throw new Error(`Kubo key/list HTTP ${listRes.status}: ${await listRes.text()}`);
  }
  const listJson = await listRes.json();
  const existing = (listJson.Keys || []).find((k) => k.Name === keyName);
  if (existing) return existing.Id;

  const genRes = await fetch(
    `${rpcBase}/api/v0/key/gen?arg=${encodeURIComponent(keyName)}&type=ed25519`,
    { method: 'POST' }
  );
  if (!genRes.ok) {
    throw new Error(`Kubo key/gen HTTP ${genRes.status}: ${await genRes.text()}`);
  }
  const genJson = await genRes.json();
  return genJson.Id;
}

export async function publishIpns({ dryRun = false, cidOverride = null, configOverride = null } = {}) {
  const cfg = configOverride || loadIpnsConfig();
  let cid = cidOverride;
  if (!cid) {
    if (!fs.existsSync(releaseManifestPath)) {
      throw new Error('dist-ipfs/release-manifest.json missing. Run "npm run build && npm run ipfs:car" first.');
    }
    cid = JSON.parse(fs.readFileSync(releaseManifestPath, 'utf8')).cid;
  }

  if (dryRun) {
    return {
      dryRun: true,
      targetCid: cid,
      keyName: cfg.keyName,
      lifetime: cfg.lifetime,
      ttl: cfg.ttl,
      kuboRpcUrls: cfg.kuboRpcUrls,
      dnsLinkRecord: `${cfg.dnsLinkDomain} TXT "dnslink=/ipfs/${cid}"`
    };
  }

  const published = [];
  const errors = [];

  for (const rpcUrl of cfg.kuboRpcUrls) {
    const base = rpcUrl.replace(/\/+$/, '');
    try {
      const keyId = await ensureKuboKey(base, cfg.keyName);
      const url =
        `${base}/api/v0/name/publish` +
        `?arg=${encodeURIComponent('/ipfs/' + cid)}` +
        `&key=${encodeURIComponent(cfg.keyName)}` +
        `&lifetime=${encodeURIComponent(cfg.lifetime || '720h')}` +
        `&ttl=${encodeURIComponent(cfg.ttl || '15m')}`;
      const res = await fetch(url, { method: 'POST' });
      if (!res.ok) {
        throw new Error(`Kubo name/publish HTTP ${res.status}: ${await res.text()}`);
      }
      const data = await res.json();
      published.push({
        rpcUrl: base,
        ipnsName: data.Name || keyId,
        value: data.Value || `/ipfs/${cid}`
      });
    } catch (err) {
      errors.push({ rpcUrl: base, error: err.message });
    }
  }

  if (published.length === 0) {
    const err = new Error(`IPNS publish failed on all ${cfg.kuboRpcUrls.length} node(s).`);
    err.details = errors;
    throw err;
  }

  const primaryName = published[0].ipnsName;
  const manifest = {
    ipnsName: primaryName,
    keyName: cfg.keyName,
    targetCid: cid,
    value: `/ipfs/${cid}`,
    lifetime: cfg.lifetime,
    ttl: cfg.ttl,
    publishedAt: new Date().toISOString(),
    dnsLinkTxt: `dnslink=/ipfs/${cid}`,
    ipnsGatewayUrls: (cfg.gateways || []).map((gw) => `${gw.replace(/\/+$/, '')}/ipns/${primaryName}/`),
    publishedNodes: published,
    errors
  };

  fs.mkdirSync(path.dirname(ipnsManifestPath), { recursive: true });
  fs.writeFileSync(ipnsManifestPath, JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const dryRun = process.argv.includes('--dry-run');
  publishIpns({ dryRun })
    .then((res) => console.log(JSON.stringify(res, null, 2)))
    .catch((err) => {
      if (err.details) console.error(JSON.stringify(err.details, null, 2));
      console.error(err.message);
      process.exit(1);
    });
}
