# IPFS & IPNS Deployment Guide

IPFS does **not** guarantee permanent availability automatically: unpinned content is garbage-collected by nodes. Aether enforces multi-node replication and periodic IPNS re-publishing.

## 1. Build Content-Addressed CAR Archive

```bash
npm run build
npm run ipfs:car
```

Outputs:
- `dist/` — Relative-asset (`base: './'`) static bundle compatible with `/ipfs/<cid>/` path gateways and `<cid>.ipfs.<gateway>` subdomain gateways.
- `dist-ipfs/aether-p2p.car` — Verifiable Content-Addressed Archive with `index.html` at the UnixFS root.
- `dist-ipfs/release-manifest.json` — Root CIDv1 (`bafy...`), CAR SHA-256, and gateway URLs.

## 2. Multi-Node & Multi-Provider Pinning

Copy `deploy/ipfs-targets.example.json` to `deploy/ipfs-targets.json` and configure at least two independent targets (e.g. a self-hosted Kubo node + an external Pinning Services API / Pinata):

```bash
export KUBO_RPC_URLS="http://127.0.0.1:5001,https://your-second-kubo-rpc.org"
export PINATA_JWT="your_optional_jwt"
npm run ipfs:deploy
```

Verify gateway accessibility:

```bash
npm run ipfs:verify
```

## 3. IPNS Persistent Addressing & Republishing

Copy `deploy/ipns-config.example.json` to `deploy/ipns-config.json`.

```bash
npm run ipns:publish
npm run ipns:verify
```

- **IPNS Record Lifetime**: Configured to `720h` (30 days) with `ttl: 15m`. Operators **must** schedule a cron job (recommended every 12 hours) running `npm run ipns:publish` so DHT IPNS records never expire.
- **Key Custody**: Private IPNS signing keys live inside the operator's Kubo keystore (`keyName: aether-p2p-release`) and are never committed to Git. Anyone can fork and publish under their own IPNS key or DNSLink TXT record (`_dnslink.<domain> TXT "dnslink=/ipfs/<cid>"`).
