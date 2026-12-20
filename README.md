# Aether P2P

Serverless, end-to-end encrypted browser communication and file-sharing application built on WebRTC, Web Crypto, `js-libp2p`, and IPFS/IPNS.

Aether stores no messages on central servers, requires no accounts, and works across four distribution modes: a local dev server, static IPFS/IPNS gateways, any self-hosted web server, or a single air-gapped HTML file (`Offline Vault`).

## Features

- **Direct & Relayed WebRTC**: Browser-to-browser DataChannels with live `RTCPeerConnection.getStats()` path reporting (`DIRECT (HOST)`, `DIRECT (STUN)`, or `RELAYED (TURN)`), plus manual compressed SDP copy-paste for air-gapped setups.
- **Authenticated E2EE**: Ephemeral ECDH (P-256) signed by local Ed25519 identity keys, `HKDF-SHA256` directional key separation (`txKey` / `rxKey`), deterministic epoch+counter AES-GCM-256 nonces with AAD, a 128-packet replay window, and forward-secret epoch rekeying.
- **Resilient File Transfers**: Concurrent 16 KB chunked transfers with per-chunk and whole-file SHA-256 verification and missing-chunk resume requests.
- **User-Controlled Identity**: Local Ed25519 keys stored in IndexedDB (`PeerId`-compatible), passphrase-encrypted `.aether-id.json` backup/restore (`PBKDF2-SHA256` + `AES-GCM-256`), and dual-signed key rotation certificates.
- **Optional `js-libp2p` Mesh & Discovery**: Noise + Yamux over WebSockets, WebRTC, and Circuit Relay v2; Kademlia DHT peer routing; and opt-in blinded GossipSub rendezvous topics (`aether/rv/v2/<sha256>`). Zero mandatory creator servers.

## Usage

```bash
npm install
npm run dev          # Local development server
npm run build        # Relative-path production bundle in dist/
npm run ipfs:car     # Pack dist/ into dist-ipfs/aether-p2p.car and compute CIDv1
npm run relay:start  # Run an independent libp2p Circuit Relay v2 + DHT + GossipSub node
npm test             # Run the automated test suite
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security & Threat Model](docs/SECURITY_AUDIT.md)
- [IPFS & IPNS Deployment](docs/IPFS_IPNS_DEPLOYMENT.md)
- [Node Operator Guide](docs/NODE_OPERATOR_GUIDE.md)
- [Self-Hosting](docs/SELF_HOSTING.md)
- [Decentralization Boundaries](docs/DECENTRALIZATION_ASSESSMENT.md)
