# Aether P2P

Aether P2P is a peer-to-peer chat and file-sharing app that runs entirely in the browser. It uses WebRTC for direct connections, Web Crypto for end-to-end encryption, `js-libp2p` for optional decentralized discovery and relaying, and IPFS for hosting.

There is no backend database, no login server, and no account system.

## Where to Run It

- **Live on IPFS**: `https://ipfs.filebase.io/ipfs/bafybeib745hjad2etvctpywv6ozzl2nd2az4ablstopavyec7xcqgnm24e/`
  *(Note: Pinata's public gateway blocks free-tier HTML with `ERR_ID:00023`; use `ipfs.filebase.io`, your own local Kubo node, or any gateway that serves `text/html` for the CID above.)*
- **Air-gapped single HTML file**: Download `aether-vault-standalone.html` from [GitHub Releases](https://github.com/dakshesh003/aether-p2p/releases/tag/v2.0.0) (or click **Offline Vault** in the app header) and open it directly from disk.
- **Local IPFS archive**: Download `aether-p2p.car` from Releases and import it into Kubo:
  ```bash
  ipfs dag import --pin-roots aether-p2p.car
  ipfs daemon
  ```

## Local Installation

Requires Node.js 20+ and npm.

```bash
git clone https://github.com/dakshesh003/aether-p2p.git
cd aether-p2p
npm install
npm run dev
```

Open the local URL shown by Vite in two browser tabs or two devices on the same network.

Other useful commands:

```bash
npm run build            # Build production static files into dist/
npm run build:standalone # Generate dist-ipfs/aether-vault-standalone.html
npm run preview          # Preview the production dist/ build locally
npm run ipfs:car         # Pack dist/ into dist-ipfs/aether-p2p.car
npm test                 # Run the full test suite (11 files, 41 tests)
```

## How to Connect Two Peers

### 1. Manual Handshake (No servers needed)

Works over LAN, VPNs, or across the internet using any messenger to swap the handshake text.

1. **Host**: Click **Host Session**. Copy the `aether:z:...` offer code and send it to your peer.
2. **Joiner**: Click **Join Session**, paste the offer, click **Process Offer & Generate Answer**, and send the answer code back.
3. **Host**: Paste the answer code and click **Establish Connection**.
4. **Verify**: Check the 6-digit Safety Code over voice or in person, then click **Mark Peer Identity as Verified**.

### 2. Libp2p Dial & Blinded Rendezvous (Automated signaling)

If you don't want to copy-paste SDP strings, connect both browsers to at least one libp2p WebSocket (`wss://`) relay node:

1. Click **MESH: STANDALONE** in the top bar.
2. Paste one or more relay/bootstrap multiaddrs (e.g. `/dns4/relay.yourdomain.org/tcp/443/wss/p2p/12D3KooW...`) and click **Save & Start Mesh**.
3. Either paste your peer's `PeerId` (`12D3KooW...`) into **Decentralized P2P Dial** or enter a shared secret (at least 6 characters) and click **Join Blinded Room** -> **Announce Self**.
4. Click the discovered peer to negotiate WebRTC automatically over Noise-encrypted libp2p streams.

### Direct vs. Relayed Connections

The **PATH** badge in the header inspects `RTCPeerConnection.getStats()` so you always know how traffic is flowing:
- `PATH: DIRECT (HOST)` — direct local/LAN peer connection
- `PATH: DIRECT (STUN)` — direct P2P after NAT hole-punching
- `PATH: RELAYED (TURN)` — traffic is passing through a TURN relay (required on strict symmetric NATs)

You can switch STUN/TURN modes anytime via the **ICE** button in the header (Community Mesh, Zero STUN air-gapped, Self-Hosted CoTURN, or Google STUN).

## Identity & Key Management

On first load, Aether generates an Ed25519 keypair locally in IndexedDB and derives your `PeerId`. Private keys never leave your device.

Click **ID: ...** in the header to:
- **Export Encrypted ID**: Save a passphrase-encrypted `.aether-id.json` backup (`PBKDF2-SHA256` + `AES-GCM-256`).
- **Import Encrypted ID**: Restore your identity on another browser or device.
- **Rotate Identity Key**: Generate a new Ed25519 identity and download a dual-signed rotation certificate.
- **Wipe Local Vault**: Clear IndexedDB and `localStorage` and start fresh.

Inside an active chat, you can click **Rekey Session** in the Cryptographic Inspector to roll forward to a new ephemeral ECDH key epoch.

## Self-Hosting on IPFS & Running Your Own Relay

To build and pin your own IPFS copy:

```bash
npm run build
npm run ipfs:car
PINATA_JWT="your_jwt" npm run ipfs:deploy -- --min-pins=1
```

To run your own independent libp2p Circuit Relay v2 + DHT + GossipSub node (put Caddy or Nginx with TLS `wss://` in front of port `9090` for browser clients):

```bash
AETHER_RELAY_PORT=9090 \
AETHER_RELAY_KEY_PATH=./relay-node/data/relay-key.pb \
AETHER_RELAY_ANNOUNCE="/dns4/relay.yourdomain.org/tcp/443/wss" \
npm run relay:start
```

## Further Docs

- [Architecture](docs/ARCHITECTURE.md)
- [Security & Threat Model](docs/SECURITY_AUDIT.md)
- [IPFS & IPNS Deployment](docs/IPFS_IPNS_DEPLOYMENT.md)
- [Node Operator Guide](docs/NODE_OPERATOR_GUIDE.md)
- [Self-Hosting](docs/SELF_HOSTING.md)
- [Decentralization Boundaries](docs/DECENTRALIZATION_ASSESSMENT.md)
