# Security & Threat Model

## Threat Model

Aether assumes an untrusted network and hosting environment:

- **Hosting & Gateways**: Public gateways or static hosts can disappear or attempt to serve tampered bundles unless content-addressed (IPFS CID) or run locally (`Offline Vault` / local Kubo node).
- **Signaling & Relays**: Bootstrap nodes, DHT peers, GossipSub forwarders, and Circuit Relay v2 / TURN servers can inspect connection metadata and drop or replay frames, but must never read plaintext or forge peer identities.
- **Connected Peers**: A peer may attempt active MITM key substitution, ciphertext reflection, packet replay, filename XSS, or mid-transfer chunk corruption.
- **Local Origin**: Browser `localStorage` and unencrypted IndexedDB entries are origin-bound (not encrypted at rest unless a user supplies a vault passphrase via `persistLocalIdentity(identity, passphrase)`); strict CSP (`script-src 'self' blob:`, `connect-src 'self' wss: https:`) and passphrase-encrypted `.aether-id.json` exports protect key material.
- **Replay Protection**: Session packets use a 128-packet sliding window; KEX envelopes, libp2p signaling envelopes, and rendezvous announcements enforce a 5-minute TTL + bounded per-peer nonce replay cache.
- **Relay & TURN Hygiene**: `relay-node/server.mjs` enforces `0o600` POSIX permissions on `relay-key.pb` and bounded Circuit Relay v2 data/duration limits; CoTURN operators must set a fresh `static-auth-secret` before starting TURN.

## Cryptographic Design

- **Key Separation**:
  - `Ed25519` (`@libp2p/crypto`): Signs handshake key-exchange envelopes, discovery announcements, and key rotation certificates. Derives the libp2p `PeerId`. Never used for bulk symmetric encryption.
  - `ECDH P-256` (Web Crypto): Ephemeral per-session and per-epoch key agreement.
  - `HKDF-SHA256`: Derives distinct `hostToJoiner`, `joinerToHost`, and 6-digit Safety Code material from the ECDH shared secret and sorted `PeerId`s + session nonces.
  - `AES-GCM-256`: Encrypts chat/file payloads with deterministic `[epoch || seq]` 12-byte IVs and AAD (`aether-v2:<senderPeerId>:<epoch>:<seq>:<msgType>`), rejecting replays outside a 128-packet sliding window.
  - `PBKDF2-SHA256` (210,000 iterations) + `AES-GCM-256`: Encrypts exported `.aether-id.json` identity backups.
- **File Integrity**: Transfers verify per-chunk and whole-file SHA-256 digests before surfacing a download link, and render filenames safely via `textContent`.

## Dependency Policy

No blockchain/token dependencies. Core networking uses `libp2p` (`^3.5.6`) with `@libp2p/noise`, `@libp2p/yamux`, `@libp2p/websockets`, `@libp2p/webrtc`, `@libp2p/circuit-relay-v2`, `@libp2p/bootstrap`, `@libp2p/identify`, `@libp2p/ping`, `@libp2p/kad-dht`, and `@libp2p/gossipsub`.
