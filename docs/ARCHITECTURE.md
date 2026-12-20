# Aether P2P — System Architecture

## 1. Layered Architecture

1. **Presentation & Offline PWA Layer**
   - [index.html](index.html), [styles.css](styles.css), [public/manifest.json](public/manifest.json), [public/sw.js](public/sw.js).
   - Scope-isolated Service Worker (`aether-p2p-v2-<scopeHash>`) prevents cache collisions when multiple CIDs are served under a shared `/ipfs/` gateway origin, using network-first navigation for IPNS freshness and cache-first for immutable hashed assets.
   - Single-file **Offline Vault** exporter in [src/main.js](src/main.js) bundles live CSS/JS inline into a standalone `.html` file operable completely offline (`file://`).

2. **Identity & Local Persistence Layer**
   - [src/identity/storage.js](src/identity/storage.js): IndexedDB (`aether-p2p-vault`) storing `identities`, `contacts`, and `settings` with in-memory fallback.
   - [src/identity/identityManager.js](src/identity/identityManager.js): Local Ed25519 keypair generation, `PeerId` derivation, domain-separated signing (`aether-v2-sig:`), PBKDF2-SHA256 (210,000 iterations) + AES-GCM-256 identity bundle export/import, 32-byte recovery seed export/import, and dual-signed key rotation certificates.

3. **Cryptographic Session & File Transfer Layer**
   - [src/crypto/sessionCrypto.js](src/crypto/sessionCrypto.js): Ephemeral ECDH P-256 signed by Ed25519 identity -> HKDF-SHA256 directional `txKey`/`rxKey` + 6-digit Safety Code -> AES-GCM-256 with epoch/counter IV, AAD, 128-packet sliding replay window, and epoch rekeying.
   - [src/crypto/fileTransfer.js](src/crypto/fileTransfer.js): Multi-file state map, 16KB chunking, per-chunk and whole-file SHA-256 integrity checks, and missing-chunk resume tracking.

4. **Decentralized Networking, Discovery & Relay Layer**
   - [src/network/networkConfig.js](src/network/networkConfig.js): User-configurable bootstrap/relay multiaddrs and discovery toggles.
   - [src/network/p2pNode.js](src/network/p2pNode.js): `js-libp2p` browser node (`webSockets`, `webRTC`, `circuitRelayTransport`, `noise`, `yamux`, `identify`, `ping`, `kadDHT`, `gossipsub`, `bootstrap`) with failover dialing and exponential-backoff reconnection.
   - [src/network/discoveryManager.js](src/network/discoveryManager.js): Kademlia DHT peer lookup (`findPeerViaDht`) and opt-in blinded GossipSub rendezvous (`aether/rv/v2/<sha256_prefix>`) with signed announcements.
   - [src/network/libp2pSignaling.js](src/network/libp2pSignaling.js): Authenticated WebRTC offer/answer signaling over `/aether/signal/2.0.0` (supports `runOnLimitedConnection: true` across Circuit Relay v2).
   - [src/network/webrtcTransport.js](src/network/webrtcTransport.js): Direct & STUN/TURN WebRTC DataChannel lifecycle, `RTCPeerConnection.getStats()` path classification, ICE restart, and air-gapped compressed manual SDP handshake.
   - [src/network/relayManager.js](src/network/relayManager.js) & [relay-node/server.mjs](relay-node/server.mjs): Multi-relay health probing, automatic failover, and self-hostable Circuit Relay v2 + DHT + GossipSub server.

## 2. Production Dependencies

| Package | Role |
| --- | --- |
| `libp2p` (`^3.5.6`) | Core modular P2P stack |
| `@libp2p/crypto` (`^5.2.1`), `@libp2p/peer-id` (`^6.0.19`) | Ed25519 keys & `PeerId` derivation |
| `@libp2p/noise` (`^17.0.13`), `@libp2p/yamux` (`^8.0.13`) | Transport encryption & stream muxing |
| `@libp2p/websockets` (`^10.1.29`), `@libp2p/webrtc` (`^8.0.2`), `@libp2p/circuit-relay-v2` (`^4.2.20`) | Browser-compatible transports & relays |
| `@libp2p/bootstrap` (`^12.0.41`), `@libp2p/identify` (`^4.1.21`), `@libp2p/ping` (`^3.1.20`) | Bootstrap, peer identification & liveness |
| `@libp2p/kad-dht` (`^16.4.14`), `@libp2p/gossipsub` (`^17.2.7`) | Distributed peer routing & blinded pubsub |
| `@multiformats/multiaddr` (`^13.0.3`), `@noble/hashes` (`^2.5.1`) | Multiaddr parsing & hashing utilities |
