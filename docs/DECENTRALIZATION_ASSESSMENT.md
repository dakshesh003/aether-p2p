# Decentralization Boundaries & Verification

Aether has no central database, no user accounts, and no hardcoded creator-controlled signaling or relay servers. At the same time, browser networking imposes real physical boundaries that are documented plainly here:

## What Is Fully Decentralized

- **Application Distribution**: Vite builds with `base: './'` into `dist/` and packs deterministically into `dist-ipfs/aether-p2p.car` (`scripts/build-ipfs-car.mjs`), operable across independent IPFS nodes, IPNS pointers, DNSLink, static mirrors, or the single-file `Offline Vault` export.
- **Identity & Trust**: Ed25519 keys are generated locally in IndexedDB, never transmitted remotely, and authenticated via TOFU + out-of-band Safety Codes + dual-signed key rotation certificates.
- **End-to-End Encryption**: Authenticated ECDH + HKDF directional keys + replay protection execute strictly inside browser Web Crypto APIs.
- **Discovery & Relay Failover**: Peers can dial manually via compressed SDP, via Kademlia DHT, via opt-in blinded GossipSub rendezvous topics, or through any operator-configured Circuit Relay v2 pool (`relay-node/server.mjs`).

## Practical Operational Constraints

1. **Browser Socket Restrictions**: Browsers cannot listen directly on raw TCP/UDP ports. Automated discovery (without manual SDP copy-paste) requires at least one reachable WebSocket/TLS (`wss://`) bootstrap or Circuit Relay v2 node—either community-operated or self-hosted.
2. **Symmetric NATs Require TURN**: Direct WebRTC succeeds on LAN (`host`) and cone NATs (`srflx`), whereas symmetric NATs or UDP-blocked firewalls require a TURN relay (`CoTURN`) or Circuit Relay v2. The header badge (`#path-mode-badge`) explicitly distinguishes `DIRECT (HOST/STUN)` from `RELAYED (TURN)`.
3. **IPFS Pinning & IPNS TTL**: Unpinned IPFS blocks are garbage-collected by nodes, and IPNS DHT records expire if not republished. Maintain at least two independent pins (`deploy/ipfs-targets.example.json`) and a republish cron (`deploy/ipns-config.example.json`).

## Test Coverage

All core guarantees—IPFS CAR parity, multi-node IPNS failover, Ed25519 identity persistence & rotation, MITM/replay/reflection rejection, multi-relay failover, and interrupted-transfer SHA-256 recovery—are verified by the automated suite in `tests/`.
