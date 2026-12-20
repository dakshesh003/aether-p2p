# Independent Node Operator Guide

Third parties can operate completely independent discovery, bootstrap, DHT, GossipSub rendezvous, Circuit Relay v2, and STUN/TURN infrastructure for Aether P2P without permission from the original creator.

## 1. Running an Independent Aether Libp2p Relay & Bootstrap Node

### Direct Node.js Execution (behind TLS/WSS reverse proxy such as Caddy/Nginx)

```bash
AETHER_RELAY_PORT=9090 \
AETHER_RELAY_KEY_PATH=./relay-node/data/relay-key.pb \
AETHER_RELAY_ANNOUNCE="/dns4/relay.yourdomain.org/tcp/443/wss" \
npm run relay:start
```

The node prints its deterministic `peerId` and full multiaddrs (e.g. `/dns4/relay.yourdomain.org/tcp/443/wss/p2p/12D3KooW...`). Users paste that multiaddr into **Mesh & Relays** in the Aether UI.

### Docker Compose + CoTURN (TURN/STUN + Libp2p Relay)

1. Edit `relay-node/coturn.conf.example` with a strong `static-auth-secret`, your `realm`, and TLS certificate paths.
2. Update `AETHER_RELAY_ANNOUNCE` in `relay-node/docker-compose.example.yml`.
3. Launch both services:

```bash
docker compose -f relay-node/docker-compose.example.yml up -d
```

4. Note on TLS for Browsers: Browsers loading Aether over `https://` cannot dial unencrypted `ws://` relays (mixed-content restriction). Always terminate TLS (`wss://` on port 443) via Caddy/Nginx in front of port `9090`.
