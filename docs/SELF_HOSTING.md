# Self-Hosting Aether P2P

Aether P2P can be hosted in four independent ways:

1. **IPFS / IPNS Static Gateway or Local Kubo Node**:
   Run `npm run build && npm run ipfs:car`, then import `dist-ipfs/aether-p2p.car` into any Kubo node (`ipfs dag import dist-ipfs/aether-p2p.car`) and open `http://127.0.0.1:8080/ipfs/<CID>/`.
2. **Any Static Web Server (Nginx, Caddy, Apache, S3)**:
   Serve `dist/` as static files. Apply the security headers from `_headers` / `vercel.json` (strict `script-src 'self' blob:`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`).
3. **Cloudflare Pages / Vercel**:
   Deploy `dist/` with the included `_headers` and `vercel.json` configurations.
4. **Air-Gapped Single-File Executable (`Offline Vault`)**:
   Click **Offline Vault** in the Aether header to download `aether-vault-standalone.html` and run it directly from local disk without any web server.
