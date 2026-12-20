import { describe, it, expect, afterEach } from 'vitest';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { publishIpns } from '../scripts/ipns-publish.mjs';
import { verifyIpns } from '../scripts/ipns-verify.mjs';

const rootDir = path.resolve(import.meta.dirname, '..');
const servers = [];

function startMockKuboServer({ failPublish = false, ipnsId = 'k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyval2x8888test', publishedValue = null } = {}) {
  const state = {
    keys: [],
    publishedValue
  };
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://127.0.0.1');
      if (url.pathname === '/api/v0/key/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Keys: state.keys }));
        return;
      }
      if (url.pathname === '/api/v0/key/gen') {
        const name = url.searchParams.get('arg');
        const entry = { Name: name, Id: ipnsId };
        state.keys.push(entry);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(entry));
        return;
      }
      if (url.pathname === '/api/v0/name/publish') {
        if (failPublish) {
          res.writeHead(503, { 'Content-Type': 'text/plain' });
          res.end('node unavailable');
          return;
        }
        state.publishedValue = url.searchParams.get('arg');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Name: ipnsId, Value: state.publishedValue }));
        return;
      }
      if (url.pathname === '/api/v0/name/resolve') {
        if (!state.publishedValue) {
          res.writeHead(404);
          res.end('not found');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ Path: state.publishedValue }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    server.listen(0, '127.0.0.1', () => {
      servers.push(server);
      const addr = server.address();
      resolve({ url: `http://127.0.0.1:${addr.port}`, state });
    });
  });
}

describe('Phase 4: IPNS Persistent Addressing & Multi-Node Failover', () => {
  afterEach(async () => {
    while (servers.length) {
      const srv = servers.pop();
      await new Promise((r) => srv.close(r));
    }
    const ipnsManifest = path.join(rootDir, 'dist-ipfs', 'ipns-manifest.json');
    if (fs.existsSync(ipnsManifest)) fs.unlinkSync(ipnsManifest);
  });

  it('publishes CID to IPNS across multiple nodes even when one Kubo node fails', async () => {
    const failedNode = await startMockKuboServer({ failPublish: true });
    const healthyNode = await startMockKuboServer({ failPublish: false });
    const targetCid = 'bafybeih3rvgqb4xdpcbtxg3amsqtzyewrmrslsrbb2wlxb5jesvet2274i';

    const result = await publishIpns({
      cidOverride: targetCid,
      configOverride: {
        keyName: 'aether-test',
        lifetime: '720h',
        ttl: '15m',
        kuboRpcUrls: [failedNode.url, healthyNode.url],
        gateways: ['https://ipfs.io']
      }
    });

    expect(result.targetCid).toBe(targetCid);
    expect(result.publishedNodes.length).toBe(1);
    expect(result.errors.length).toBe(1);
    expect(result.dnsLinkTxt).toBe(`dnslink=/ipfs/${targetCid}`);
    expect(result.ipnsGatewayUrls[0]).toContain(`/ipns/${result.ipnsName}/`);
  });

  it('verifies IPNS resolution matches target CID and detects stale/mismatched CIDs', async () => {
    const targetCid = 'bafybeih3rvgqb4xdpcbtxg3amsqtzyewrmrslsrbb2wlxb5jesvet2274i';
    const node = await startMockKuboServer({ publishedValue: `/ipfs/${targetCid}` });

    const validCheck = await verifyIpns({
      ipnsNameArg: 'k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyval2x8888test',
      expectedCidArg: targetCid,
      configOverride: { kuboRpcUrls: [node.url], delegatedRoutingEndpoints: [] }
    });
    expect(validCheck.healthyCount).toBe(1);

    const staleCheck = await verifyIpns({
      ipnsNameArg: 'k51qzi5uqu5dlvj2baxnqndepeb86cbk3ng7n3i46uzyxzyval2x8888test',
      expectedCidArg: 'bafybeidifferentcid000000000000000000000000000000000000000',
      configOverride: { kuboRpcUrls: [node.url], delegatedRoutingEndpoints: [] }
    });
    expect(staleCheck.healthyCount).toBe(0);
  });
});
