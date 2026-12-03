import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import {
  listTlds,
  addTld,
  toggleTld,
  listDomains,
  registerDomain,
  updateDomainRecords,
  deleteDomain,
  resolveCustomDomain,
  getMatchingTld,
  normalizeDomain,
  stats,
} from './store.js';
import { handleDnsPacket } from './dns-server.js';
import { isR2Configured } from './r2-storage.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(JSON.stringify(data));
}

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function getLocalIPv4s() {
  const nets = os.networkInterfaces();
  const ips = [];
  for (const entries of Object.values(nets)) {
    for (const entry of entries || []) {
      if (entry.family === 'IPv4' && !entry.internal) {
        ips.push(entry.address);
      }
    }
  }
  return ips;
}

export function startWebServer({ host = '0.0.0.0', port = 8080, dnsPort = 53 } = {}) {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    // CORS preflight
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    try {
      // RFC 8484 DNS-over-HTTPS (DoH) endpoint
      if (pathname === '/dns-query') {
        let dnsMsg;
        if (req.method === 'POST') {
          dnsMsg = await readBody(req, 65535);
        } else if (req.method === 'GET') {
          const b64 = url.searchParams.get('dns');
          if (!b64) {
            res.writeHead(400);
            res.end('Missing dns query parameter');
            return;
          }
          dnsMsg = Buffer.from(b64, 'base64url');
        } else {
          res.writeHead(405);
          res.end();
          return;
        }

        const resp = await handleDnsPacket(dnsMsg, `doh://${req.socket.remoteAddress}`);
        res.writeHead(200, {
          'Content-Type': 'application/dns-message',
          'Content-Length': resp.length,
          'Access-Control-Allow-Origin': '*',
        });
        res.end(resp);
        return;
      }

      // Healthcheck for Render / uptime monitors
      if (pathname === '/health' && req.method === 'GET') {
        return sendJson(res, 200, {
          ok: true,
          storage: isR2Configured() ? 'cloudflare-r2' : 'local-json',
          uptimeSeconds: Math.floor(process.uptime()),
        });
      }

      // API Routes
      if (pathname === '/api/status' && req.method === 'GET') {
        return sendJson(res, 200, {
          dnsPort,
          webPort: port,
          r2Enabled: isR2Configured(),
          localIPs: getLocalIPv4s(),
          stats,
        });
      }

      if (pathname === '/api/tlds' && req.method === 'GET') {
        return sendJson(res, 200, { tlds: listTlds() });
      }

      if (pathname === '/api/tlds' && req.method === 'POST') {
        const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
        const created = addTld(body.name, body.description);
        return sendJson(res, 201, { tld: created });
      }

      if (pathname.startsWith('/api/tlds/') && req.method === 'PATCH') {
        const name = decodeURIComponent(pathname.slice('/api/tlds/'.length));
        const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
        const updated = toggleTld(name, body.enabled);
        return sendJson(res, 200, { tld: updated });
      }

      if (pathname === '/api/domains' && req.method === 'GET') {
        return sendJson(res, 200, { domains: listDomains() });
      }

      if (pathname === '/api/domains' && req.method === 'POST') {
        const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
        const created = registerDomain(body.domain, body.owner, body.records);
        return sendJson(res, 201, { domain: created });
      }

      if (pathname.startsWith('/api/domains/') && req.method === 'PUT') {
        const domain = decodeURIComponent(pathname.slice('/api/domains/'.length));
        const body = JSON.parse((await readBody(req)).toString('utf8') || '{}');
        const updated = updateDomainRecords(domain, body.records);
        return sendJson(res, 200, { domain: updated });
      }

      if (pathname.startsWith('/api/domains/') && req.method === 'DELETE') {
        const domain = decodeURIComponent(pathname.slice('/api/domains/'.length));
        const deleted = deleteDomain(domain);
        return sendJson(res, 200, deleted);
      }

      if (pathname === '/api/lookup' && req.method === 'GET') {
        const domain = normalizeDomain(url.searchParams.get('domain'));
        const type = (url.searchParams.get('type') || 'A').toUpperCase();
        if (!domain) return sendJson(res, 400, { error: 'domain query parameter required' });

        const tld = getMatchingTld(domain);
        if (!tld) {
          return sendJson(res, 200, {
            domain,
            customTld: false,
            available: false,
            message: 'Not a managed custom TLD (forwarded to upstream DNS).',
          });
        }

        const result = resolveCustomDomain(domain, type);
        return sendJson(res, 200, {
          domain,
          customTld: true,
          tld: `.${tld.name}`,
          available: !result.found,
          found: result.found,
          records: result.records,
        });
      }

      // Serve static dashboard UI
      if (pathname === '/' || pathname === '/index.html') {
        const html = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(html);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    } catch (err) {
      sendJson(res, 400, { error: err.message });
    }
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      resolve({ server, host, port });
    });
  });
}
