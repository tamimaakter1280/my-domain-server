import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { startDnsServer } from '../src/dns-server.js';
import { startWebServer } from '../src/web-server.js';
import { encodeName, parseQuery } from '../src/dns-packet.js';

function buildRawDnsQuery(id, domain, type = 1) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2); // RD=1
  header.writeUInt16BE(1, 4); // QDCOUNT=1

  const qname = encodeName(domain);
  const qtail = Buffer.alloc(4);
  qtail.writeUInt16BE(type, 0);
  qtail.writeUInt16BE(1, 2); // IN

  return Buffer.concat([header, qname, qtail]);
}

function sendUdpQuery(port, packet) {
  return new Promise((resolve, reject) => {
    const client = dgram.createSocket('udp4');
    const timer = setTimeout(() => {
      client.close();
      reject(new Error('UDP DNS test timeout'));
    }, 4000);
    client.on('message', (msg) => {
      clearTimeout(timer);
      client.close();
      resolve(msg);
    });
    client.send(packet, port, '127.0.0.1');
  });
}

async function run() {
  const dnsPort = 15353;
  const webPort = 18080;

  const dns = await startDnsServer({ host: '127.0.0.1', port: dnsPort });
  const web = await startWebServer({ host: '127.0.0.1', port: webPort, dnsPort });

  try {
    // 1. Test seeded custom domain google.1280 -> 127.0.0.1
    const q1 = buildRawDnsQuery(0x1234, 'google.1280', 1);
    const r1 = await sendUdpQuery(dnsPort, q1);
    const parsed1 = parseQuery(r1);
    assert.equal(parsed1.id, 0x1234);
    assert.equal(r1.readUInt16BE(6), 1, 'Expected 1 answer for google.1280');
    const ipBytes = r1.subarray(r1.length - 4);
    assert.equal(Array.from(ipBytes).join('.'), '127.0.0.1');
    console.log('PASS: UDP DNS google.1280 -> 127.0.0.1');

    // 2. Test unknown domain under .1280 -> NXDOMAIN (rcode 3)
    const q2 = buildRawDnsQuery(0x2222, 'nonexistent-test-domain.1280', 1);
    const r2 = await sendUdpQuery(dnsPort, q2);
    const rcode2 = r2.readUInt16BE(2) & 0x0f;
    assert.equal(rcode2, 3, 'Expected NXDOMAIN for unregistered .1280 domain');
    console.log('PASS: UDP DNS unregistered .1280 -> NXDOMAIN');

    // 3. Test Web API: /health, /api/tlds & /api/lookup
    const healthRes = await fetch(`http://127.0.0.1:${webPort}/health`).then((r) => r.json());
    assert.equal(healthRes.ok, true);

    const tldRes = await fetch(`http://127.0.0.1:${webPort}/api/tlds`).then((r) => r.json());
    assert.ok(tldRes.tlds.some((t) => t.name === '1280'), 'Expected .1280 TLD');

    const lookupRes = await fetch(`http://127.0.0.1:${webPort}/api/lookup?domain=google.1280`).then((r) => r.json());
    assert.equal(lookupRes.found, true);
    assert.equal(lookupRes.records[0].value, '127.0.0.1');
    console.log('PASS: Web API /api/tlds and /api/lookup');

    // 4. Test DoH endpoint (/dns-query)
    const dohResp = await fetch(`http://127.0.0.1:${webPort}/dns-query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/dns-message' },
      body: buildRawDnsQuery(0x5678, 'google.1280', 1),
    });
    assert.equal(dohResp.status, 200);
    const dohBuf = Buffer.from(await dohResp.arrayBuffer());
    assert.equal(dohBuf.readUInt16BE(0), 0x5678);
    assert.equal(dohBuf.readUInt16BE(6), 1);
    console.log('PASS: DoH /dns-query resolves google.1280');

    console.log('ALL TESTS PASSED');
  } finally {
    dns.udpServer.close();
    dns.tcpServer.close();
    web.server.close();
  }
}

run().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
