import dgram from 'node:dgram';
import net from 'node:net';
import { parseQuery, buildResponse, RCODE } from './dns-packet.js';
import { getMatchingTld, resolveCustomDomain, stats, logQuery } from './store.js';

const UPSTREAM_DNS = process.env.UPSTREAM_DNS || '1.1.1.1';
const UPSTREAM_PORT = Number(process.env.UPSTREAM_PORT || 53);

/**
 * Forward a raw DNS query packet to upstream DNS via UDP.
 */
function forwardToUpstream(packet, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const client = dgram.createSocket('udp4');
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        client.close();
        reject(new Error('Upstream DNS timeout'));
      }
    }, timeoutMs);

    client.on('message', (resp) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        client.close();
        resolve(resp);
      }
    });

    client.on('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        client.close();
        reject(err);
      }
    });

    client.send(packet, UPSTREAM_PORT, UPSTREAM_DNS);
  });
}

/**
 * Core DNS packet handler shared by UDP, TCP, and DoH servers.
 */
export async function handleDnsPacket(packet, source = 'udp') {
  stats.totalQueries += 1;
  let query;

  try {
    query = parseQuery(packet);
  } catch (err) {
    throw new Error(`Malformed DNS query: ${err.message}`);
  }

  if (query.questions.length === 0) {
    return buildResponse(query, { rcode: RCODE.FORMERR, authoritative: false });
  }

  const question = query.questions[0];
  const customTld = getMatchingTld(question.name);

  if (customTld) {
    const { found, records } = resolveCustomDomain(question.name, question.typeName);

    if (!found) {
      stats.nxdomainCount += 1;
      logQuery({ source, domain: question.name, type: question.typeName, result: 'NXDOMAIN' });
      return buildResponse(query, { rcode: RCODE.NXDOMAIN, answers: [], authoritative: true });
    }

    stats.customHits += 1;
    const answers = records.map((r) => ({
      name: question.name,
      type: r.type,
      value: r.value,
      ttl: r.ttl,
    }));

    logQuery({
      source,
      domain: question.name,
      type: question.typeName,
      result: answers.length ? answers.map((a) => `${a.type}:${a.value}`).join(', ') : 'NODATA',
    });

    return buildResponse(query, { rcode: RCODE.NOERROR, answers, authoritative: true });
  }

  // Forward standard public domains (.com, .org, etc.) to upstream DNS
  stats.upstreamForwards += 1;
  try {
    const upstreamResp = await forwardToUpstream(packet);
    logQuery({ source, domain: question.name, type: question.typeName, result: `UPSTREAM (${UPSTREAM_DNS})` });
    return upstreamResp;
  } catch (err) {
    logQuery({ source, domain: question.name, type: question.typeName, result: `SERVFAIL (${err.message})` });
    return buildResponse(query, { rcode: RCODE.SERVFAIL, answers: [], authoritative: false });
  }
}

export function startDnsServer({ host = '0.0.0.0', port = 53 } = {}) {
  // 1. UDP Server
  const udpServer = dgram.createSocket('udp4');

  udpServer.on('message', async (msg, rinfo) => {
    try {
      const response = await handleDnsPacket(msg, `udp://${rinfo.address}`);
      udpServer.send(response, rinfo.port, rinfo.address);
    } catch {
      // Ignore malformed packets
    }
  });

  udpServer.on('error', (err) => {
    console.error(`[DNS-UDP] Error on ${host}:${port}:`, err.message);
  });

  // 2. TCP Server (2-byte length prefix per RFC 1035)
  const tcpServer = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);

    socket.on('data', async (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const msgLen = buffer.readUInt16BE(0);
        if (buffer.length < 2 + msgLen) break;

        const packet = buffer.subarray(2, 2 + msgLen);
        buffer = buffer.subarray(2 + msgLen);

        try {
          const resp = await handleDnsPacket(packet, `tcp://${socket.remoteAddress}`);
          const lenPrefix = Buffer.alloc(2);
          lenPrefix.writeUInt16BE(resp.length, 0);
          socket.write(Buffer.concat([lenPrefix, resp]));
        } catch {
          socket.destroy();
          break;
        }
      }
    });

    socket.on('error', () => {});
  });

  tcpServer.on('error', (err) => {
    console.error(`[DNS-TCP] Error on ${host}:${port}:`, err.message);
  });

  return new Promise((resolve, reject) => {
    udpServer.once('error', reject);
    udpServer.bind(port, host, () => {
      udpServer.removeListener('error', reject);
      tcpServer.listen(port, host, () => {
        resolve({ udpServer, tcpServer, host, port });
      });
    });
  });
}
