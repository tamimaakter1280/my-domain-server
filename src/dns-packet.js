// Minimal RFC 1035 DNS wire-format parser & serializer (zero external dependencies)

export const RECORD_TYPES = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
};

export const TYPE_NAMES = Object.fromEntries(
  Object.entries(RECORD_TYPES).map(([k, v]) => [v, k])
);

export const RCODE = {
  NOERROR: 0,
  FORMERR: 1,
  SERVFAIL: 2,
  NXDOMAIN: 3,
  NOTIMP: 4,
  REFUSED: 5,
};

/**
 * Decode a DNS domain name from buffer starting at offset, handling compression pointers.
 * @returns {{ name: string, nextOffset: number }}
 */
export function decodeName(buf, offset) {
  const labels = [];
  let current = offset;
  let jumped = false;
  let nextOffset = offset;
  const visited = new Set();

  while (current < buf.length) {
    if (visited.has(current)) {
      throw new Error('DNS name compression loop detected');
    }
    visited.add(current);

    const len = buf[current];
    if (len === 0) {
      if (!jumped) nextOffset = current + 1;
      break;
    }

    // Compression pointer (top 2 bits = 11)
    if ((len & 0xc0) === 0xc0) {
      if (current + 1 >= buf.length) throw new Error('Truncated DNS pointer');
      const ptr = ((len & 0x3f) << 8) | buf[current + 1];
      if (!jumped) nextOffset = current + 2;
      current = ptr;
      jumped = true;
      continue;
    }

    current += 1;
    if (current + len > buf.length) throw new Error('Truncated DNS label');
    labels.push(buf.subarray(current, current + len).toString('utf8'));
    current += len;
    if (!jumped) nextOffset = current;
  }

  return {
    name: labels.join('.').toLowerCase(),
    nextOffset,
  };
}

/**
 * Encode a domain name into DNS wire-format labels.
 */
export function encodeName(name) {
  const clean = name.replace(/\.+$/, '');
  if (!clean) return Buffer.from([0]);

  const parts = clean.split('.');
  const chunks = [];
  for (const part of parts) {
    const labelBuf = Buffer.from(part, 'utf8');
    if (labelBuf.length > 63) throw new Error(`Label too long: ${part}`);
    chunks.push(Buffer.from([labelBuf.length]), labelBuf);
  }
  chunks.push(Buffer.from([0]));
  return Buffer.concat(chunks);
}

/**
 * Parse an incoming DNS query packet.
 */
export function parseQuery(buf) {
  if (buf.length < 12) throw new Error('Packet too short for DNS header');

  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qdcount = buf.readUInt16BE(4);

  const rd = Boolean(flags & 0x0100);
  const opcode = (flags >> 11) & 0x0f;

  let offset = 12;
  const questions = [];
  for (let i = 0; i < qdcount; i++) {
    const { name, nextOffset } = decodeName(buf, offset);
    offset = nextOffset;
    if (offset + 4 > buf.length) throw new Error('Truncated DNS question');
    const type = buf.readUInt16BE(offset);
    const qclass = buf.readUInt16BE(offset + 2);
    offset += 4;
    questions.push({ name, type, typeName: TYPE_NAMES[type] || `TYPE${type}`, class: qclass });
  }

  return { id, flags, rd, opcode, questions };
}

/**
 * Encode IPv4 string to 4-byte Buffer.
 */
function encodeIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  return Buffer.from(parts);
}

/**
 * Encode IPv6 string to 16-byte Buffer.
 */
function encodeIPv6(ip) {
  const halves = ip.split('::');
  if (halves.length > 2) throw new Error(`Invalid IPv6 address: ${ip}`);
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) throw new Error(`Invalid IPv6 address: ${ip}`);
  const groups = [
    ...left,
    ...Array(halves.length === 2 ? missing : 0).fill('0'),
    ...right,
  ];
  if (groups.length !== 8) throw new Error(`Invalid IPv6 address: ${ip}`);
  const buf = Buffer.alloc(16);
  groups.forEach((g, i) => buf.writeUInt16BE(parseInt(g, 16) || 0, i * 2));
  return buf;
}

/**
 * Build a DNS response packet.
 */
export function buildResponse(query, { rcode = RCODE.NOERROR, answers = [], authoritative = true } = {}) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(query.id, 0);

  // QR=1, Opcode=query.opcode, AA=authoritative, RD=query.rd, RA=1, RCODE=rcode
  let respFlags = 0x8000; // QR = 1
  respFlags |= (query.opcode & 0x0f) << 11;
  if (authoritative) respFlags |= 0x0400; // AA
  if (query.rd) respFlags |= 0x0100; // RD
  respFlags |= 0x0080; // RA = 1
  respFlags |= rcode & 0x0f;

  header.writeUInt16BE(respFlags, 2);
  header.writeUInt16BE(query.questions.length, 4);
  header.writeUInt16BE(answers.length, 6);
  header.writeUInt16BE(0, 8);
  header.writeUInt16BE(0, 10);

  const qBuffers = query.questions.map((q) => {
    const tail = Buffer.alloc(4);
    tail.writeUInt16BE(q.type, 0);
    tail.writeUInt16BE(q.class, 2);
    return Buffer.concat([encodeName(q.name), tail]);
  });

  const aBuffers = answers.map((ans) => {
    const nameBuf = encodeName(ans.name);
    const typeCode = typeof ans.type === 'number' ? ans.type : RECORD_TYPES[ans.type];
    let rdata;

    if (typeCode === RECORD_TYPES.A) {
      rdata = encodeIPv4(ans.value);
    } else if (typeCode === RECORD_TYPES.AAAA) {
      rdata = encodeIPv6(ans.value);
    } else if (typeCode === RECORD_TYPES.CNAME || typeCode === RECORD_TYPES.NS || typeCode === RECORD_TYPES.PTR) {
      rdata = encodeName(ans.value);
    } else if (typeCode === RECORD_TYPES.TXT) {
      const txtBuf = Buffer.from(ans.value, 'utf8');
      rdata = Buffer.concat([Buffer.from([Math.min(txtBuf.length, 255)]), txtBuf.subarray(0, 255)]);
    } else {
      rdata = Buffer.from(ans.value || '', 'utf8');
    }

    const meta = Buffer.alloc(10);
    meta.writeUInt16BE(typeCode, 0);
    meta.writeUInt16BE(1, 2); // IN class
    meta.writeUInt32BE(ans.ttl ?? 60, 4);
    meta.writeUInt16BE(rdata.length, 8);

    return Buffer.concat([nameBuf, meta, rdata]);
  });

  return Buffer.concat([header, ...qBuffers, ...aBuffers]);
}
