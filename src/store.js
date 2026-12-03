import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { isR2Configured, loadFromR2, saveToR2 } from './r2-storage.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.resolve(__dirname, '..', 'data');
const REGISTRY_FILE = path.join(DATA_DIR, 'registry.json');

const DEFAULT_DATA = {
  tlds: [
    {
      name: '1280',
      description: 'Primary custom TLD (.1280)',
      enabled: true,
      createdAt: new Date().toISOString(),
    },
  ],
  domains: {
    'google.1280': {
      owner: 'admin',
      createdAt: new Date().toISOString(),
      records: [
        { type: 'A', value: '127.0.0.1', ttl: 60 },
        { type: 'TXT', value: 'Hosted on My Domain Server (.1280)', ttl: 60 },
      ],
    },
  },
};

export const stats = {
  startedAt: new Date().toISOString(),
  totalQueries: 0,
  customHits: 0,
  upstreamForwards: 0,
  nxdomainCount: 0,
  recentLogs: [],
};

export function logQuery(entry) {
  stats.recentLogs.unshift({
    time: new Date().toISOString(),
    ...entry,
  });
  if (stats.recentLogs.length > 50) {
    stats.recentLogs.length = 50;
  }
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

export function loadRegistry() {
  ensureDataDir();
  if (!fs.existsSync(REGISTRY_FILE)) {
    saveRegistry(DEFAULT_DATA);
    return structuredClone(DEFAULT_DATA);
  }
  const raw = fs.readFileSync(REGISTRY_FILE, 'utf8');
  return JSON.parse(raw);
}

export function saveRegistry(data) {
  ensureDataDir();
  const tmpFile = `${REGISTRY_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmpFile, REGISTRY_FILE);
  if (isR2Configured()) {
    saveToR2(data).catch((err) => {
      console.error('[R2] Sync failed:', err.message);
    });
  }
}

export async function initStore() {
  if (isR2Configured()) {
    try {
      const remote = await loadFromR2();
      if (remote && remote.tlds && remote.domains) {
        ensureDataDir();
        const tmpFile = `${REGISTRY_FILE}.tmp`;
        fs.writeFileSync(tmpFile, JSON.stringify(remote, null, 2), 'utf8');
        fs.renameSync(tmpFile, REGISTRY_FILE);
        console.log('[R2] Loaded registry from Cloudflare R2');
        return;
      }
      const local = loadRegistry();
      await saveToR2(local);
      console.log('[R2] Initialized Cloudflare R2 with local registry');
      return;
    } catch (err) {
      console.error('[R2] Startup sync failed, falling back to local:', err.message);
    }
  }
  loadRegistry();
}

export function normalizeTld(tld) {
  return String(tld || '').trim().toLowerCase().replace(/^\.+/, '');
}

export function normalizeDomain(domain) {
  return String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
}

export function isValidTld(tld) {
  return /^[a-z0-9-]{2,32}$/.test(tld);
}

export function isValidDomain(domain) {
  if (!domain || domain.length > 253) return false;
  const parts = domain.split('.');
  if (parts.length < 2) return false;
  return parts.every((label, idx) => {
    if (idx === 0 && label === '*') return true;
    return /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label);
  });
}

export function validateRecord(record) {
  const type = String(record?.type || '').toUpperCase();
  const value = String(record?.value || '').trim();
  const ttl = Number.isFinite(Number(record?.ttl)) ? Math.max(5, Math.min(86400, Number(record.ttl))) : 60;

  if (!['A', 'AAAA', 'CNAME', 'TXT', 'NS'].includes(type)) {
    throw new Error(`Unsupported record type: ${type}`);
  }
  if (!value) throw new Error('Record value cannot be empty');

  if (type === 'A' && net.isIPv4(value) === false) {
    throw new Error(`Invalid IPv4 address: ${value}`);
  }
  if (type === 'AAAA' && net.isIPv6(value) === false) {
    throw new Error(`Invalid IPv6 address: ${value}`);
  }

  return { type, value, ttl };
}

/**
 * Check if a queried domain belongs to one of our enabled custom TLDs.
 */
export function getMatchingTld(domain) {
  const clean = normalizeDomain(domain);
  const parts = clean.split('.');
  if (parts.length < 2) return null;
  const tld = parts[parts.length - 1];
  const reg = loadRegistry();
  return reg.tlds.find((t) => t.name === tld && t.enabled) || null;
}

/**
 * Look up DNS records for a domain (supports exact match and wildcard `*.example.1280`).
 */
export function resolveCustomDomain(domain, typeName) {
  const clean = normalizeDomain(domain);
  const reg = loadRegistry();

  let entry = reg.domains[clean];
  if (!entry) {
    const parts = clean.split('.');
    if (parts.length >= 3) {
      const wildcard = `*.${parts.slice(1).join('.')}`;
      entry = reg.domains[wildcard];
    }
  }

  if (!entry) return { found: false, records: [] };

  const records = entry.records.filter(
    (r) => r.type === typeName || (typeName !== 'CNAME' && r.type === 'CNAME')
  );
  return { found: true, records };
}

export function listTlds() {
  return loadRegistry().tlds;
}

export function addTld(name, description = '') {
  const clean = normalizeTld(name);
  if (!isValidTld(clean)) {
    throw new Error('Invalid TLD. Use 2-32 lowercase letters, numbers, or hyphens.');
  }
  const reg = loadRegistry();
  if (reg.tlds.some((t) => t.name === clean)) {
    throw new Error(`TLD .${clean} already exists`);
  }
  const tldObj = {
    name: clean,
    description: description.trim() || `Custom TLD (.${clean})`,
    enabled: true,
    createdAt: new Date().toISOString(),
  };
  reg.tlds.push(tldObj);
  saveRegistry(reg);
  return tldObj;
}

export function toggleTld(name, enabled) {
  const clean = normalizeTld(name);
  const reg = loadRegistry();
  const tld = reg.tlds.find((t) => t.name === clean);
  if (!tld) throw new Error(`TLD .${clean} not found`);
  tld.enabled = Boolean(enabled);
  saveRegistry(reg);
  return tld;
}

export function listDomains() {
  const reg = loadRegistry();
  return Object.entries(reg.domains).map(([domain, info]) => ({
    domain,
    ...info,
  }));
}

export function registerDomain(domain, owner, records) {
  const clean = normalizeDomain(domain);
  if (!isValidDomain(clean)) {
    throw new Error('Invalid domain name format');
  }
  const tld = clean.split('.').pop();
  const reg = loadRegistry();
  const tldObj = reg.tlds.find((t) => t.name === tld && t.enabled);
  if (!tldObj) {
    throw new Error(`TLD .${tld} is not registered or is disabled`);
  }
  if (reg.domains[clean]) {
    throw new Error(`Domain ${clean} is already taken`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('At least one DNS record (e.g. A record) is required');
  }

  const validated = records.map(validateRecord);
  reg.domains[clean] = {
    owner: String(owner || 'anonymous').trim() || 'anonymous',
    createdAt: new Date().toISOString(),
    records: validated,
  };
  saveRegistry(reg);
  return { domain: clean, ...reg.domains[clean] };
}

export function updateDomainRecords(domain, records) {
  const clean = normalizeDomain(domain);
  const reg = loadRegistry();
  if (!reg.domains[clean]) {
    throw new Error(`Domain ${clean} not found`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('At least one DNS record is required');
  }
  reg.domains[clean].records = records.map(validateRecord);
  reg.domains[clean].updatedAt = new Date().toISOString();
  saveRegistry(reg);
  return { domain: clean, ...reg.domains[clean] };
}

export function deleteDomain(domain) {
  const clean = normalizeDomain(domain);
  const reg = loadRegistry();
  if (!reg.domains[clean]) {
    throw new Error(`Domain ${clean} not found`);
  }
  delete reg.domains[clean];
  saveRegistry(reg);
  return { deleted: clean };
}
