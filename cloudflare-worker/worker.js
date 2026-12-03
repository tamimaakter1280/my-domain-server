// Cloudflare Worker: Self-hosted Custom TLD DNS-over-HTTPS (DoH) + Web Portal + R2 Storage

const RECORD_TYPES = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };
const TYPE_NAMES = Object.fromEntries(Object.entries(RECORD_TYPES).map(([k, v]) => [v, k]));
const RCODE = { NOERROR: 0, FORMERR: 1, SERVFAIL: 2, NXDOMAIN: 3 };

const DEFAULT_REGISTRY = {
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
    'tamim.1280': {
      owner: 'tamim',
      createdAt: new Date().toISOString(),
      records: [
        { type: 'A', value: '104.21.0.1', ttl: 60 },
        { type: 'TXT', value: 'Welcome to tamim.1280 — Live on Cloudflare Workers & R2!', ttl: 60 },
      ],
    },
  },
};

// ---------------- DNS Wire Format Helpers ----------------

function decodeName(bytes, offset) {
  const labels = [];
  let cur = offset;
  let jumped = false;
  let nextOffset = offset;
  const seen = new Set();

  while (cur < bytes.length) {
    if (seen.has(cur)) throw new Error('Compression loop');
    seen.add(cur);
    const len = bytes[cur];
    if (len === 0) {
      if (!jumped) nextOffset = cur + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | bytes[cur + 1];
      if (!jumped) nextOffset = cur + 2;
      cur = ptr;
      jumped = true;
      continue;
    }
    cur += 1;
    labels.push(new TextDecoder().decode(bytes.subarray(cur, cur + len)));
    cur += len;
    if (!jumped) nextOffset = cur;
  }
  return { name: labels.join('.').toLowerCase(), nextOffset };
}

function encodeName(name) {
  const clean = name.replace(/\.+$/, '');
  if (!clean) return new Uint8Array([0]);
  const enc = new TextEncoder();
  const parts = clean.split('.');
  const out = [];
  for (const part of parts) {
    const b = enc.encode(part);
    out.push(b.length, ...b);
  }
  out.push(0);
  return new Uint8Array(out);
}

function parseQuery(bytes) {
  if (bytes.length < 12) throw new Error('Packet too short');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const id = view.getUint16(0);
  const flags = view.getUint16(2);
  const qdcount = view.getUint16(4);
  const rd = Boolean(flags & 0x0100);
  const opcode = (flags >> 11) & 0x0f;

  let offset = 12;
  const questions = [];
  for (let i = 0; i < qdcount; i++) {
    const { name, nextOffset } = decodeName(bytes, offset);
    offset = nextOffset;
    const type = view.getUint16(offset);
    const qclass = view.getUint16(offset + 2);
    offset += 4;
    questions.push({ name, type, typeName: TYPE_NAMES[type] || `TYPE${type}`, class: qclass });
  }
  return { id, rd, opcode, questions };
}

function encodeIPv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid IPv4: ${ip}`);
  }
  return new Uint8Array(parts);
}

function concatBytes(arrays) {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function buildResponse(query, { rcode = RCODE.NOERROR, answers = [], authoritative = true } = {}) {
  const header = new Uint8Array(12);
  const hv = new DataView(header.buffer);
  hv.setUint16(0, query.id);
  let respFlags = 0x8000 | ((query.opcode & 0x0f) << 11) | 0x0080 | (rcode & 0x0f);
  if (authoritative) respFlags |= 0x0400;
  if (query.rd) respFlags |= 0x0100;
  hv.setUint16(2, respFlags);
  hv.setUint16(4, query.questions.length);
  hv.setUint16(6, answers.length);

  const qBufs = query.questions.map((q) => {
    const tail = new Uint8Array(4);
    const tv = new DataView(tail.buffer);
    tv.setUint16(0, q.type);
    tv.setUint16(2, q.class);
    return concatBytes([encodeName(q.name), tail]);
  });

  const enc = new TextEncoder();
  const aBufs = answers.map((ans) => {
    const nameBuf = encodeName(ans.name);
    const typeCode = typeof ans.type === 'number' ? ans.type : RECORD_TYPES[ans.type];
    let rdata;
    if (typeCode === RECORD_TYPES.A) {
      rdata = encodeIPv4(ans.value);
    } else if (typeCode === RECORD_TYPES.CNAME || typeCode === RECORD_TYPES.NS || typeCode === RECORD_TYPES.PTR) {
      rdata = encodeName(ans.value);
    } else if (typeCode === RECORD_TYPES.TXT) {
      const tb = enc.encode(ans.value).subarray(0, 255);
      rdata = concatBytes([new Uint8Array([tb.length]), tb]);
    } else {
      rdata = enc.encode(ans.value || '');
    }

    const meta = new Uint8Array(10);
    const mv = new DataView(meta.buffer);
    mv.setUint16(0, typeCode);
    mv.setUint16(2, 1);
    mv.setUint32(4, ans.ttl ?? 60);
    mv.setUint16(8, rdata.length);
    return concatBytes([nameBuf, meta, rdata]);
  });

  return concatBytes([header, ...qBufs, ...aBufs]);
}

// ---------------- R2 Registry Helpers ----------------

async function loadRegistry(env) {
  const obj = await env.REGISTRY_BUCKET.get('registry.json');
  if (!obj) {
    await env.REGISTRY_BUCKET.put('registry.json', JSON.stringify(DEFAULT_REGISTRY, null, 2), {
      httpMetadata: { contentType: 'application/json' },
    });
    return structuredClone(DEFAULT_REGISTRY);
  }
  return await obj.json();
}

async function saveRegistry(env, data) {
  await env.REGISTRY_BUCKET.put('registry.json', JSON.stringify(data, null, 2), {
    httpMetadata: { contentType: 'application/json' },
  });
}

function normalizeTld(tld) {
  return String(tld || '').trim().toLowerCase().replace(/^\.+/, '');
}

function normalizeDomain(domain) {
  return String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
}

function findMatchingTld(reg, domain) {
  const clean = normalizeDomain(domain);
  const parts = clean.split('.');
  if (parts.length < 2) return null;
  const tld = parts[parts.length - 1];
  return reg.tlds.find((t) => t.name === tld && t.enabled) || null;
}

function resolveDomain(reg, domain, typeName) {
  const clean = normalizeDomain(domain);
  let entry = reg.domains[clean];
  if (!entry) {
    const parts = clean.split('.');
    if (parts.length >= 3) {
      entry = reg.domains[`*.${parts.slice(1).join('.')}`];
    }
  }
  if (!entry) return { found: false, records: [], entry: null };
  const records = entry.records.filter((r) => r.type === typeName || (typeName !== 'CNAME' && r.type === 'CNAME'));
  return { found: true, records, entry };
}

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

function renderMobileConfig(origin) {
  const host = new URL(origin).host;
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerURL</key>
        <string>${origin}/dns-query</string>
      </dict>
      <key>PayloadDescription</key>
      <string>Enables .1280 custom domains via ${host}</string>
      <key>PayloadDisplayName</key>
      <string>.1280 Custom DNS</string>
      <key>PayloadIdentifier</key>
      <string>dev.workers.tamim1280.dns</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>9a6c3b20-1280-4e11-9000-000000001280</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Install .1280 Custom Domain DNS Resolver</string>
  <key>PayloadDisplayName</key>
  <string>1280 Custom Domains</string>
  <key>PayloadIdentifier</key>
  <string>dev.workers.tamim1280.profile</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>9a6c3b20-1280-4e11-9000-000000000001</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>`;
}

function renderInstallPage(origin) {
  const dohUrl = `${origin}/dns-query`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Workpage — Install .1280 Custom Domains</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --green:#22c55e; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); min-height:100vh; display:grid; place-items:center; padding:20px; }
    .box { max-width:480px; width:100%; background:var(--card); border:1px solid var(--border); border-radius:16px; padding:28px; text-align:center; box-shadow:0 20px 50px rgba(0,0,0,0.4); }
    .pill { display:inline-block; padding:4px 12px; border-radius:999px; background:rgba(34,197,94,0.15); color:var(--green); font-size:0.78rem; font-weight:600; margin-bottom:12px; }
    h1 { font-size:1.7rem; margin-bottom:8px; }
    p { color:var(--muted); font-size:0.92rem; line-height:1.5; margin-bottom:20px; }
    .btn { display:block; width:100%; padding:14px; border-radius:10px; border:none; background:var(--accent); color:#0f172a; font-size:1rem; font-weight:700; cursor:pointer; text-decoration:none; margin-bottom:10px; }
    .btn.sec { background:#0f172a; color:var(--text); border:1px solid var(--border); font-size:0.9rem; font-weight:600; }
    .steps { text-align:left; background:#0f172a; border-radius:10px; padding:14px; margin-top:14px; font-size:0.85rem; color:var(--muted); }
    .steps li { margin-left:18px; margin-bottom:6px; }
    code { color:var(--accent); word-break:break-all; }
    .footer { margin-top:16px; font-size:0.82rem; color:var(--muted); }
    .footer a { color:var(--accent); text-decoration:none; }
  </style>
</head>
<body>
  <div class="box">
    <div class="pill" id="deviceBadge">Detecting device...</div>
    <h1>Install .1280 DNS</h1>
    <p>One-step setup to open custom domains like <strong>tamim.1280</strong> and <strong>google.1280</strong> directly on your device.</p>

    <button class="btn" id="installBtn">Install Now</button>
    <button class="btn sec" id="copyBtn">Copy DNS Link (DoH)</button>

    <div class="steps" id="guideBox"></div>

    <div class="footer">
      <a href="/portal">Manage Domains (Admin Portal)</a> &middot; <a href="/tamim.1280">Preview tamim.1280</a>
    </div>
  </div>

  <script>
    const dohUrl = ${JSON.stringify(dohUrl)};
    const params = new URLSearchParams(window.location.search);
    const targetDomain = (params.get('site') || 'tamim.1280').trim().toLowerCase();
    const targetSiteUrl = '/' + encodeURIComponent(targetDomain);
    const ua = navigator.userAgent || '';
    const isApple = /iPhone|iPad|iPod|Macintosh/i.test(ua);
    const isAndroid = /Android/i.test(ua);

    const badge = document.getElementById('deviceBadge');
    const installBtn = document.getElementById('installBtn');
    const copyBtn = document.getElementById('copyBtn');
    const guide = document.getElementById('guideBox');

    function redirectToTarget() {
      setTimeout(() => { window.location.href = targetSiteUrl; }, 1200);
    }

    if (isApple) {
      badge.textContent = 'iPhone / iPad / Mac Detected';
      installBtn.textContent = 'Install & Open ' + targetDomain;
      installBtn.onclick = () => {
        const a = document.createElement('a');
        a.href = '/install/1280.mobileconfig';
        a.download = '1280-dns.mobileconfig';
        a.click();
        redirectToTarget();
      };
      guide.innerHTML = '<ol><li>Tap <strong>Install</strong> to download the Apple DNS profile.</li><li>Allow in <strong>Settings → Profile Downloaded → Install</strong>.</li><li>Redirecting you to <strong>' + targetDomain + '</strong>...</li></ol>';
    } else if (isAndroid) {
      badge.textContent = 'Android Mobile Detected';
      installBtn.textContent = 'Install & Open ' + targetDomain;
      installBtn.onclick = async () => {
        try { await navigator.clipboard.writeText(dohUrl); } catch {}
        installBtn.textContent = 'Opening ' + targetDomain + '...';
        redirectToTarget();
      };
      guide.innerHTML = '<ol><li>DNS link auto-copied! Redirecting to <strong>' + targetDomain + '</strong>...</li><li>For direct address-bar access: Chrome <strong>Settings → Secure DNS → Custom</strong> → paste.</li></ol>';
    } else {
      badge.textContent = 'PC / Desktop Browser Detected';
      installBtn.textContent = 'Install & Open ' + targetDomain;
      installBtn.onclick = async () => {
        try { await navigator.clipboard.writeText(dohUrl); } catch {}
        installBtn.textContent = 'Opening ' + targetDomain + '...';
        redirectToTarget();
      };
      guide.innerHTML = '<ol><li>DNS link auto-copied! Redirecting to <strong>' + targetDomain + '</strong>...</li><li>For direct address-bar access: open <code>chrome://settings/security</code> → <strong>Use secure DNS → With Custom</strong> → paste.</li></ol>';
    }

    copyBtn.onclick = async () => {
      await navigator.clipboard.writeText(dohUrl);
      copyBtn.textContent = 'Copied: ' + dohUrl;
    };
  </script>
</body>
</html>`;
}

function renderSiteHtml(domain, info) {
  const txt = info.records.find((r) => r.type === 'TXT')?.value || `Hosted on Custom TLD Server`;
  const aRec = info.records.find((r) => r.type === 'A')?.value || 'Edge Worker';
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${domain} — Live Custom Domain</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 24px; }
    .card { background: #1e293b; border: 1px solid #334155; border-radius: 16px; padding: 32px; max-width: 560px; width: 100%; box-shadow: 0 20px 50px rgba(0,0,0,0.4); }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; background: rgba(34,197,94,0.15); color: #22c55e; font-weight: 600; font-size: 0.8rem; margin-bottom: 12px; }
    h1 { margin: 0 0 8px; font-size: 2rem; color: #38bdf8; }
    p { color: #94a3b8; line-height: 1.6; }
    .meta { margin-top: 20px; padding: 14px; background: #0f172a; border-radius: 10px; font-size: 0.9rem; }
    .meta div { margin-bottom: 6px; }
    a { color: #38bdf8; text-decoration: none; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">LIVE CUSTOM DOMAIN</div>
    <h1>${domain}</h1>
    <p>${txt}</p>
    <div class="meta">
      <div><strong>Owner:</strong> ${info.owner}</div>
      <div><strong>A Record:</strong> ${aRec}</div>
      <div><strong>Registered:</strong> ${new Date(info.createdAt).toLocaleString()}</div>
    </div>
    <p style="margin-top: 18px; font-size: 0.85rem;"><a href="/">← Back to Domain Portal</a></p>
  </div>
</body>
</html>`;
}

function renderPortalHtml(origin) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>My Domain Server — Cloudflare Workers + R2</title>
  <style>
    :root { --bg:#0f172a; --surface:#1e293b; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --green:#22c55e; --red:#ef4444; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }
    .container { max-width:1100px; margin:0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:24px; padding-bottom:16px; border-bottom:1px solid var(--border); }
    .badge { display:inline-block; padding:4px 10px; border-radius:999px; font-size:0.78rem; font-weight:600; background:rgba(56,189,248,0.15); color:var(--accent); border:1px solid rgba(56,189,248,0.3); }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(330px,1fr)); gap:20px; margin-bottom:24px; }
    .card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:20px; }
    .card h2 { font-size:1.1rem; margin-bottom:14px; }
    .form-row { display:flex; gap:8px; margin-bottom:10px; flex-wrap:wrap; }
    input, select, button { font:inherit; border-radius:8px; border:1px solid var(--border); padding:9px 12px; background:#0f172a; color:var(--text); }
    input, select { flex:1; min-width:120px; }
    button { background:var(--accent); color:#0f172a; font-weight:600; border:none; cursor:pointer; }
    button.secondary { background:transparent; color:var(--text); border:1px solid var(--border); }
    button.danger { background:rgba(239,68,68,0.15); color:var(--red); border:1px solid rgba(239,68,68,0.3); padding:4px 10px; font-size:0.8rem; }
    table { width:100%; border-collapse:collapse; margin-top:10px; font-size:0.9rem; }
    th, td { text-align:left; padding:8px 6px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-size:0.8rem; }
    .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.75rem; font-weight:600; }
    .pill.on { background:rgba(34,197,94,0.15); color:var(--green); }
    .pill.off { background:rgba(239,68,68,0.15); color:var(--red); }
    .msg { margin-top:8px; font-size:0.85rem; padding:8px 10px; border-radius:6px; display:none; }
    .msg.ok { display:block; background:rgba(34,197,94,0.15); color:var(--green); }
    .msg.err { display:block; background:rgba(239,68,68,0.15); color:var(--red); }
    code { background:#0f172a; padding:2px 6px; border-radius:4px; font-size:0.85rem; color:var(--accent); }
    a { color:var(--accent); }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>My Domain Server</h1>
        <p style="color:var(--muted); font-size:0.9rem;">24/7 Edge DNS-over-HTTPS + Custom TLD Portal (Cloudflare Workers &amp; R2)</p>
      </div>
      <div>
        <span class="badge">Storage: Cloudflare R2</span>
        <span class="badge">DoH: ${origin}/dns-query</span>
      </div>
    </header>

    <div class="grid">
      <div class="card">
        <h2>Custom TLDs (Extensions)</h2>
        <form id="tldForm">
          <div class="form-row">
            <input type="text" id="tldName" placeholder="e.g. 1280 or bdnet" required />
            <input type="text" id="tldDesc" placeholder="Description" />
            <button type="submit">Add TLD</button>
          </div>
        </form>
        <div id="tldMsg" class="msg"></div>
        <table><thead><tr><th>Extension</th><th>Status</th><th>Action</th></tr></thead><tbody id="tldTable"></tbody></table>
      </div>

      <div class="card">
        <h2>Register Custom Domain</h2>
        <form id="domainForm">
          <div class="form-row">
            <input type="text" id="domName" placeholder="e.g. tamim" required />
            <select id="domTld"></select>
          </div>
          <div class="form-row">
            <select id="recType" style="max-width:110px;">
              <option value="A">A (IPv4)</option>
              <option value="CNAME">CNAME</option>
              <option value="TXT">TXT</option>
            </select>
            <input type="text" id="recValue" placeholder="Target IP e.g. 104.21.0.1" required />
          </div>
          <div class="form-row">
            <input type="text" id="domOwner" placeholder="Owner name" />
            <input type="url" id="domRedirect" placeholder="Redirect URL (optional)" />
            <button type="submit">Register Domain</button>
          </div>
          <div class="form-row">
            <input type="text" id="domHtml" placeholder="Custom HTML (optional, e.g. <h1>Hello</h1>)" />
          </div>
        </form>
        <div id="domMsg" class="msg"></div>
      </div>
    </div>

    <div class="card">
      <h2>Registered Domains</h2>
      <table>
        <thead><tr><th>Domain</th><th>Owner</th><th>DNS Records</th><th>Preview</th><th>Action</th></tr></thead>
        <tbody id="domainTable"></tbody>
      </table>
    </div>

    <div class="card">
      <h2>Live DNS Lookup Tester</h2>
      <form id="lookupForm">
        <div class="form-row">
          <input type="text" id="lookupDomain" value="tamim.1280" required />
          <button type="submit">Check</button>
        </div>
      </form>
      <pre id="lookupResult" style="margin-top:10px; font-size:0.85rem; color:var(--muted); white-space:pre-wrap;"></pre>
    </div>
  </div>

  <script>
    function showMsg(id, text, isErr = false) {
      const el = document.getElementById(id);
      el.textContent = text;
      el.className = 'msg ' + (isErr ? 'err' : 'ok');
    }
    async function api(url, opts = {}) {
      const res = await fetch(url, { headers: { 'Content-Type': 'application/json' }, ...opts });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Request failed');
      return data;
    }
    async function loadAll() {
      const [tldData, domData] = await Promise.all([api('/api/tlds'), api('/api/domains')]);
      const sel = document.getElementById('domTld');
      sel.innerHTML = '';
      document.getElementById('tldTable').innerHTML = tldData.tlds.map((t) => {
        if (t.enabled) {
          const opt = document.createElement('option');
          opt.value = t.name; opt.textContent = '.' + t.name;
          sel.appendChild(opt);
        }
        return '<tr><td><strong>.' + t.name + '</strong></td><td><span class="pill ' + (t.enabled ? 'on' : 'off') + '">' + (t.enabled ? 'Active' : 'Disabled') + '</span></td><td><button class="secondary" style="padding:4px 10px;font-size:0.8rem" onclick="toggleTld(\\'' + t.name + '\\',' + !t.enabled + ')">' + (t.enabled ? 'Disable' : 'Enable') + '</button></td></tr>';
      }).join('');
      document.getElementById('domainTable').innerHTML = domData.domains.map((d) => {
        const recs = d.records.map((r) => '<code>' + r.type + ' → ' + r.value + '</code>').join(' ');
        return '<tr><td><strong>' + d.domain + '</strong></td><td>' + d.owner + '</td><td>' + recs + '</td><td><a href="/' + encodeURIComponent(d.domain) + '">Open Site</a></td><td><button class="danger" onclick="removeDomain(\\'' + d.domain + '\\')">Delete</button></td></tr>';
      }).join('');
    }
    async function toggleTld(name, enabled) {
      await api('/api/tlds/' + encodeURIComponent(name), { method: 'PATCH', body: JSON.stringify({ enabled }) });
      loadAll();
    }
    async function removeDomain(domain) {
      if (!confirm('Delete ' + domain + '?')) return;
      await api('/api/domains/' + encodeURIComponent(domain), { method: 'DELETE' });
      loadAll();
    }
    document.getElementById('tldForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const name = document.getElementById('tldName').value;
        const description = document.getElementById('tldDesc').value;
        await api('/api/tlds', { method: 'POST', body: JSON.stringify({ name, description }) });
        showMsg('tldMsg', 'Added .' + name.replace(/^\\.+/, ''));
        e.target.reset(); loadAll();
      } catch (err) { showMsg('tldMsg', err.message, true); }
    });
    document.getElementById('domainForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const sub = document.getElementById('domName').value.trim().replace(/\\.+$/, '');
        const tld = document.getElementById('domTld').value;
        const domain = sub + '.' + tld;
        const type = document.getElementById('recType').value;
        const value = document.getElementById('recValue').value.trim();
        const owner = document.getElementById('domOwner').value.trim();
        const redirectUrl = document.getElementById('domRedirect').value.trim();
        const siteHtml = document.getElementById('domHtml').value.trim();
        await api('/api/domains', { method: 'POST', body: JSON.stringify({ domain, owner, redirectUrl, siteHtml, records: [{ type, value, ttl: 60 }] }) });
        showMsg('domMsg', 'Registered ' + domain);
        e.target.reset(); loadAll();
      } catch (err) { showMsg('domMsg', err.message, true); }
    });
    document.getElementById('lookupForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const domain = document.getElementById('lookupDomain').value.trim();
      const res = await api('/api/lookup?domain=' + encodeURIComponent(domain));
      document.getElementById('lookupResult').textContent = JSON.stringify(res, null, 2);
    });
    loadAll();
  </script>
</body>
</html>`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        },
      });
    }

    try {
      // DoH Endpoint (/dns-query)
      if (pathname === '/dns-query') {
        let packetBytes;
        if (request.method === 'POST') {
          packetBytes = new Uint8Array(await request.arrayBuffer());
        } else if (request.method === 'GET') {
          const dnsParam = url.searchParams.get('dns');
          if (!dnsParam) return new Response('Missing dns parameter', { status: 400 });
          const b64 = dnsParam.replace(/-/g, '+').replace(/_/g, '/');
          const bin = atob(b64);
          packetBytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
        } else {
          return new Response('Method not allowed', { status: 405 });
        }

        const query = parseQuery(packetBytes);
        if (query.questions.length === 0) {
          const resp = buildResponse(query, { rcode: RCODE.FORMERR, authoritative: false });
          return new Response(resp, { headers: { 'Content-Type': 'application/dns-message' } });
        }

        const q = query.questions[0];
        const reg = await loadRegistry(env);
        const customTld = findMatchingTld(reg, q.name);

        if (customTld) {
          const { found, records } = resolveDomain(reg, q.name, q.typeName);
          if (!found) {
            const resp = buildResponse(query, { rcode: RCODE.NXDOMAIN, answers: [], authoritative: true });
            return new Response(resp, { headers: { 'Content-Type': 'application/dns-message' } });
          }
          const answers = records.map((r) => ({ name: q.name, type: r.type, value: r.value, ttl: r.ttl }));
          const resp = buildResponse(query, { rcode: RCODE.NOERROR, answers, authoritative: true });
          return new Response(resp, { headers: { 'Content-Type': 'application/dns-message' } });
        }

        // Forward non-custom domains to Cloudflare public DoH
        const upResp = await fetch('https://cloudflare-dns.com/dns-query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/dns-message', Accept: 'application/dns-message' },
          body: packetBytes,
        });
        const upBuf = await upResp.arrayBuffer();
        return new Response(upBuf, { headers: { 'Content-Type': 'application/dns-message' } });
      }

      if (pathname === '/health') {
        return jsonResp({ ok: true, runtime: 'cloudflare-workers', storage: 'cloudflare-r2' });
      }

      if (pathname === '/api/tlds' && request.method === 'GET') {
        const reg = await loadRegistry(env);
        return jsonResp({ tlds: reg.tlds });
      }

      if (pathname === '/api/tlds' && request.method === 'POST') {
        const body = await request.json();
        const name = normalizeTld(body.name);
        if (!/^[a-z0-9-]{2,32}$/.test(name)) return jsonResp({ error: 'Invalid TLD' }, 400);
        const reg = await loadRegistry(env);
        if (reg.tlds.some((t) => t.name === name)) return jsonResp({ error: `TLD .${name} already exists` }, 400);
        const tld = { name, description: body.description || `Custom TLD (.${name})`, enabled: true, createdAt: new Date().toISOString() };
        reg.tlds.push(tld);
        await saveRegistry(env, reg);
        return jsonResp({ tld }, 201);
      }

      if (pathname.startsWith('/api/tlds/') && request.method === 'PATCH') {
        const name = normalizeTld(decodeURIComponent(pathname.slice('/api/tlds/'.length)));
        const body = await request.json();
        const reg = await loadRegistry(env);
        const tld = reg.tlds.find((t) => t.name === name);
        if (!tld) return jsonResp({ error: 'TLD not found' }, 404);
        tld.enabled = Boolean(body.enabled);
        await saveRegistry(env, reg);
        return jsonResp({ tld });
      }

      if (pathname === '/api/domains' && request.method === 'GET') {
        const reg = await loadRegistry(env);
        const domains = Object.entries(reg.domains).map(([domain, info]) => ({ domain, ...info }));
        return jsonResp({ domains });
      }

      if (pathname === '/api/domains' && request.method === 'POST') {
        const body = await request.json();
        const domain = normalizeDomain(body.domain);
        const parts = domain.split('.');
        if (parts.length < 2) return jsonResp({ error: 'Invalid domain' }, 400);
        const tld = parts[parts.length - 1];
        const reg = await loadRegistry(env);
        if (!reg.tlds.some((t) => t.name === tld && t.enabled)) return jsonResp({ error: `TLD .${tld} is not active` }, 400);
        if (reg.domains[domain]) return jsonResp({ error: `Domain ${domain} already exists` }, 400);
        reg.domains[domain] = {
          owner: body.owner || 'anonymous',
          createdAt: new Date().toISOString(),
          records: body.records || [{ type: 'A', value: '127.0.0.1', ttl: 60 }],
          redirectUrl: body.redirectUrl ? String(body.redirectUrl).trim() : '',
          siteHtml: body.siteHtml ? String(body.siteHtml) : '',
        };
        await saveRegistry(env, reg);
        return jsonResp({ domain: { domain, ...reg.domains[domain] } }, 201);
      }

      if (pathname.startsWith('/api/domains/') && request.method === 'DELETE') {
        const domain = normalizeDomain(decodeURIComponent(pathname.slice('/api/domains/'.length)));
        const reg = await loadRegistry(env);
        if (!reg.domains[domain]) return jsonResp({ error: 'Domain not found' }, 404);
        delete reg.domains[domain];
        await saveRegistry(env, reg);
        return jsonResp({ deleted: domain });
      }

      if (pathname === '/api/lookup') {
        const domain = normalizeDomain(url.searchParams.get('domain'));
        const type = (url.searchParams.get('type') || 'A').toUpperCase();
        const reg = await loadRegistry(env);
        const tld = findMatchingTld(reg, domain);
        if (!tld) return jsonResp({ domain, customTld: false, available: false });
        const res = resolveDomain(reg, domain, type);
        return jsonResp({ domain, customTld: true, tld: `.${tld.name}`, available: !res.found, found: res.found, records: res.records });
      }

      if (pathname.startsWith('/site/')) {
        const domain = normalizeDomain(decodeURIComponent(pathname.slice('/site/'.length)));
        const reg = await loadRegistry(env);
        const info = reg.domains[domain];
        if (!info) return new Response(`Domain ${domain} not found`, { status: 404 });
        return new Response(renderSiteHtml(domain, info), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      }

      if (pathname === '/install/1280.mobileconfig') {
        return new Response(renderMobileConfig(url.origin), {
          headers: {
            'Content-Type': 'application/x-apple-aspen-config',
            'Content-Disposition': 'attachment; filename="1280-dns.mobileconfig"',
          },
        });
      }

      if (pathname === '/' || pathname === '/index.html') {
        return new Response(renderInstallPage(url.origin), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      }

      if (pathname === '/portal') {
        return new Response(renderPortalHtml(url.origin), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      }

      // Clean rewrite: /<domain> (e.g. /tamim.1280) without needing /site/
      const cleanPathDomain = normalizeDomain(decodeURIComponent(pathname.slice(1)));
      if (cleanPathDomain.includes('.') && !cleanPathDomain.includes('/')) {
        const reg = await loadRegistry(env);
        const info = reg.domains[cleanPathDomain];
        if (info) {
          if (info.redirectUrl) {
            return Response.redirect(info.redirectUrl, 302);
          }
          if (info.siteHtml) {
            return new Response(info.siteHtml, { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
          }
          return new Response(renderSiteHtml(cleanPathDomain, info), {
            headers: { 'Content-Type': 'text/html; charset=utf-8' },
          });
        }
      }

      return new Response('Not Found', { status: 404 });
    } catch (err) {
      return jsonResp({ error: err.message }, 500);
    }
  },
};
