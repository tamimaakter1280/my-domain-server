const GATEWAY_BASE = 'https://my-domain-server.tamim1280.workers.dev';
const DEFAULT_TLDS = ['1280'];

let cachedTlds = DEFAULT_TLDS;
let lastFetch = 0;

async function refreshTlds() {
  const now = Date.now();
  if (now - lastFetch < 5 * 60 * 1000 && cachedTlds.length > 0) {
    return cachedTlds;
  }
  try {
    const res = await fetch(`${GATEWAY_BASE}/api/tlds`);
    if (res.ok) {
      const data = await res.json();
      const active = (data.tlds || []).filter((t) => t.enabled).map((t) => t.name.toLowerCase());
      if (active.length > 0) {
        cachedTlds = active;
        lastFetch = now;
      }
    }
  } catch {
    // Keep cached/default TLDs
  }
  return cachedTlds;
}

function extractCustomDomain(rawUrl, tlds) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }

  // Case 1: Chrome turned "tamim.1280" into Google Search
  if (url.hostname.includes('google.') && url.pathname === '/search') {
    const q = (url.searchParams.get('q') || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
    if (q && !q.includes(' ') && tlds.some((tld) => q.endsWith(`.${tld}`))) {
      return q;
    }
  }

  // Case 2: Direct navigation like http://tamim.1280/
  const host = url.hostname.toLowerCase();
  if (tlds.some((tld) => host.endsWith(`.${tld}`))) {
    return host;
  }

  return null;
}

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  if (details.url.startsWith(GATEWAY_BASE)) return;

  const tlds = await refreshTlds();
  const matchedDomain = extractCustomDomain(details.url, tlds);
  if (!matchedDomain) return;

  const targetUrl = `${GATEWAY_BASE}/${encodeURIComponent(matchedDomain)}`;
  chrome.tabs.update(details.tabId, { url: targetUrl });
});

refreshTlds();
