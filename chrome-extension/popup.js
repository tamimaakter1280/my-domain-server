const GATEWAY = 'https://my-domain-server.tamim1280.workers.dev';

document.getElementById('goBtn').addEventListener('click', () => {
  const dom = document.getElementById('domInput').value.trim().toLowerCase();
  if (!dom) return;
  chrome.tabs.create({ url: `${GATEWAY}/${encodeURIComponent(dom)}` });
});

document.getElementById('portalBtn').addEventListener('click', () => {
  chrome.tabs.create({ url: GATEWAY });
});

fetch(`${GATEWAY}/api/tlds`)
  .then((r) => r.json())
  .then((data) => {
    const active = (data.tlds || []).filter((t) => t.enabled).map((t) => `.${t.name}`);
    if (active.length) {
      document.getElementById('tldList').textContent = `Active TLDs: ${active.join(', ')}`;
    }
  })
  .catch(() => {});
