import { startDnsServer } from './dns-server.js';
import { startWebServer } from './web-server.js';
import { initStore } from './store.js';
import { isR2Configured } from './r2-storage.js';

const IS_RENDER = Boolean(process.env.RENDER);
const ENABLE_UDP_DNS = process.env.ENABLE_UDP_DNS
  ? process.env.ENABLE_UDP_DNS === 'true'
  : !IS_RENDER;

const DNS_HOST = process.env.DNS_HOST || '0.0.0.0';
const DNS_PORT = Number(process.env.DNS_PORT || 53);
const WEB_HOST = process.env.WEB_HOST || '0.0.0.0';
const WEB_PORT = Number(process.env.PORT || process.env.WEB_PORT || 8080);

async function main() {
  await initStore();

  let activeDnsPort = null;
  if (ENABLE_UDP_DNS) {
    try {
      await startDnsServer({ host: DNS_HOST, port: DNS_PORT });
      activeDnsPort = DNS_PORT;
    } catch (err) {
      if (err.code === 'EACCES' || err.code === 'EADDRINUSE') {
        console.error(`[DNS] Could not bind port ${DNS_PORT} (${err.code}).`);
        console.error('[DNS] Run as Administrator, or set ENABLE_UDP_DNS=false / DNS_PORT=5353.');
        process.exit(1);
      }
      throw err;
    }
  }

  const web = await startWebServer({ host: WEB_HOST, port: WEB_PORT, dnsPort: activeDnsPort || 'DoH-only' });

  console.log('====================================================');
  console.log('  My Domain Server is running!');
  if (activeDnsPort) {
    console.log(`  DNS Server (UDP + TCP) : ${DNS_HOST}:${activeDnsPort}`);
  } else {
    console.log('  DNS Server (UDP + TCP) : Disabled (Cloud/DoH mode)');
  }
  console.log(`  Web Portal & API       : http://localhost:${web.port}`);
  console.log(`  DNS-over-HTTPS (DoH)   : http://localhost:${web.port}/dns-query`);
  console.log(`  Storage Backend        : ${isR2Configured() ? 'Cloudflare R2 + Local' : 'Local JSON'}`);
  console.log('====================================================');
}

main().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
