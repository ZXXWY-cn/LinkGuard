/**
 * Cloudflare Worker: Safe Short-Link Resolver for LinkGuard
 * Resolves up to 5 HTTP redirect hops without executing page scripts,
 * while blocking SSRF to private, loopback, or metadata IP addresses.
 */

const MAX_HOPS = 5;
const REQUEST_TIMEOUT_MS = 3000;

function isBlockedHostname(hostname) {
  const host = (hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host === '::1' ||
    host.endsWith('.internal')
  ) {
    return true;
  }

  const ipv4 = host.split('.');
  if (ipv4.length === 4 && ipv4.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    const [a, b] = ipv4.map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  if (host.startsWith('fe80:') || host.startsWith('fc00:') || host.startsWith('fd')) {
    return true;
  }

  return false;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Cache-Control': 'public, max-age=300',
    },
  });
}

export default {
  async fetch(request) {
    if (request.method === 'OPTIONS') {
      return jsonResponse({ ok: true }, 204);
    }
    if (request.method !== 'GET') {
      return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
    }

    const reqUrl = new URL(request.url);
    const targetParam = reqUrl.searchParams.get('url');
    if (!targetParam) {
      return jsonResponse({ ok: false, error: 'Missing ?url= parameter' }, 400);
    }

    let currentUrl;
    try {
      const parsed = new URL(targetParam);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return jsonResponse({ ok: false, error: 'Only http/https URLs are supported' }, 400);
      }
      if (isBlockedHostname(parsed.hostname)) {
        return jsonResponse({ ok: false, error: 'Blocked private/internal host' }, 403);
      }
      currentUrl = parsed.href;
    } catch {
      return jsonResponse({ ok: false, error: 'Invalid URL' }, 400);
    }

    const hops = [currentUrl];

    for (let i = 0; i < MAX_HOPS; i += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

      try {
        const resp = await fetch(currentUrl, {
          method: 'HEAD',
          redirect: 'manual',
          signal: controller.signal,
          headers: {
            'User-Agent': 'LinkGuard-Shortlink-Resolver/1.0',
          },
        });
        clearTimeout(timer);

        const location = resp.headers.get('location');
        if (resp.status >= 300 && resp.status < 400 && location) {
          const nextParsed = new URL(location, currentUrl);
          if (
            (nextParsed.protocol !== 'http:' && nextParsed.protocol !== 'https:') ||
            isBlockedHostname(nextParsed.hostname)
          ) {
            break;
          }
          currentUrl = nextParsed.href;
          hops.push(currentUrl);
          continue;
        }
        break;
      } catch {
        clearTimeout(timer);
        break;
      }
    }

    return jsonResponse({
      ok: true,
      originalUrl: hops[0],
      finalUrl: currentUrl,
      hops,
    });
  },
};
