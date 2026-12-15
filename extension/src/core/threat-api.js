/**
 * Optional cloud threat intelligence and short-link resolver clients.
 * All calls enforce strict timeouts and fail gracefully without blocking navigation.
 */

function toBase64UrlNoPad(str) {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 1500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Expand a short URL via a user-configured Cloudflare Worker endpoint.
 * Returns { finalUrl, hops } or null on failure.
 */
export async function expandShortUrl(rawUrl, workerEndpoint, timeoutMs = 1500) {
  if (!workerEndpoint || !rawUrl) return null;
  try {
    const base = workerEndpoint.trim().replace(/\/+$/, '');
    const endpoint = `${base}/?url=${encodeURIComponent(rawUrl)}`;
    const resp = await fetchWithTimeout(endpoint, { method: 'GET' }, timeoutMs);
    if (!resp.ok) return null;
    const data = await resp.json();
    if (data && data.ok && typeof data.finalUrl === 'string' && /^https?:\/\//i.test(data.finalUrl)) {
      return {
        finalUrl: data.finalUrl,
        hops: Array.isArray(data.hops) ? data.hops : [rawUrl, data.finalUrl],
      };
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Query Google Safe Browsing Lookup API v4.
 */
export async function checkGoogleSafeBrowsing(rawUrl, apiKey, timeoutMs = 1500) {
  if (!apiKey || !rawUrl) return null;
  try {
    const endpoint = `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(
      apiKey.trim()
    )}`;
    const payload = {
      client: {
        clientId: 'linkguard-extension',
        clientVersion: '1.0.0',
      },
      threatInfo: {
        threatTypes: [
          'MALWARE',
          'SOCIAL_ENGINEERING',
          'UNWANTED_SOFTWARE',
          'POTENTIALLY_HARMFUL_APPLICATION',
        ],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url: rawUrl }],
      },
    };
    const resp = await fetchWithTimeout(
      endpoint,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
      timeoutMs
    );
    if (!resp.ok) return null;
    const data = await resp.json();
    if (data && Array.isArray(data.matches) && data.matches.length > 0) {
      return {
        malicious: true,
        threatType: data.matches[0].threatType || 'MALWARE',
      };
    }
    return { malicious: false };
  } catch {
    return null;
  }
}

/**
 * Query VirusTotal v3 cached URL report (read-only GET to protect privacy and quota).
 */
export async function checkVirusTotal(rawUrl, apiKey, timeoutMs = 2000) {
  if (!apiKey || !rawUrl) return null;
  try {
    const urlId = toBase64UrlNoPad(rawUrl);
    const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;
    const resp = await fetchWithTimeout(
      endpoint,
      {
        method: 'GET',
        headers: {
          'x-apikey': apiKey.trim(),
        },
      },
      timeoutMs
    );
    if (!resp.ok) return null;
    const json = await resp.json();
    const stats = json?.data?.attributes?.last_analysis_stats;
    if (!stats) return null;
    const maliciousCount = Number(stats.malicious || 0);
    const suspiciousCount = Number(stats.suspicious || 0);
    return {
      malicious: maliciousCount >= 2,
      suspicious: maliciousCount === 1 || suspiciousCount >= 2,
      positives: maliciousCount,
      suspiciousCount,
    };
  } catch {
    return null;
  }
}

/**
 * Query abuse.ch URLHaus URL lookup API (opt-in).
 */
export async function checkUrlHaus(rawUrl, timeoutMs = 1500) {
  if (!rawUrl) return null;
  try {
    const body = new URLSearchParams({ url: rawUrl }).toString();
    const resp = await fetchWithTimeout(
      'https://urlhaus-api.abuse.ch/v1/url/',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      },
      timeoutMs
    );
    if (!resp.ok) return null;
    const data = await resp.json();
    if (data && data.query_status === 'ok') {
      return {
        malicious: true,
        threat: data.threat || 'malware_download',
      };
    }
    return { malicious: false };
  } catch {
    return null;
  }
}
