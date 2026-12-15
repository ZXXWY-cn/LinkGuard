/**
 * Pure-JS URL and domain parsing utilities compatible with both Browser/ServiceWorker
 * and standalone JS runtimes (e.g. JavaScriptCore `jsc` without `globalThis.URL`).
 */

const TWO_PART_SUFFIXES = new Set([
  'com.cn',
  'gov.cn',
  'edu.cn',
  'org.cn',
  'net.cn',
  'ac.cn',
  'mil.cn',
  'co.uk',
  'org.uk',
  'ac.uk',
  'gov.uk',
  'com.hk',
  'edu.hk',
  'gov.hk',
  'com.tw',
  'edu.tw',
  'gov.tw',
  'co.jp',
  'or.jp',
  'ne.jp',
  'com.au',
  'com.sg',
  'com.my',
  'co.kr',
]);

/**
 * Parse a raw URL string into normalized parts.
 * Returns null for invalid or empty inputs.
 */
export function parseUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  if (typeof URL === 'function') {
    try {
      const u = new URL(trimmed);
      return {
        href: u.href,
        protocol: u.protocol.toLowerCase(),
        hostname: u.hostname.toLowerCase().replace(/^\[|\]$/g, ''),
        port: u.port || '',
        pathname: u.pathname || '/',
        search: u.search || '',
        hash: u.hash || '',
        username: u.username || '',
        password: u.password || '',
      };
    } catch {
      return null;
    }
  }

  // Fallback parser for runtimes without global URL (e.g., macOS jsc)
  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/.exec(trimmed);
  if (!schemeMatch) return null;

  const protocol = schemeMatch[1].toLowerCase() + ':';
  const rest = schemeMatch[2];

  if (!rest.startsWith('//')) {
    return {
      href: trimmed,
      protocol,
      hostname: '',
      port: '',
      pathname: rest,
      search: '',
      hash: '',
      username: '',
      password: '',
    };
  }

  let body = rest.slice(2);
  let hash = '';
  const hashIdx = body.indexOf('#');
  if (hashIdx !== -1) {
    hash = body.slice(hashIdx);
    body = body.slice(0, hashIdx);
  }

  let search = '';
  const queryIdx = body.indexOf('?');
  if (queryIdx !== -1) {
    search = body.slice(queryIdx);
    body = body.slice(0, queryIdx);
  }

  let authority = body;
  let pathname = '/';
  const slashIdx = body.indexOf('/');
  if (slashIdx !== -1) {
    authority = body.slice(0, slashIdx);
    pathname = body.slice(slashIdx) || '/';
  }

  if (!authority) return null;

  let username = '';
  let password = '';
  let hostPort = authority;
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) {
    const userInfo = authority.slice(0, atIdx);
    hostPort = authority.slice(atIdx + 1);
    const colonIdx = userInfo.indexOf(':');
    if (colonIdx !== -1) {
      username = userInfo.slice(0, colonIdx);
      password = userInfo.slice(colonIdx + 1);
    } else {
      username = userInfo;
    }
  }

  let hostname = '';
  let port = '';
  if (hostPort.startsWith('[')) {
    const endBracket = hostPort.indexOf(']');
    if (endBracket === -1) return null;
    hostname = hostPort.slice(1, endBracket).toLowerCase();
    const after = hostPort.slice(endBracket + 1);
    if (after.startsWith(':')) {
      port = after.slice(1);
    }
  } else {
    const colonIdx = hostPort.lastIndexOf(':');
    if (colonIdx !== -1) {
      hostname = hostPort.slice(0, colonIdx).toLowerCase();
      port = hostPort.slice(colonIdx + 1);
    } else {
      hostname = hostPort.toLowerCase();
    }
  }

  if (!hostname) return null;

  return {
    href: trimmed,
    protocol,
    hostname,
    port,
    pathname,
    search,
    hash,
    username,
    password,
  };
}

/**
 * Determine whether hostname is an IPv4 or IPv6 literal.
 */
export function isIpAddress(hostname) {
  if (!hostname) return false;
  // IPv4 check
  const ipv4Parts = hostname.split('.');
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    return true;
  }
  // IPv6 check (contains colons and valid hex/colon chars)
  if (hostname.includes(':') && /^[0-9a-f:.]+$/i.test(hostname)) {
    return true;
  }
  return false;
}

/**
 * Determine whether hostname points to localhost, LAN, or private address space.
 */
export function isPrivateOrLocalHost(hostname) {
  if (!hostname) return false;
  const host = hostname.toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host === '::1'
  ) {
    return true;
  }

  const ipv4Parts = host.split('.');
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    const [a, b] = ipv4Parts.map(Number);
    if (a === 127) return true; // Loopback
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 169 && b === 254) return true; // Link-local / metadata
    if (a === 0) return true;
  }

  if (host.startsWith('fe80:') || host.startsWith('fc00:') || host.startsWith('fd')) {
    return true;
  }

  return false;
}

/**
 * Extract eTLD+1 registrable domain (with common two-part public suffix awareness).
 */
export function getRegistrableDomain(hostname) {
  if (!hostname) return '';
  const clean = hostname.toLowerCase().replace(/\.+$/, '');
  if (isIpAddress(clean)) return clean;

  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;

  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (TWO_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }

  return lastTwo;
}

/**
 * Strip hash fragment and normalize hostname for consistent cache keys.
 */
export function normalizeUrlForCache(rawUrl) {
  const parsed = parseUrl(rawUrl);
  if (!parsed) return String(rawUrl || '').trim();
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return parsed.href;
  }
  const portPart = parsed.port ? `:${parsed.port}` : '';
  return `${parsed.protocol}//${parsed.hostname}${portPart}${parsed.pathname}${parsed.search}`;
}

/**
 * Check if any DNS label uses Punycode (IDN homograph risk).
 */
export function hasPunycode(hostname) {
  if (!hostname) return false;
  return hostname
    .toLowerCase()
    .split('.')
    .some((label) => label.startsWith('xn--'));
}

/**
 * Normalize common leetspeak / visual lookalike characters for brand-spoofing detection.
 */
export function normalizeLookalike(str) {
  if (!str) return '';
  return str
    .toLowerCase()
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/8/g, 'b');
}

/**
 * Check whether a hostname matches a domain entry (exact or subdomain).
 */
export function hostMatchesDomain(hostname, domain) {
  if (!hostname || !domain) return false;
  const h = hostname.toLowerCase();
  const d = domain.toLowerCase();
  return h === d || h.endsWith(`.${d}`);
}
