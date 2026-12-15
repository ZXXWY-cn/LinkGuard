/**
 * Zero-configuration public phishing & malware feed synchronization.
 * Automatically pulls and merges public threat intelligence feeds inside the extension.
 */

import { TRUSTED_DOMAINS } from './rules.js';
import { getRegistrableDomain, isPrivateOrLocalHost, parseUrl } from './url-utils.js';

export const PUBLIC_THREAT_FEEDS = [
  {
    id: 'openphish',
    name: 'OpenPhish 钓鱼库',
    url: 'https://openphish.com/feed.txt',
  },
  {
    id: 'cn-malicious',
    name: '中文恶意网址库',
    url: 'https://raw.githubusercontent.com/zzhihao2017/CN-Malicious-website-list/master/%E6%A0%B8%E5%BF%83%E5%88%97%E8%A1%A8%E5%90%88%E9%9B%86.txt',
  },
  {
    id: 'phishing-db',
    name: 'Phishing.Database 活跃库',
    url: 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt',
  },
];

const DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$/;

function extractCandidateDomain(rawLine) {
  if (typeof rawLine !== 'string') return null;
  let line = rawLine.trim().toLowerCase().replace(/^["']+|["',]+$/g, '');
  if (!line || line.startsWith('#') || line.startsWith('!') || line.startsWith('//')) {
    return null;
  }

  // Strip inline comments
  const hashComment = line.indexOf(' #');
  if (hashComment !== -1) line = line.slice(0, hashComment).trim();

  // Hosts format: 0.0.0.0 bad.com or 127.0.0.1 bad.com
  const hostsMatch = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+([^\s]+)$/.exec(line);
  if (hostsMatch) {
    line = hostsMatch[1];
  } else if (line.startsWith('||')) {
    // AdBlock format: ||bad.com^ or ||bad.com^$all
    line = line.slice(2).split('^')[0].split('/')[0];
  } else if (line.includes('://')) {
    const parsed = parseUrl(line);
    if (!parsed || !parsed.hostname) return null;
    line = parsed.hostname;
  } else {
    // Bare domain or domain/path
    line = line.split('/')[0].split(':')[0];
  }

  line = line.replace(/^\.+|\.+$/g, '');
  if (!DOMAIN_REGEX.test(line)) return null;
  if (isPrivateOrLocalHost(line)) return null;

  const reg = getRegistrableDomain(line);
  if (TRUSTED_DOMAINS.has(line) || TRUSTED_DOMAINS.has(reg)) {
    return null;
  }

  return line;
}

/**
 * Parse raw text feed (URLs, AdBlock rules, hosts entries, or bare domains)
 * into a deduplicated array of safe-filtered malicious domains.
 */
export function parseThreatFeedText(text, maxCount = 15000) {
  if (typeof text !== 'string' || !text) return [];
  const seen = new Set();
  const lines = text.split(/\r?\n/);

  for (const line of lines) {
    const dom = extractCandidateDomain(line);
    if (dom && !seen.has(dom)) {
      seen.add(dom);
      if (seen.size >= maxCount) break;
    }
  }
  return Array.from(seen);
}

async function fetchTextWithTimeout(url, timeoutMs = 12000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: 'GET',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return await resp.text();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch and merge all built-in public phishing/malware feeds plus an optional custom JSON feed.
 */
export async function fetchAllPublicFeeds({
  includePublicFeeds = true,
  customJsonUrl = '',
  timeoutMs = 12000,
  maxDomains = 15000,
} = {}) {
  const domainSet = new Set();
  const patternSet = new Set();
  const sources = [];

  if (includePublicFeeds) {
    const settled = await Promise.allSettled(
      PUBLIC_THREAT_FEEDS.map(async (feed) => {
        const text = await fetchTextWithTimeout(feed.url, timeoutMs);
        const list = parseThreatFeedText(text, maxDomains);
        return { feed, list };
      })
    );

    for (let i = 0; i < PUBLIC_THREAT_FEEDS.length; i += 1) {
      const feed = PUBLIC_THREAT_FEEDS[i];
      const item = settled[i];
      const perFeedCap = Math.min(6000, maxDomains);
      if (item.status === 'fulfilled') {
        let added = 0;
        for (const d of item.value.list) {
          if (added >= perFeedCap || domainSet.size >= maxDomains) break;
          if (!domainSet.has(d)) {
            domainSet.add(d);
            added += 1;
          }
        }
        sources.push({
          id: feed.id,
          name: feed.name,
          ok: true,
          count: added,
        });
      } else {
        sources.push({
          id: feed.id,
          name: feed.name,
          ok: false,
          count: 0,
          error: item.reason?.message || '拉取失败',
        });
      }
    }
  }

  const trimmedCustom = (customJsonUrl || '').trim();
  if (trimmedCustom && /^https?:\/\//i.test(trimmedCustom)) {
    try {
      const rawJson = await fetchTextWithTimeout(trimmedCustom, timeoutMs);
      const parsed = JSON.parse(rawJson);
      if (parsed && Array.isArray(parsed.domains)) {
        let added = 0;
        for (const rawDom of parsed.domains) {
          if (domainSet.size >= maxDomains) break;
          const dom = extractCandidateDomain(String(rawDom));
          if (dom && !domainSet.has(dom)) {
            domainSet.add(dom);
            added += 1;
          }
        }
        if (Array.isArray(parsed.urlPatterns)) {
          for (const pat of parsed.urlPatterns.slice(0, 500)) {
            if (typeof pat === 'string' && pat.trim()) patternSet.add(pat.trim());
          }
        }
        sources.push({
          id: 'custom-json',
          name: '自定义远程规则库',
          ok: true,
          count: added,
        });
      } else {
        sources.push({
          id: 'custom-json',
          name: '自定义远程规则库',
          ok: false,
          count: 0,
          error: 'JSON 格式无效',
        });
      }
    } catch (err) {
      sources.push({
        id: 'custom-json',
        name: '自定义远程规则库',
        ok: false,
        count: 0,
        error: err?.message || '拉取失败',
      });
    }
  }

  const anySuccess = sources.some((s) => s.ok);
  return {
    ok: anySuccess,
    updatedAt: new Date().toISOString(),
    domains: Array.from(domainSet),
    urlPatterns: Array.from(patternSet),
    sources,
  };
}
