import { analyzeUrl } from '../core/analyzer.js';
import { fetchAllPublicFeeds } from '../core/feed-sync.js';
import { evaluateDownloadRisk } from '../core/rules.js';
import {
  DEFAULT_SETTINGS,
  addBypassToken,
  addWhitelist,
  appendLog,
  getCustomBlacklist,
  getPendingDownload,
  getSettings,
  getSyncedBlocklist,
  getWhitelist,
  hasBypassToken,
  incrementStat,
  removePendingDownload,
  removeWhitelist,
  savePendingDownload,
  saveSyncedBlocklist,
} from '../core/storage.js';
import {
  checkGoogleSafeBrowsing,
  checkUrlHaus,
  checkVirusTotal,
  expandShortUrl,
} from '../core/threat-api.js';
import { normalizeUrlForCache, parseUrl } from '../core/url-utils.js';

const CACHE_MAX = 500;
const CACHE_TTL_MS = 10 * 60 * 1000;
const SYNC_ALARM_NAME = 'linkguard-sync-blocklist';
const STALE_SYNC_MS = 20 * 60 * 60 * 1000;

let initPromise = null;
let syncInFlight = null;
let pendingCheckedDelta = 0;
let checkedFlushTimer = null;

let state = {
  settings: { ...DEFAULT_SETTINGS },
  whitelist: [],
  customBlacklist: [],
  blocklistDomains: new Set(),
  blocklistPatterns: [],
  syncMeta: {
    updatedAt: null,
    syncedCount: 0,
    totalCount: 0,
    sources: [],
  },
};

const resultCache = new Map();
const inFlightRequests = new Map();

function buildBlocklistSets(bundled, synced) {
  const domains = new Set();
  const patterns = [];

  for (const src of [bundled, synced]) {
    if (!src) continue;
    if (Array.isArray(src.domains)) {
      for (const d of src.domains) {
        if (typeof d === 'string' && d.trim()) {
          domains.add(d.trim().toLowerCase());
        }
      }
    }
    if (Array.isArray(src.urlPatterns)) {
      for (const p of src.urlPatterns) {
        if (typeof p === 'string' && p.trim() && !patterns.includes(p.trim())) {
          patterns.push(p.trim());
        }
      }
    }
  }
  return { domains, patterns };
}

async function loadBundledBlocklist() {
  try {
    const url = chrome.runtime.getURL('src/data/blocklist.json');
    const resp = await fetch(url);
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

async function refreshState() {
  const [settings, whitelist, customBlacklist, bundled, synced] = await Promise.all([
    getSettings(),
    getWhitelist(),
    getCustomBlacklist(),
    loadBundledBlocklist(),
    getSyncedBlocklist(),
  ]);
  const { domains, patterns } = buildBlocklistSets(bundled, synced);
  state = {
    settings,
    whitelist,
    customBlacklist,
    blocklistDomains: domains,
    blocklistPatterns: patterns,
    syncMeta: {
      updatedAt: synced?.updatedAt || bundled?.updatedAt || null,
      syncedCount: Array.isArray(synced?.domains) ? synced.domains.length : 0,
      totalCount: domains.size,
      sources: Array.isArray(synced?.sources) ? synced.sources : [],
    },
  };
}

function queueCheckedIncrement(delta = 1) {
  pendingCheckedDelta += delta;
  if (pendingCheckedDelta >= 10) {
    const amount = pendingCheckedDelta;
    pendingCheckedDelta = 0;
    if (checkedFlushTimer) {
      clearTimeout(checkedFlushTimer);
      checkedFlushTimer = null;
    }
    incrementStat('checkedCount', amount).catch(() => {});
    return;
  }
  if (!checkedFlushTimer) {
    checkedFlushTimer = setTimeout(() => {
      checkedFlushTimer = null;
      if (pendingCheckedDelta > 0) {
        const amount = pendingCheckedDelta;
        pendingCheckedDelta = 0;
        incrementStat('checkedCount', amount).catch(() => {});
      }
    }, 3000);
  }
}

async function updateTabBadge(tabId, tabUrl) {
  if (!tabId || !chrome.action) return;
  try {
    if (!state.settings.enabled || !tabUrl || !/^https?:\/\//i.test(tabUrl)) {
      await chrome.action.setBadgeText({ tabId, text: '' });
      return;
    }
    const cacheKey = normalizeUrlForCache(tabUrl);
    const result = getCachedResult(cacheKey) || analyzeUrl(tabUrl, getContext());
    if (result.level === 'danger') {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
      await chrome.action.setBadgeText({ tabId, text: '!' });
    } else if (result.level === 'warn') {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
      await chrome.action.setBadgeText({ tabId, text: '?' });
    } else {
      await chrome.action.setBadgeText({ tabId, text: '' });
    }
  } catch {
    // Tab may have been closed
  }
}

function ensureInitialized() {
  if (!initPromise) {
    initPromise = refreshState().catch((err) => {
      initPromise = null;
      throw err;
    });
  }
  return initPromise;
}

function getCachedResult(key) {
  const entry = resultCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    resultCache.delete(key);
    return null;
  }
  // Refresh LRU position
  resultCache.delete(key);
  resultCache.set(key, entry);
  return entry.result;
}

function setCachedResult(key, result) {
  if (resultCache.has(key)) {
    resultCache.delete(key);
  } else if (resultCache.size >= CACHE_MAX) {
    const oldestKey = resultCache.keys().next().value;
    if (oldestKey !== undefined) resultCache.delete(oldestKey);
  }
  resultCache.set(key, {
    result,
    expiresAt: Date.now() + CACHE_TTL_MS,
  });
}

function getContext() {
  return {
    whitelist: state.whitelist,
    customBlacklist: state.customBlacklist,
    blocklistDomains: state.blocklistDomains,
    blocklistPatterns: state.blocklistPatterns,
  };
}

async function queryCloudSignals(targetUrl) {
  const { settings } = state;
  const tasks = {};
  if (settings.gsbApiKey) {
    tasks.gsb = checkGoogleSafeBrowsing(targetUrl, settings.gsbApiKey, 1500);
  }
  if (settings.vtApiKey) {
    tasks.vt = checkVirusTotal(targetUrl, settings.vtApiKey, 2000);
  }
  if (settings.enableUrlHausApi) {
    tasks.urlhaus = checkUrlHaus(targetUrl, 1500);
  }

  const keys = Object.keys(tasks);
  if (keys.length === 0) return null;

  const settled = await Promise.all(keys.map((k) => tasks[k]));
  const signals = {};
  let hasAny = false;
  keys.forEach((k, idx) => {
    if (settled[idx]) {
      signals[k] = settled[idx];
      hasAny = true;
    }
  });
  return hasAny ? signals : null;
}

async function evaluateUrlFull(rawUrl, options = {}) {
  await ensureInitialized();
  const cacheKey = normalizeUrlForCache(rawUrl);

  if (!options.forceRefresh) {
    const cached = getCachedResult(cacheKey);
    if (cached) return cached;
  }

  if (inFlightRequests.has(cacheKey)) {
    return inFlightRequests.get(cacheKey);
  }

  const promise = (async () => {
    const ctx = getContext();
    let result = analyzeUrl(rawUrl, ctx);
    let targetForCloud = result.finalUrl || rawUrl;

    // Expand short links when worker URL is configured
    if (result.isShortLink && state.settings.shortlinkWorkerUrl) {
      const expanded = await expandShortUrl(rawUrl, state.settings.shortlinkWorkerUrl, 1500);
      if (expanded && expanded.finalUrl) {
        targetForCloud = expanded.finalUrl;
        const expandedResult = analyzeUrl(expanded.finalUrl, {
          ...ctx,
          shortExpanded: true,
        });
        result = {
          ...expandedResult,
          url: rawUrl,
          shortUrl: rawUrl,
          finalUrl: expanded.finalUrl,
          hops: expanded.hops,
          isShortLink: true,
        };
        result.reasons.unshift({
          code: 'SHORTLINK_EXPANDED',
          severity: expandedResult.level === 'safe' ? 'info' : expandedResult.level,
          title: '已完成短链接透视还原',
          detail: `原始短链已安全展开至目标地址：${expanded.finalUrl}`,
        });
      }
    }

    // Query optional cloud APIs if not already decided by whitelist or local blacklist
    const needsCloud =
      result.source !== 'whitelist' &&
      result.source !== 'local-network' &&
      result.source !== 'scheme-exempt' &&
      result.source !== 'custom-blacklist' &&
      result.level !== 'danger';

    if (needsCloud && /^https?:\/\//i.test(targetForCloud)) {
      const cloudSignals = await queryCloudSignals(targetForCloud);
      if (cloudSignals) {
        const merged = analyzeUrl(targetForCloud, {
          ...ctx,
          cloudSignals,
          shortExpanded: Boolean(result.shortUrl),
        });
        result = {
          ...merged,
          url: result.url,
          shortUrl: result.shortUrl,
          finalUrl: targetForCloud,
          hops: result.hops,
          isShortLink: result.isShortLink,
        };
      }
    }

    setCachedResult(cacheKey, result);
    queueCheckedIncrement(1);
    return result;
  })();

  inFlightRequests.set(cacheKey, promise);
  try {
    return await promise;
  } finally {
    inFlightRequests.delete(cacheKey);
  }
}

async function syncRemoteBlocklist(customUrl, { forcePublic = false } = {}) {
  if (syncInFlight) return syncInFlight;

  syncInFlight = (async () => {
    await ensureInitialized();
    const targetCustomUrl = (customUrl !== undefined ? customUrl : state.settings.remoteBlocklistUrl || '').trim();
    const includePublic = forcePublic || Boolean(state.settings.enableAutoFeedSync);

    if (!includePublic && (!targetCustomUrl || !/^https?:\/\//i.test(targetCustomUrl))) {
      return { ok: false, error: '未开启公开库自动更新且未配置有效自定义规则库 URL' };
    }

    const res = await fetchAllPublicFeeds({
      includePublicFeeds: includePublic,
      customJsonUrl: targetCustomUrl,
      timeoutMs: 12000,
      maxDomains: 15000,
    });

    if (!res.ok) {
      return {
        ok: false,
        error: '所有规则源均拉取失败，请检查网络连接',
        sources: res.sources,
      };
    }

    const sanitized = {
      version: res.updatedAt.slice(0, 10),
      updatedAt: res.updatedAt,
      domains: res.domains,
      urlPatterns: res.urlPatterns,
      sources: res.sources,
    };

    await saveSyncedBlocklist(sanitized);
    await refreshState();
    resultCache.clear();

    return {
      ok: true,
      count: sanitized.domains.length,
      totalCount: state.blocklistDomains.size,
      updatedAt: sanitized.updatedAt,
      sources: sanitized.sources,
    };
  })();

  try {
    return await syncInFlight;
  } finally {
    syncInFlight = null;
  }
}

async function maybeAutoSyncIfStale() {
  await ensureInitialized();
  if (!state.settings.enabled || !state.settings.enableAutoFeedSync) return;
  const synced = await getSyncedBlocklist();
  const updatedMs = synced?.updatedAt ? Date.parse(synced.updatedAt) : 0;
  const isStale = !synced || !Number.isFinite(updatedMs) || Date.now() - updatedMs >= STALE_SYNC_MS;
  if (isStale) {
    await syncRemoteBlocklist(undefined, { forcePublic: true });
  }
}

// ---------- Top-Level Chrome Event Listeners ----------

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(SYNC_ALARM_NAME, { delayInMinutes: 1, periodInMinutes: 1440 });
  maybeAutoSyncIfStale().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.get(SYNC_ALARM_NAME, (existing) => {
    if (!existing) {
      chrome.alarms.create(SYNC_ALARM_NAME, { delayInMinutes: 1, periodInMinutes: 1440 });
    }
  });
  maybeAutoSyncIfStale().catch(() => {});
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === SYNC_ALARM_NAME) {
    ensureInitialized()
      .then(() => {
        if (state.settings.enableAutoFeedSync || state.settings.remoteBlocklistUrl) {
          return syncRemoteBlocklist();
        }
        return null;
      })
      .catch(() => {});
  }
});

chrome.tabs.onActivated.addListener(({ tabId }) => {
  ensureInitialized()
    .then(() => chrome.tabs.get(tabId))
    .then((tab) => updateTabBadge(tabId, tab?.url))
    .catch(() => {});
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' && !changeInfo.url) return;
  ensureInitialized()
    .then(() => updateTabBadge(tabId, changeInfo.url || tab?.url))
    .catch(() => {});
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== 'local') return;
  if (
    changes.lg_settings ||
    changes.lg_whitelist ||
    changes.lg_custom_blacklist ||
    changes.lg_synced_blocklist
  ) {
    refreshState()
      .then(() => resultCache.clear())
      .catch(() => {});
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || !message.type) return false;

  (async () => {
    await ensureInitialized();

    switch (message.type) {
      case 'PREFETCH_URL': {
        if (!state.settings.enabled || !state.settings.enableHoverPrefetch) {
          sendResponse({ ok: true, disabled: true, result: null });
          return;
        }
        const result = await evaluateUrlFull(message.url);
        sendResponse({ ok: true, result, settings: state.settings });
        return;
      }

      case 'PREFETCH_BATCH': {
        if (!state.settings.enabled || !state.settings.enableSearchPageBadges) {
          sendResponse({ ok: true, disabled: true, results: {}, settings: state.settings });
          return;
        }
        const rawList = Array.isArray(message.urls) ? message.urls.slice(0, 25) : [];
        const uniqueUrls = Array.from(
          new Set(rawList.filter((u) => typeof u === 'string' && /^https?:\/\//i.test(u)))
        );
        const evaluated = await Promise.all(uniqueUrls.map((u) => evaluateUrlFull(u)));
        const results = {};
        uniqueUrls.forEach((u, idx) => {
          results[u] = evaluated[idx];
        });
        sendResponse({ ok: true, results, settings: state.settings });
        return;
      }

      case 'CHECK_URL': {
        const forceRefresh = Boolean(message.forceRefresh);
        const result = await evaluateUrlFull(message.url, { forceRefresh });
        const bypass = await hasBypassToken(message.url);

        if (
          !message.manual &&
          !bypass &&
          state.settings.enabled &&
          (result.level === 'danger' || result.level === 'warn')
        ) {
          await incrementStat('blockedCount', 1);
          await appendLog({
            kind: 'link',
            action: state.settings.protectionLevel === 'notify' ? 'notified' : 'intercepted',
            url: result.url,
            finalUrl: result.finalUrl,
            domain: result.domain,
            level: result.level,
            score: result.score,
            reasons: result.reasons.map((r) => r.title),
          });
        }

        sendResponse({
          ok: true,
          result,
          bypass,
          settings: state.settings,
        });
        return;
      }

      case 'ALLOW_ONCE': {
        if (message.url) {
          await addBypassToken(message.url);
        }
        if (message.finalUrl && message.finalUrl !== message.url) {
          await addBypassToken(message.finalUrl);
        }
        sendResponse({ ok: true });
        return;
      }

      case 'ADD_WHITELIST': {
        const list = await addWhitelist(message.domain);
        await refreshState();
        resultCache.clear();
        sendResponse({ ok: true, whitelist: list });
        return;
      }

      case 'REMOVE_WHITELIST': {
        const list = await removeWhitelist(message.domain);
        await refreshState();
        resultCache.clear();
        sendResponse({ ok: true, whitelist: list });
        return;
      }

      case 'LOG_CLICKFIX': {
        await incrementStat('blockedCount', 1);
        await appendLog({
          kind: 'clickfix',
          action: 'intercepted',
          url: message.pageUrl || sender?.tab?.url || '',
          domain: message.domain || '',
          level: 'danger',
          score: 95,
          reasons: ['拦截 ClickFix 假验证码恶意剪贴板指令'],
          snippet: message.snippet || '',
        });
        sendResponse({ ok: true });
        return;
      }

      case 'GET_TAB_STATUS': {
        const targetUrl = message.url;
        if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) {
          sendResponse({
            ok: true,
            result: null,
            settings: state.settings,
            whitelisted: false,
            syncMeta: state.syncMeta,
          });
          return;
        }
        const parsed = parseUrl(targetUrl);
        const cacheKey = normalizeUrlForCache(targetUrl);
        const result = getCachedResult(cacheKey) || analyzeUrl(targetUrl, getContext());
        const whitelisted = Boolean(
          parsed && state.whitelist.some((w) => parsed.hostname === w || parsed.hostname.endsWith(`.${w}`))
        );
        sendResponse({
          ok: true,
          result,
          settings: state.settings,
          whitelisted,
          syncMeta: state.syncMeta,
        });
        return;
      }

      case 'GET_SYNC_STATUS': {
        sendResponse({ ok: true, syncMeta: state.syncMeta });
        return;
      }

      case 'SYNC_BLOCKLIST': {
        const res = await syncRemoteBlocklist(message.url, { forcePublic: Boolean(message.forcePublic) });
        sendResponse(res);
        return;
      }

      case 'GET_PENDING_DOWNLOAD': {
        const info = await getPendingDownload(message.downloadId);
        sendResponse({ ok: true, info });
        return;
      }

      case 'RESUME_DOWNLOAD': {
        const id = Number(message.downloadId);
        if (Number.isFinite(id)) {
          if (chrome.downloads?.resume) {
            try {
              await chrome.downloads.resume(id);
            } catch {
              // Download may already be completed or cancelled
            }
          }
          await removePendingDownload(id);
        }
        sendResponse({ ok: true });
        return;
      }

      case 'CANCEL_DOWNLOAD': {
        const id = Number(message.downloadId);
        if (Number.isFinite(id)) {
          if (chrome.downloads?.cancel) {
            try {
              await chrome.downloads.cancel(id);
              await chrome.downloads.erase({ id });
            } catch {
              // Ignore if already removed
            }
          }
          await removePendingDownload(id);
        }
        sendResponse({ ok: true });
        return;
      }

      default:
        sendResponse({ ok: false, error: 'Unknown message type' });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: err?.message || 'Internal error' });
  });

  return true;
});

// Fallback navigation guard (handles JS redirects / address bar / external links)
chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  const targetUrl = details.url;
  if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) return;
  if (targetUrl.startsWith(chrome.runtime.getURL(''))) return;

  (async () => {
    await ensureInitialized();
    if (!state.settings.enabled || !state.settings.enableNavFallback) return;
    if (state.settings.protectionLevel === 'notify') return;

    const bypass = await hasBypassToken(targetUrl);
    if (bypass) return;

    const cacheKey = normalizeUrlForCache(targetUrl);
    const result = getCachedResult(cacheKey) || analyzeUrl(targetUrl, getContext());

    const shouldBlock =
      result.level === 'danger' ||
      (state.settings.protectionLevel === 'strict' && result.level === 'warn');

    if (!shouldBlock) return;

    await incrementStat('blockedCount', 1);
    await appendLog({
      kind: 'navigation',
      action: 'blocked',
      url: result.url,
      finalUrl: result.finalUrl,
      domain: result.domain,
      level: result.level,
      score: result.score,
      reasons: result.reasons.map((r) => r.title),
    });

    const blockedPageUrl = `${chrome.runtime.getURL(
      'src/pages/blocked.html'
    )}?mode=navigation&url=${encodeURIComponent(targetUrl)}&score=${result.score}&level=${
      result.level
    }`;

    try {
      await chrome.tabs.update(details.tabId, { url: blockedPageUrl });
    } catch {
      // Tab may have been closed
    }
  })().catch(() => {});
});

// Download guard for fake high-speed downloaders, double extensions, and untrusted executables
// Guarded because Safari Web Extensions do not support chrome.downloads or chrome.notifications.
if (chrome.downloads && chrome.downloads.onCreated) {
  chrome.downloads.onCreated.addListener((downloadItem) => {
    (async () => {
      await ensureInitialized();
      if (!state.settings.enabled || !state.settings.enableDownloadGuard) return;

      const targetUrl = downloadItem.finalUrl || downloadItem.url || '';
      if (!targetUrl || !/^https?:\/\//i.test(targetUrl)) return;

      const whitelistSet = new Set(state.whitelist);
      const assessment = evaluateDownloadRisk(
        {
          url: targetUrl,
          filename: downloadItem.filename || '',
          fileSize: downloadItem.fileSize ?? downloadItem.totalBytes ?? -1,
          referrer: downloadItem.referrer || '',
        },
        whitelistSet
      );

      const shouldPause =
        assessment.level === 'danger' ||
        (state.settings.protectionLevel !== 'notify' && assessment.level === 'warn');

      if (!shouldPause) return;

      try {
        await chrome.downloads.pause(downloadItem.id);
      } catch {
        // Some instant downloads finish before pause; still alert user
      }

      await savePendingDownload(downloadItem.id, assessment);
      await incrementStat('downloadBlockedCount', 1);
      await appendLog({
        kind: 'download',
        action: 'paused',
        url: targetUrl,
        domain: assessment.domain,
        filename: assessment.filename,
        level: assessment.level,
        score: assessment.score,
        reasons: assessment.reasons.map((r) => r.title),
      });

      if (chrome.notifications && chrome.notifications.create) {
        try {
          chrome.notifications.create(`lg-dl-${downloadItem.id}`, {
            type: 'basic',
            iconUrl: chrome.runtime.getURL('assets/icons/icon128.png'),
            title: 'LinkGuard 灵盾已暂停高危下载',
            message: `${assessment.filename || targetUrl} 存在木马或假下载器风险，请确认后再决定。`,
            priority: 2,
          });
        } catch {
          // Ignore notification errors
        }
      }

      const reviewUrl = `${chrome.runtime.getURL(
        'src/pages/blocked.html'
      )}?mode=download&downloadId=${downloadItem.id}`;
      try {
        await chrome.tabs.create({ url: reviewUrl });
      } catch {
        // Ignore tab creation failure
      }
    })().catch(() => {});
  });
}
