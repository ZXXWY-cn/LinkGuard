/**
 * Chrome Storage wrapper for LinkGuard settings, lists, stats, logs, and session bypass tokens.
 */

import { normalizeUrlForCache } from './url-utils.js';

export const DEFAULT_SETTINGS = {
  enabled: true,
  protectionLevel: 'standard', // 'standard' | 'strict' | 'notify'
  enableHoverPrefetch: true,
  enablePreClickIntercept: true,
  enableNavFallback: true,
  enableDownloadGuard: true,
  enableClickFixGuard: true,
  enableSearchPageBadges: true,
  enableAutoFeedSync: true,
  enableUrlHausApi: false,
  shortlinkWorkerUrl: '',
  gsbApiKey: '',
  vtApiKey: '',
  remoteBlocklistUrl: '',
};

export const DEFAULT_STATS = {
  checkedCount: 0,
  blockedCount: 0,
  downloadBlockedCount: 0,
};

const STORAGE_KEYS = {
  SETTINGS: 'lg_settings',
  WHITELIST: 'lg_whitelist',
  CUSTOM_BLACKLIST: 'lg_custom_blacklist',
  STATS: 'lg_stats',
  LOGS: 'lg_logs',
  SYNCED_BLOCKLIST: 'lg_synced_blocklist',
  BYPASS_TOKENS: 'lg_bypass_tokens',
};

const MAX_LOGS = 200;
const BYPASS_TTL_MS = 5 * 60 * 1000;

export async function getSettings() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.SETTINGS);
  return { ...DEFAULT_SETTINGS, ...(res[STORAGE_KEYS.SETTINGS] || {}) };
}

export async function saveSettings(partial) {
  const current = await getSettings();
  const next = { ...current, ...partial };
  await chrome.storage.local.set({ [STORAGE_KEYS.SETTINGS]: next });
  return next;
}

function normalizeDomainEntry(domain) {
  return String(domain || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
}

export async function getWhitelist() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.WHITELIST);
  return Array.isArray(res[STORAGE_KEYS.WHITELIST]) ? res[STORAGE_KEYS.WHITELIST] : [];
}

export async function addWhitelist(domain) {
  const clean = normalizeDomainEntry(domain);
  if (!clean) return getWhitelist();
  const list = await getWhitelist();
  if (!list.includes(clean)) {
    list.unshift(clean);
    await chrome.storage.local.set({ [STORAGE_KEYS.WHITELIST]: list });
  }
  return list;
}

export async function removeWhitelist(domain) {
  const clean = normalizeDomainEntry(domain);
  const list = await getWhitelist();
  const next = list.filter((item) => item !== clean);
  await chrome.storage.local.set({ [STORAGE_KEYS.WHITELIST]: next });
  return next;
}

export async function getCustomBlacklist() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.CUSTOM_BLACKLIST);
  return Array.isArray(res[STORAGE_KEYS.CUSTOM_BLACKLIST])
    ? res[STORAGE_KEYS.CUSTOM_BLACKLIST]
    : [];
}

export async function addCustomBlacklist(domain) {
  const clean = normalizeDomainEntry(domain);
  if (!clean) return getCustomBlacklist();
  const list = await getCustomBlacklist();
  if (!list.includes(clean)) {
    list.unshift(clean);
    await chrome.storage.local.set({ [STORAGE_KEYS.CUSTOM_BLACKLIST]: list });
  }
  return list;
}

export async function removeCustomBlacklist(domain) {
  const clean = normalizeDomainEntry(domain);
  const list = await getCustomBlacklist();
  const next = list.filter((item) => item !== clean);
  await chrome.storage.local.set({ [STORAGE_KEYS.CUSTOM_BLACKLIST]: next });
  return next;
}

export async function getStats() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.STATS);
  return { ...DEFAULT_STATS, ...(res[STORAGE_KEYS.STATS] || {}) };
}

export async function incrementStat(field, delta = 1) {
  const stats = await getStats();
  stats[field] = Number(stats[field] || 0) + delta;
  await chrome.storage.local.set({ [STORAGE_KEYS.STATS]: stats });
  return stats;
}

export async function getLogs() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.LOGS);
  return Array.isArray(res[STORAGE_KEYS.LOGS]) ? res[STORAGE_KEYS.LOGS] : [];
}

export async function appendLog(entry) {
  const logs = await getLogs();
  const item = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: Date.now(),
    ...entry,
  };
  logs.unshift(item);
  if (logs.length > MAX_LOGS) {
    logs.length = MAX_LOGS;
  }
  await chrome.storage.local.set({ [STORAGE_KEYS.LOGS]: logs });
  return item;
}

export async function clearLogs() {
  await chrome.storage.local.set({ [STORAGE_KEYS.LOGS]: [] });
}

export async function getSyncedBlocklist() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.SYNCED_BLOCKLIST);
  return res[STORAGE_KEYS.SYNCED_BLOCKLIST] || null;
}

export async function saveSyncedBlocklist(data) {
  await chrome.storage.local.set({ [STORAGE_KEYS.SYNCED_BLOCKLIST]: data });
}

function getSessionStorageArea() {
  return chrome.storage.session || chrome.storage.local;
}

export async function addBypassToken(rawUrl) {
  const key = normalizeUrlForCache(rawUrl);
  const store = getSessionStorageArea();
  const res = await store.get(STORAGE_KEYS.BYPASS_TOKENS);
  const tokens = res[STORAGE_KEYS.BYPASS_TOKENS] || {};
  const now = Date.now();

  // Prune expired
  for (const [k, exp] of Object.entries(tokens)) {
    if (exp <= now) delete tokens[k];
  }
  tokens[key] = now + BYPASS_TTL_MS;
  await store.set({ [STORAGE_KEYS.BYPASS_TOKENS]: tokens });
}

export async function hasBypassToken(rawUrl) {
  const key = normalizeUrlForCache(rawUrl);
  const store = getSessionStorageArea();
  const res = await store.get(STORAGE_KEYS.BYPASS_TOKENS);
  const tokens = res[STORAGE_KEYS.BYPASS_TOKENS] || {};
  const exp = tokens[key];
  return Boolean(exp && exp > Date.now());
}

export async function savePendingDownload(downloadId, info) {
  const store = getSessionStorageArea();
  await store.set({ [`lg_dl_${downloadId}`]: info });
}

export async function getPendingDownload(downloadId) {
  const store = getSessionStorageArea();
  const key = `lg_dl_${downloadId}`;
  const res = await store.get(key);
  return res[key] || null;
}

export async function removePendingDownload(downloadId) {
  const store = getSessionStorageArea();
  await store.remove(`lg_dl_${downloadId}`);
}
