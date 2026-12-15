import {
  addCustomBlacklist,
  addWhitelist,
  clearLogs,
  getCustomBlacklist,
  getLogs,
  getSettings,
  getSyncedBlocklist,
  getWhitelist,
  removeCustomBlacklist,
  removeWhitelist,
  saveSettings,
} from '../core/storage.js';

const protectionLevelEl = document.getElementById('protection-level');
const optEnabled = document.getElementById('opt-enabled');
const optHover = document.getElementById('opt-hover');
const optPreclick = document.getElementById('opt-preclick');
const optNav = document.getElementById('opt-nav');
const optDownload = document.getElementById('opt-download');
const optClickfix = document.getElementById('opt-clickfix');
const optSearchBadges = document.getElementById('opt-search-badges');
const optAutoSync = document.getElementById('opt-auto-sync');
const optUrlhaus = document.getElementById('opt-urlhaus');
const optWorkerUrl = document.getElementById('opt-worker-url');
const optGsbKey = document.getElementById('opt-gsb-key');
const optVtKey = document.getElementById('opt-vt-key');
const optRemoteBlocklist = document.getElementById('opt-remote-blocklist');
const btnSyncBlocklist = document.getElementById('btn-sync-blocklist');
const syncStatusEl = document.getElementById('sync-status');

const whitelistForm = document.getElementById('whitelist-form');
const whitelistInput = document.getElementById('whitelist-input');
const whitelistChips = document.getElementById('whitelist-chips');

const blacklistForm = document.getElementById('blacklist-form');
const blacklistInput = document.getElementById('blacklist-input');
const blacklistChips = document.getElementById('blacklist-chips');

const logsTbody = document.getElementById('logs-tbody');
const btnExportLogs = document.getElementById('btn-export-logs');
const btnClearLogs = document.getElementById('btn-clear-logs');
const saveToast = document.getElementById('save-toast');

let toastTimer = null;

function flashSaved() {
  saveToast.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => saveToast.classList.add('hidden'), 1500);
}

function renderChips(container, list, onRemove) {
  container.innerHTML = '';
  if (!list || list.length === 0) {
    const empty = document.createElement('span');
    empty.className = 'hint';
    empty.textContent = '暂无配置域名';
    container.appendChild(empty);
    return;
  }
  for (const domain of list) {
    const chip = document.createElement('span');
    chip.className = 'chip';
    const text = document.createElement('span');
    text.textContent = domain;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'chip-remove';
    btn.textContent = '×';
    btn.title = '移除';
    btn.addEventListener('click', () => onRemove(domain));
    chip.appendChild(text);
    chip.appendChild(btn);
    container.appendChild(chip);
  }
}

const KIND_LABELS = {
  link: '点击预检',
  navigation: '导航拦截',
  download: '下载拦截',
  clickfix: 'ClickFix 剪贴板',
};

function renderLogsTable(logs) {
  logsTbody.innerHTML = '';
  if (!logs || logs.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 5;
    td.style.textAlign = 'center';
    td.style.color = '#94a3b8';
    td.textContent = '暂无拦截记录';
    tr.appendChild(td);
    logsTbody.appendChild(tr);
    return;
  }

  for (const log of logs) {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.textContent = new Date(log.timestamp).toLocaleString('zh-CN');

    const tdKind = document.createElement('td');
    tdKind.textContent = KIND_LABELS[log.kind] || log.kind || '未知';

    const tdTarget = document.createElement('td');
    tdTarget.style.maxWidth = '280px';
    tdTarget.style.wordBreak = 'break-all';
    tdTarget.textContent = log.filename || log.url || log.domain || '-';

    const tdScore = document.createElement('td');
    const badge = document.createElement('span');
    badge.className = `badge ${log.level === 'danger' ? 'badge-danger' : 'badge-warn'}`;
    badge.textContent = `${log.score || 0}分`;
    tdScore.appendChild(badge);

    const tdReasons = document.createElement('td');
    tdReasons.textContent = (log.reasons || []).join('；') || '-';

    tr.appendChild(tdTime);
    tr.appendChild(tdKind);
    tr.appendChild(tdTarget);
    tr.appendChild(tdScore);
    tr.appendChild(tdReasons);
    logsTbody.appendChild(tr);
  }
}

async function persistFromInputs() {
  await saveSettings({
    protectionLevel: protectionLevelEl.value,
    enabled: optEnabled.checked,
    enableHoverPrefetch: optHover.checked,
    enablePreClickIntercept: optPreclick.checked,
    enableNavFallback: optNav.checked,
    enableDownloadGuard: optDownload.checked,
    enableClickFixGuard: optClickfix.checked,
    enableSearchPageBadges: optSearchBadges.checked,
    enableAutoFeedSync: optAutoSync.checked,
    enableUrlHausApi: optUrlhaus.checked,
    shortlinkWorkerUrl: optWorkerUrl.value.trim(),
    gsbApiKey: optGsbKey.value.trim(),
    vtApiKey: optVtKey.value.trim(),
    remoteBlocklistUrl: optRemoteBlocklist.value.trim(),
  });
  flashSaved();
}

async function init() {
  const [settings, whitelist, blacklist, logs, synced] = await Promise.all([
    getSettings(),
    getWhitelist(),
    getCustomBlacklist(),
    getLogs(),
    getSyncedBlocklist(),
  ]);

  protectionLevelEl.value = settings.protectionLevel || 'standard';
  optEnabled.checked = Boolean(settings.enabled);
  optHover.checked = Boolean(settings.enableHoverPrefetch);
  optPreclick.checked = Boolean(settings.enablePreClickIntercept);
  optNav.checked = Boolean(settings.enableNavFallback);
  optDownload.checked = Boolean(settings.enableDownloadGuard);
  optClickfix.checked = Boolean(settings.enableClickFixGuard);
  optSearchBadges.checked = settings.enableSearchPageBadges !== false;
  optAutoSync.checked = settings.enableAutoFeedSync !== false;
  optUrlhaus.checked = Boolean(settings.enableUrlHausApi);
  optWorkerUrl.value = settings.shortlinkWorkerUrl || '';
  optGsbKey.value = settings.gsbApiKey || '';
  optVtKey.value = settings.vtApiKey || '';
  optRemoteBlocklist.value = settings.remoteBlocklistUrl || '';

  const formatSyncSummary = (data) => {
    if (!data || !Array.isArray(data.domains)) return '';
    const timeStr = data.updatedAt ? new Date(data.updatedAt).toLocaleString('zh-CN') : '未知';
    const srcText = Array.isArray(data.sources) && data.sources.length > 0
      ? ' [' + data.sources.map((s) => `${s.name}:${s.ok ? s.count : '跳过'}`).join(' / ') + ']'
      : '';
    return `威胁库已同步 ${data.domains.length} 个恶意域名（更新于 ${timeStr}）${srcText}`;
  };

  if (synced && Array.isArray(synced.domains)) {
    syncStatusEl.textContent = formatSyncSummary(synced);
  }

  const refreshWhite = async () => {
    const list = await getWhitelist();
    renderChips(whitelistChips, list, async (dom) => {
      await removeWhitelist(dom);
      await refreshWhite();
      flashSaved();
    });
  };

  const refreshBlack = async () => {
    const list = await getCustomBlacklist();
    renderChips(blacklistChips, list, async (dom) => {
      await removeCustomBlacklist(dom);
      await refreshBlack();
      flashSaved();
    });
  };

  renderChips(whitelistChips, whitelist, async (dom) => {
    await removeWhitelist(dom);
    await refreshWhite();
    flashSaved();
  });

  renderChips(blacklistChips, blacklist, async (dom) => {
    await removeCustomBlacklist(dom);
    await refreshBlack();
    flashSaved();
  });

  renderLogsTable(logs);

  for (const el of [
    protectionLevelEl,
    optEnabled,
    optHover,
    optPreclick,
    optNav,
    optDownload,
    optClickfix,
    optSearchBadges,
    optAutoSync,
    optUrlhaus,
    optWorkerUrl,
    optGsbKey,
    optVtKey,
    optRemoteBlocklist,
  ]) {
    el.addEventListener('change', persistFromInputs);
  }

  whitelistForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const val = whitelistInput.value.trim();
    if (!val) return;
    await addWhitelist(val);
    whitelistInput.value = '';
    await refreshWhite();
    flashSaved();
  });

  blacklistForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const val = blacklistInput.value.trim();
    if (!val) return;
    await addCustomBlacklist(val);
    blacklistInput.value = '';
    await refreshBlack();
    flashSaved();
  });

  btnSyncBlocklist.addEventListener('click', () => {
    const url = optRemoteBlocklist.value.trim();
    syncStatusEl.textContent = '正在从公开钓鱼/木马库同步最新规则...';
    chrome.runtime.sendMessage({ type: 'SYNC_BLOCKLIST', url, forcePublic: true }, (resp) => {
      if (resp && resp.ok) {
        const srcText = Array.isArray(resp.sources) && resp.sources.length > 0
          ? ' [' + resp.sources.map((s) => `${s.name}:${s.ok ? s.count : '跳过'}`).join(' / ') + ']'
          : '';
        const timeStr = resp.updatedAt ? new Date(resp.updatedAt).toLocaleString('zh-CN') : '';
        syncStatusEl.textContent = `同步成功：共加载 ${resp.totalCount || resp.count} 个恶意域名（${timeStr}）${srcText}`;
        flashSaved();
      } else {
        syncStatusEl.textContent = `同步失败：${resp?.error || '未知错误'}`;
      }
    });
  });

  btnExportLogs.addEventListener('click', async () => {
    const currentLogs = await getLogs();
    const blob = new Blob([JSON.stringify(currentLogs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `linkguard-logs-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  btnClearLogs.addEventListener('click', async () => {
    await clearLogs();
    renderLogsTable([]);
    flashSaved();
  });
}

init();
