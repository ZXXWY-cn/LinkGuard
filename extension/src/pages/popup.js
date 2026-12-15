import { getLogs, getSettings, getStats, saveSettings } from '../core/storage.js';
import { parseUrl } from '../core/url-utils.js';

const masterToggle = document.getElementById('master-toggle');
const statusSubtitle = document.getElementById('status-subtitle');
const currentDomainEl = document.getElementById('current-domain');
const currentBadgeEl = document.getElementById('current-badge');
const btnWhitelist = document.getElementById('btn-toggle-whitelist');
const btnOpenOptions = document.getElementById('btn-open-options');
const linkAllLogs = document.getElementById('link-all-logs');
const statChecked = document.getElementById('stat-checked');
const statBlocked = document.getElementById('stat-blocked');
const statDownloads = document.getElementById('stat-downloads');
const manualForm = document.getElementById('manual-check-form');
const manualInput = document.getElementById('manual-url-input');
const manualResultEl = document.getElementById('manual-result');
const recentLogsEl = document.getElementById('recent-logs');
const syncFooterEl = document.getElementById('sync-footer');

let activeDomain = '';
let isWhitelisted = false;

function sendMsg(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(payload, (resp) => {
      if (chrome.runtime.lastError) {
        resolve(null);
        return;
      }
      resolve(resp || null);
    });
  });
}

function updateBadge(level, score) {
  currentBadgeEl.className = 'badge';
  if (level === 'danger') {
    currentBadgeEl.classList.add('badge-danger');
    currentBadgeEl.textContent = `高危 (${score}分)`;
  } else if (level === 'warn') {
    currentBadgeEl.classList.add('badge-warn');
    currentBadgeEl.textContent = `可疑 (${score}分)`;
  } else if (level === 'muted') {
    currentBadgeEl.classList.add('badge-muted');
    currentBadgeEl.textContent = '内置页';
  } else {
    currentBadgeEl.classList.add('badge-safe');
    currentBadgeEl.textContent = '安全';
  }
}

function renderWhitelistBtn() {
  if (!activeDomain) {
    btnWhitelist.disabled = true;
    btnWhitelist.textContent = '不支持此页面';
    return;
  }
  btnWhitelist.disabled = false;
  btnWhitelist.textContent = isWhitelisted ? '移出白名单' : '信任此域名';
}

function renderStats(stats) {
  statChecked.textContent = String(stats.checkedCount || 0);
  statBlocked.textContent = String(stats.blockedCount || 0);
  statDownloads.textContent = String(stats.downloadBlockedCount || 0);
}

function renderLogs(logs) {
  recentLogsEl.innerHTML = '';
  const recent = logs.slice(0, 5);
  if (recent.length === 0) {
    const li = document.createElement('li');
    li.className = 'empty-tip';
    li.textContent = '暂无拦截记录，继续安全浏览吧';
    recentLogsEl.appendChild(li);
    return;
  }

  for (const log of recent) {
    const li = document.createElement('li');
    li.className = 'log-item';

    const main = document.createElement('div');
    main.className = 'log-main';

    const dom = document.createElement('div');
    dom.className = 'log-domain';
    dom.textContent = log.domain || log.filename || log.url || '未知目标';

    const reason = document.createElement('div');
    reason.className = 'log-reason';
    reason.textContent = (log.reasons && log.reasons[0]) || '风险拦截';

    main.appendChild(dom);
    main.appendChild(reason);

    const badge = document.createElement('span');
    badge.className = `badge ${log.level === 'danger' ? 'badge-danger' : 'badge-warn'}`;
    badge.textContent = `${log.score || 0}分`;

    li.appendChild(main);
    li.appendChild(badge);
    recentLogsEl.appendChild(li);
  }
}

async function init() {
  const [settings, stats, logs, tabs] = await Promise.all([
    getSettings(),
    getStats(),
    getLogs(),
    chrome.tabs.query({ active: true, currentWindow: true }),
  ]);

  masterToggle.checked = Boolean(settings.enabled);
  statusSubtitle.textContent = settings.enabled ? '实时前置链接防护中' : '防护已暂停';

  renderStats(stats);
  renderLogs(logs);

  const renderSyncFooter = (syncMeta) => {
    if (!syncFooterEl || !syncMeta) return;
    const count = syncMeta.totalCount || 0;
    const dateStr = syncMeta.updatedAt
      ? new Date(syncMeta.updatedAt).toLocaleDateString('zh-CN')
      : '刚内置';
    syncFooterEl.textContent = `公开威胁库：${count} 条域名规则（每日自动更新 · ${dateStr}）`;
  };

  const tab = tabs && tabs[0];
  const tabUrl = tab?.url || '';
  const parsed = parseUrl(tabUrl);
  if (parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
    activeDomain = parsed.hostname;
    currentDomainEl.textContent = activeDomain;
    const statusResp = await sendMsg({ type: 'GET_TAB_STATUS', url: tabUrl });
    if (statusResp && statusResp.ok && statusResp.result) {
      updateBadge(statusResp.result.level, statusResp.result.score);
      isWhitelisted = Boolean(statusResp.whitelisted);
      renderSyncFooter(statusResp.syncMeta);
    } else {
      updateBadge('safe', 0);
    }
  } else {
    activeDomain = '';
    currentDomainEl.textContent = '浏览器内部页 / 本地页';
    updateBadge('muted', 0);
    const syncResp = await sendMsg({ type: 'GET_SYNC_STATUS' });
    if (syncResp && syncResp.ok) {
      renderSyncFooter(syncResp.syncMeta);
    }
  }
  renderWhitelistBtn();
}

masterToggle.addEventListener('change', async () => {
  const enabled = masterToggle.checked;
  await saveSettings({ enabled });
  statusSubtitle.textContent = enabled ? '实时前置链接防护中' : '防护已暂停';
});

btnWhitelist.addEventListener('click', async () => {
  if (!activeDomain) return;
  if (isWhitelisted) {
    await sendMsg({ type: 'REMOVE_WHITELIST', domain: activeDomain });
    isWhitelisted = false;
  } else {
    await sendMsg({ type: 'ADD_WHITELIST', domain: activeDomain });
    isWhitelisted = true;
    updateBadge('safe', 0);
  }
  renderWhitelistBtn();
});

function openOptionsPage(e) {
  if (e) e.preventDefault();
  chrome.runtime.openOptionsPage();
}

btnOpenOptions.addEventListener('click', openOptionsPage);
linkAllLogs.addEventListener('click', openOptionsPage);

manualForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  let raw = manualInput.value.trim();
  if (!raw) return;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) {
    raw = `https://${raw}`;
  }

  manualResultEl.className = 'manual-result';
  manualResultEl.textContent = '正在分析链接安全性...';

  const resp = await sendMsg({ type: 'CHECK_URL', url: raw, manual: true, forceRefresh: true });
  if (!resp || !resp.ok || !resp.result) {
    manualResultEl.className = 'manual-result warn';
    manualResultEl.textContent = '检测失败，请确认输入的网址格式正确。';
    return;
  }

  const res = resp.result;
  manualResultEl.className = `manual-result ${res.level}`;
  manualResultEl.innerHTML = '';

  const head = document.createElement('div');
  head.style.fontWeight = '700';
  if (res.level === 'danger') {
    head.textContent = `高危风险（评分 ${res.score}/100）`;
  } else if (res.level === 'warn') {
    head.textContent = `可疑警告（评分 ${res.score}/100）`;
  } else {
    head.textContent = `未发现明显异常（评分 ${res.score}/100）`;
  }
  manualResultEl.appendChild(head);

  if (res.shortUrl && res.finalUrl && res.finalUrl !== res.shortUrl) {
    const exp = document.createElement('div');
    exp.style.marginTop = '4px';
    exp.style.wordBreak = 'break-all';
    exp.textContent = `短链还原：${res.finalUrl}`;
    manualResultEl.appendChild(exp);
  }

  if (res.reasons && res.reasons.length > 0) {
    const ul = document.createElement('ul');
    ul.className = 'manual-reasons';
    for (const r of res.reasons) {
      const li = document.createElement('li');
      li.textContent = r.title;
      ul.appendChild(li);
    }
    manualResultEl.appendChild(ul);
  }
});

init();
