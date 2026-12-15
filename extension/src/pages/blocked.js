const bannerEl = document.getElementById('banner');
const bannerTitleEl = document.getElementById('banner-title');
const bannerSubEl = document.getElementById('banner-sub');
const scorePillEl = document.getElementById('score-pill');
const targetLabelEl = document.getElementById('target-label');
const targetUrlEl = document.getElementById('target-url');
const extraMetaEl = document.getElementById('extra-meta');
const reasonsListEl = document.getElementById('reasons-list');
const navActionsEl = document.getElementById('nav-actions');
const dlActionsEl = document.getElementById('dl-actions');

const btnGoBack = document.getElementById('btn-go-back');
const btnWhitelist = document.getElementById('btn-whitelist');
const btnAllowOnce = document.getElementById('btn-allow-once');
const btnCancelDl = document.getElementById('btn-cancel-dl');
const btnResumeDl = document.getElementById('btn-resume-dl');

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

function renderReasons(reasons, fallbackLevel) {
  reasonsListEl.innerHTML = '';
  const list =
    reasons && reasons.length > 0
      ? reasons
      : [
          {
            severity: fallbackLevel || 'danger',
            title: '命中安全防护拦截规则',
            detail: '该目标存在木马分发、仿冒钓鱼或诈骗传播特征，建议立即中止访问。',
          },
        ];

  for (const r of list) {
    const li = document.createElement('li');
    const sev = r.severity === 'info' ? 'info' : r.severity === 'warn' ? 'warn' : 'danger';
    li.className = `reason-item ${sev}`;

    const title = document.createElement('div');
    title.className = 'reason-title';
    title.textContent = r.title;

    const detail = document.createElement('div');
    detail.className = 'reason-detail';
    detail.textContent = r.detail;

    li.appendChild(title);
    li.appendChild(detail);
    reasonsListEl.appendChild(li);
  }
}

async function init() {
  const params = new URLSearchParams(window.location.search);
  const mode = params.get('mode') || 'navigation';

  if (mode === 'download') {
    const downloadId = Number(params.get('downloadId'));
    navActionsEl.classList.add('hidden');
    dlActionsEl.classList.remove('hidden');

    bannerTitleEl.textContent = 'LinkGuard 灵盾已暂停高危文件下载';
    bannerSubEl.textContent = '检测到该文件可能为假“高速下载器”、双扩展名木马或来自非可信站点';
    targetLabelEl.textContent = '被暂停的下载任务';

    const resp = await sendMsg({ type: 'GET_PENDING_DOWNLOAD', downloadId });
    const info = resp?.info;

    if (info) {
      bannerEl.className = `banner ${info.level === 'warn' ? 'warn' : 'danger'}`;
      scorePillEl.textContent = `风险评分 ${info.score}/100`;
      targetUrlEl.textContent = info.filename
        ? `${info.filename}\n(${info.url})`
        : info.url || '未知下载链接';

      if (typeof info.fileSize === 'number' && info.fileSize > 0) {
        extraMetaEl.classList.remove('hidden');
        extraMetaEl.textContent = `文件大小：${(info.fileSize / 1024).toFixed(1)} KB`;
      }
      renderReasons(info.reasons, info.level);
    } else {
      targetUrlEl.textContent = `下载任务 #${downloadId}`;
      scorePillEl.textContent = '风险提醒';
      renderReasons([], 'warn');
    }

    btnCancelDl.addEventListener('click', async () => {
      await sendMsg({ type: 'CANCEL_DOWNLOAD', downloadId });
      window.close();
    });

    btnResumeDl.addEventListener('click', async () => {
      await sendMsg({ type: 'RESUME_DOWNLOAD', downloadId });
      window.close();
    });
    return;
  }

  // Navigation mode
  const rawUrl = params.get('url') || '';
  targetUrlEl.textContent = rawUrl || '未知链接';

  const resp = rawUrl
    ? await sendMsg({ type: 'CHECK_URL', url: rawUrl, manual: true })
    : null;
  const result = resp?.result;

  if (result) {
    bannerEl.className = `banner ${result.level === 'warn' ? 'warn' : 'danger'}`;
    if (result.level === 'warn') {
      bannerTitleEl.textContent = 'LinkGuard 灵盾：检测到可疑链接';
      bannerSubEl.textContent = '目标链接存在安全异常特征，建议确认来源后再继续';
    }
    scorePillEl.textContent = `风险评分 ${result.score}/100`;

    if (result.shortUrl && result.finalUrl && result.finalUrl !== result.shortUrl) {
      extraMetaEl.classList.remove('hidden');
      extraMetaEl.textContent = `短链展开目标：${result.finalUrl}`;
    }
    renderReasons(result.reasons, result.level);
  } else {
    const score = params.get('score') || '--';
    scorePillEl.textContent = `风险评分 ${score}/100`;
    renderReasons([], params.get('level') || 'danger');
  }

  if (!result?.domain) {
    btnWhitelist.classList.add('hidden');
  }

  btnGoBack.addEventListener('click', () => {
    if (window.history.length > 1) {
      window.history.back();
    } else {
      window.close();
    }
  });

  btnWhitelist.addEventListener('click', async () => {
    if (!result?.domain) return;
    await sendMsg({ type: 'ADD_WHITELIST', domain: result.domain });
    await sendMsg({ type: 'ALLOW_ONCE', url: rawUrl, finalUrl: result.finalUrl });
    window.location.replace(result.finalUrl || rawUrl);
  });

  btnAllowOnce.addEventListener('click', async () => {
    await sendMsg({ type: 'ALLOW_ONCE', url: rawUrl, finalUrl: result?.finalUrl });
    window.location.replace(result?.finalUrl || rawUrl);
  });
}

init();
