(() => {
  if (window.__linkGuardInjected) return;
  window.__linkGuardInjected = true;

  const PAGE_CACHE_TTL_MS = 5 * 60 * 1000;
  const HOVER_DEBOUNCE_MS = 150;
  const CHECK_TIMEOUT_MS = 2000;

  const pageCache = new Map(); // normalizedHref -> { result, expiresAt }
  let latestSettings = {
    enabled: true,
    protectionLevel: 'standard',
    enableHoverPrefetch: true,
    enablePreClickIntercept: true,
    enableClickFixGuard: true,
    enableSearchPageBadges: true,
  };

  let hoverTimer = null;
  let activeHoverAnchor = null;
  let shadowHost = null;
  let shadowRoot = null;
  let modalOpen = false;

  const CLICKFIX_PATTERNS = [
    /\bpowershell(?:\.exe)?\b/i,
    /\bpwsh(?:\.exe)?\b/i,
    /\bmshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:)/i,
    /\bcmd(?:\.exe)?\s+\/c\b/i,
    /\bcertutil(?:\.exe)?\s+.*-urlcache/i,
    /\bcurl\s+[^|\n]*\|\s*(?:ba)?sh\b/i,
    /\bwget\s+[^|\n]*\|\s*(?:ba)?sh\b/i,
    /\bregsvr32(?:\.exe)?\s+\/s\b/i,
    /\brundll32(?:\.exe)?\b/i,
    /-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{16,}/i,
  ];

  function sendRuntimeMessage(payload, timeoutMs = 2500) {
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve(null);
        }
      }, timeoutMs);

      try {
        chrome.runtime.sendMessage(payload, (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (chrome.runtime.lastError) {
            resolve(null);
            return;
          }
          resolve(resp || null);
        });
      } catch {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(null);
        }
      }
    });
  }

  function normalizeForPageCache(rawUrl) {
    try {
      const u = new URL(rawUrl, window.location.href);
      u.hash = '';
      return u.href;
    } catch {
      return rawUrl;
    }
  }

  function getCached(rawUrl) {
    const key = normalizeForPageCache(rawUrl);
    const entry = pageCache.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      pageCache.delete(key);
      return null;
    }
    return entry.result;
  }

  function setCached(rawUrl, result) {
    if (!result) return;
    const key = normalizeForPageCache(rawUrl);
    if (pageCache.size > 300) {
      const first = pageCache.keys().next().value;
      if (first !== undefined) pageCache.delete(first);
    }
    pageCache.set(key, {
      result,
      expiresAt: Date.now() + PAGE_CACHE_TTL_MS,
    });
  }

  function isInspectableAnchor(anchor) {
    if (!anchor) return null;
    const rawAttr = anchor.getAttribute('href');
    if (!rawAttr) return null;
    const trimmed = rawAttr.trim();
    if (!trimmed || trimmed.startsWith('#')) return null;

    if (/^javascript:/i.test(trimmed) || /^data:text\/html/i.test(trimmed)) {
      return trimmed;
    }

    let resolved;
    try {
      resolved = new URL(trimmed, window.location.href);
    } catch {
      return null;
    }

    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return null;
    }

    // Ignore same-page hash navigation
    if (
      resolved.origin === window.location.origin &&
      resolved.pathname === window.location.pathname &&
      resolved.search === window.location.search &&
      resolved.hash
    ) {
      return null;
    }

    return resolved.href;
  }

  function shouldBlockResult(result, settings) {
    if (!result) return false;
    if (settings.protectionLevel === 'notify') return false;
    if (result.level === 'danger') return true;
    if (result.level === 'warn') return true;
    return false;
  }

  // ---------- Shadow DOM UI Host ----------

  function ensureShadowUi() {
    if (shadowRoot && shadowHost && shadowHost.isConnected) {
      return shadowRoot;
    }
    const parent = document.documentElement || document.body;
    if (!parent) return null;

    shadowHost = document.createElement('div');
    shadowHost.id = 'linkguard-shadow-host';
    shadowHost.style.cssText =
      'all: initial; position: fixed; top: 0; left: 0; width: 0; height: 0; z-index: 2147483647; pointer-events: none;';
    parent.appendChild(shadowHost);

    shadowRoot = shadowHost.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = `
      :host {
        all: initial;
        font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", "Segoe UI", sans-serif;
      }
      .lg-badge {
        position: fixed;
        pointer-events: none;
        display: inline-flex;
        align-items: center;
        gap: 6px;
        padding: 5px 10px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 600;
        color: #fff;
        box-shadow: 0 6px 20px rgba(0,0,0,0.28);
        z-index: 2147483647;
        white-space: nowrap;
        backdrop-filter: blur(6px);
      }
      .lg-badge.danger { background: rgba(220, 38, 38, 0.94); border: 1px solid #fca5a5; }
      .lg-badge.warn { background: rgba(217, 119, 6, 0.94); border: 1px solid #fcd34d; }

      .lg-toast {
        position: fixed;
        right: 18px;
        bottom: 18px;
        pointer-events: auto;
        display: flex;
        align-items: center;
        gap: 10px;
        max-width: 360px;
        padding: 10px 14px;
        border-radius: 10px;
        background: #0f172a;
        color: #f8fafc;
        font-size: 13px;
        box-shadow: 0 10px 30px rgba(15, 23, 42, 0.35);
        border: 1px solid rgba(148, 163, 184, 0.3);
        z-index: 2147483647;
      }
      .lg-toast.warn { border-color: #f59e0b; background: #451a03; }
      .lg-toast.danger { border-color: #ef4444; background: #450a0a; }
      .lg-spinner {
        width: 14px;
        height: 14px;
        border: 2px solid rgba(255,255,255,0.25);
        border-top-color: #2dd4bf;
        border-radius: 50%;
        animation: lg-spin 0.7s linear infinite;
        flex-shrink: 0;
      }
      @keyframes lg-spin { to { transform: rotate(360deg); } }

      .lg-overlay {
        position: fixed;
        inset: 0;
        pointer-events: auto;
        background: rgba(15, 23, 42, 0.72);
        backdrop-filter: blur(4px);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 20px;
        z-index: 2147483647;
      }
      .lg-modal {
        width: 100%;
        max-width: 540px;
        background: #ffffff;
        color: #0f172a;
        border-radius: 16px;
        overflow: hidden;
        box-shadow: 0 25px 60px rgba(0, 0, 0, 0.42);
        border: 1px solid #e2e8f0;
        animation: lg-pop 0.16s ease-out;
      }
      @keyframes lg-pop {
        from { opacity: 0; transform: scale(0.96) translateY(6px); }
        to { opacity: 1; transform: scale(1) translateY(0); }
      }
      .lg-header {
        padding: 18px 22px;
        color: #ffffff;
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 12px;
      }
      .lg-header.danger { background: linear-gradient(135deg, #991b1b, #dc2626); }
      .lg-header.warn { background: linear-gradient(135deg, #92400e, #d97706); }
      .lg-header-title {
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 17px;
        font-weight: 700;
        line-height: 1.3;
      }
      .lg-score-pill {
        background: rgba(0, 0, 0, 0.25);
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 600;
        white-space: nowrap;
      }
      .lg-body {
        padding: 20px 22px;
        font-size: 14px;
        line-height: 1.55;
      }
      .lg-url-box {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 10px;
        padding: 10px 12px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12.5px;
        color: #334155;
        word-break: break-all;
        max-height: 88px;
        overflow-y: auto;
        margin-bottom: 14px;
      }
      .lg-url-label {
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        color: #64748b;
        margin-bottom: 4px;
        font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif;
      }
      .lg-reasons {
        margin: 0;
        padding: 0;
        list-style: none;
        display: flex;
        flex-direction: column;
        gap: 8px;
        max-height: 210px;
        overflow-y: auto;
      }
      .lg-reason-item {
        background: #fef2f2;
        border-left: 3px solid #ef4444;
        border-radius: 6px;
        padding: 8px 11px;
      }
      .lg-reason-item.warn {
        background: #fffbeb;
        border-left-color: #f59e0b;
      }
      .lg-reason-item.info {
        background: #f0fdfa;
        border-left-color: #0d9488;
      }
      .lg-reason-title {
        font-weight: 700;
        font-size: 13px;
        color: #0f172a;
        margin-bottom: 2px;
      }
      .lg-reason-detail {
        font-size: 12.5px;
        color: #475569;
      }
      .lg-footer {
        padding: 14px 22px 18px;
        background: #f8fafc;
        border-top: 1px solid #e2e8f0;
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        justify-content: flex-end;
      }
      .lg-btn {
        border: none;
        border-radius: 8px;
        padding: 9px 15px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        transition: opacity 0.15s, transform 0.1s;
      }
      .lg-btn:hover { opacity: 0.92; }
      .lg-btn:active { transform: scale(0.98); }
      .lg-btn-primary {
        background: #0f766e;
        color: #ffffff;
        margin-right: auto;
      }
      .lg-btn-secondary {
        background: #e2e8f0;
        color: #1e293b;
      }
      .lg-btn-danger-ghost {
        background: transparent;
        color: #64748b;
        border: 1px solid #cbd5e1;
      }
    `;
    shadowRoot.appendChild(style);
    return shadowRoot;
  }

  function removeElementByClass(cls) {
    if (!shadowRoot) return;
    const existing = shadowRoot.querySelector(`.${cls}`);
    if (existing) existing.remove();
  }

  function showHoverBadge(anchor, result) {
    if (!result || result.level === 'safe') return;
    const root = ensureShadowUi();
    if (!root) return;

    removeElementByClass('lg-badge');
    const rect = anchor.getBoundingClientRect();
    const badge = document.createElement('div');
    badge.className = `lg-badge ${result.level === 'danger' ? 'danger' : 'warn'}`;
    badge.textContent =
      result.level === 'danger'
        ? `灵盾高危拦截 (${result.score}分)`
        : `灵盾可疑提示 (${result.score}分)`;

    const top = Math.max(8, rect.top - 30);
    const left = Math.min(window.innerWidth - 190, Math.max(8, rect.left));
    badge.style.top = `${top}px`;
    badge.style.left = `${left}px`;
    root.appendChild(badge);
  }

  function hideHoverBadge() {
    removeElementByClass('lg-badge');
  }

  function showCornerToast(text, variant = 'loading', autoHideMs = 0) {
    const root = ensureShadowUi();
    if (!root) return;
    removeElementByClass('lg-toast');

    const toast = document.createElement('div');
    toast.className = `lg-toast ${variant}`;
    if (variant === 'loading') {
      const spinner = document.createElement('div');
      spinner.className = 'lg-spinner';
      toast.appendChild(spinner);
    }
    const span = document.createElement('span');
    span.textContent = text;
    toast.appendChild(span);
    root.appendChild(toast);

    if (autoHideMs > 0) {
      setTimeout(() => {
        if (toast.isConnected) toast.remove();
      }, autoHideMs);
    }
  }

  function hideCornerToast() {
    removeElementByClass('lg-toast');
  }

  function proceedNavigation(url, openNewTab) {
    if (/^javascript:/i.test(url)) return;
    if (openNewTab) {
      window.open(url, '_blank', 'noopener,noreferrer');
    } else {
      window.location.assign(url);
    }
  }

  function closeWarningModal() {
    removeElementByClass('lg-overlay');
    modalOpen = false;
  }

  function showWarningModal(result, openNewTab) {
    const root = ensureShadowUi();
    if (!root) return;
    closeWarningModal();
    modalOpen = true;

    const overlay = document.createElement('div');
    overlay.className = 'lg-overlay';

    const modal = document.createElement('div');
    modal.className = 'lg-modal';

    const isDanger = result.level === 'danger';
    const header = document.createElement('div');
    header.className = `lg-header ${isDanger ? 'danger' : 'warn'}`;

    const title = document.createElement('div');
    title.className = 'lg-header-title';
    title.textContent = isDanger
      ? 'LinkGuard 灵盾：检测到高危恶意链接'
      : 'LinkGuard 灵盾：目标链接存在可疑风险';

    const scorePill = document.createElement('span');
    scorePill.className = 'lg-score-pill';
    scorePill.textContent = `风险评分 ${result.score}/100`;

    header.appendChild(title);
    header.appendChild(scorePill);

    const body = document.createElement('div');
    body.className = 'lg-body';

    const urlBox = document.createElement('div');
    urlBox.className = 'lg-url-box';
    const urlLabel = document.createElement('div');
    urlLabel.className = 'lg-url-label';
    urlLabel.textContent = result.shortUrl ? '原始短链 / 还原目标' : '即将访问的目标链接';
    const urlText = document.createElement('div');
    urlText.textContent = result.shortUrl
      ? `${result.shortUrl}  →  ${result.finalUrl}`
      : result.finalUrl || result.url;
    urlBox.appendChild(urlLabel);
    urlBox.appendChild(urlText);
    body.appendChild(urlBox);

    const reasonsList = document.createElement('ul');
    reasonsList.className = 'lg-reasons';
    const reasons = result.reasons && result.reasons.length > 0
      ? result.reasons
      : [
          {
            severity: result.level,
            title: '命中启发式安全规则',
            detail: '该链接存在潜在钓鱼或木马传播风险，请核实来源。',
          },
        ];

    for (const r of reasons) {
      const li = document.createElement('li');
      const sev = r.severity === 'info' ? 'info' : r.severity === 'warn' ? 'warn' : 'danger';
      li.className = `lg-reason-item ${sev}`;
      const rTitle = document.createElement('div');
      rTitle.className = 'lg-reason-title';
      rTitle.textContent = r.title;
      const rDetail = document.createElement('div');
      rDetail.className = 'lg-reason-detail';
      rDetail.textContent = r.detail;
      li.appendChild(rTitle);
      li.appendChild(rDetail);
      reasonsList.appendChild(li);
    }
    body.appendChild(reasonsList);

    const footer = document.createElement('div');
    footer.className = 'lg-footer';

    const btnBack = document.createElement('button');
    btnBack.type = 'button';
    btnBack.className = 'lg-btn lg-btn-primary';
    btnBack.textContent = '返回安全页面（推荐）';
    btnBack.addEventListener('click', () => closeWarningModal());

    footer.appendChild(btnBack);

    if (result.domain) {
      const btnTrust = document.createElement('button');
      btnTrust.type = 'button';
      btnTrust.className = 'lg-btn lg-btn-secondary';
      btnTrust.textContent = '信任此域名并访问';
      btnTrust.addEventListener('click', async () => {
        await sendRuntimeMessage({ type: 'ADD_WHITELIST', domain: result.domain });
        await sendRuntimeMessage({
          type: 'ALLOW_ONCE',
          url: result.url,
          finalUrl: result.finalUrl,
        });
        pageCache.delete(normalizeForPageCache(result.url));
        closeWarningModal();
        proceedNavigation(result.finalUrl || result.url, openNewTab);
      });
      footer.appendChild(btnTrust);
    }

    const btnProceed = document.createElement('button');
    btnProceed.type = 'button';
    btnProceed.className = 'lg-btn lg-btn-danger-ghost';
    btnProceed.textContent = '忽略风险继续访问';
    btnProceed.addEventListener('click', async () => {
      await sendRuntimeMessage({
        type: 'ALLOW_ONCE',
        url: result.url,
        finalUrl: result.finalUrl,
      });
      closeWarningModal();
      proceedNavigation(result.finalUrl || result.url, openNewTab);
    });
    footer.appendChild(btnProceed);

    modal.appendChild(header);
    modal.appendChild(body);
    modal.appendChild(footer);
    overlay.appendChild(modal);

    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeWarningModal();
    });

    root.appendChild(overlay);
    btnBack.focus();
  }

  function showClickFixModal(snippet) {
    const root = ensureShadowUi();
    if (!root) return;
    closeWarningModal();
    modalOpen = true;

    const overlay = document.createElement('div');
    overlay.className = 'lg-overlay';

    const modal = document.createElement('div');
    modal.className = 'lg-modal';

    const header = document.createElement('div');
    header.className = 'lg-header danger';
    const title = document.createElement('div');
    title.className = 'lg-header-title';
    title.textContent = '高危警告：拦截到 ClickFix 剪贴板木马指令！';
    header.appendChild(title);

    const body = document.createElement('div');
    body.className = 'lg-body';

    const desc = document.createElement('p');
    desc.style.margin = '0 0 12px 0';
    desc.textContent =
      '当前网页试图将高危系统命令写入您的剪贴板（常见于“假人机验证”诱导按 Win+R 粘贴运行木马）。LinkGuard 已阻止或拦截此内容，请切勿在终端或运行框中粘贴执行！';
    body.appendChild(desc);

    const codeBox = document.createElement('div');
    codeBox.className = 'lg-url-box';
    const label = document.createElement('div');
    label.className = 'lg-url-label';
    label.textContent = '拦截到的可疑命令片段';
    const pre = document.createElement('div');
    pre.textContent = snippet;
    codeBox.appendChild(label);
    codeBox.appendChild(pre);
    body.appendChild(codeBox);

    const footer = document.createElement('div');
    footer.className = 'lg-footer';
    const btnOk = document.createElement('button');
    btnOk.type = 'button';
    btnOk.className = 'lg-btn lg-btn-primary';
    btnOk.textContent = '我知道了（已安全拦截）';
    btnOk.addEventListener('click', () => closeWarningModal());
    footer.appendChild(btnOk);

    modal.appendChild(header);
    modal.appendChild(body);
    modal.appendChild(footer);
    overlay.appendChild(modal);
    root.appendChild(overlay);
    btnOk.focus();
  }

  // ---------- Event Handlers ----------

  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Escape' && modalOpen) {
        closeWarningModal();
      }
    },
    true
  );

  // 1. Hover prefetch
  document.addEventListener(
    'mouseover',
    (e) => {
      if (!latestSettings.enabled || !latestSettings.enableHoverPrefetch) return;
      const anchor = e.target?.closest?.('a[href]');
      if (!anchor) return;
      const url = isInspectableAnchor(anchor);
      if (!url) return;

      activeHoverAnchor = anchor;
      clearTimeout(hoverTimer);

      const cached = getCached(url);
      if (cached) {
        if (cached.level === 'danger' || cached.level === 'warn') {
          anchor.dataset.linkguardRisk = cached.level;
          showHoverBadge(anchor, cached);
        }
        return;
      }

      hoverTimer = setTimeout(async () => {
        if (activeHoverAnchor !== anchor) return;
        const resp = await sendRuntimeMessage({ type: 'PREFETCH_URL', url }, 2000);
        if (!resp || !resp.ok) return;
        if (resp.settings) latestSettings = resp.settings;
        if (resp.disabled || !resp.result) return;

        setCached(url, resp.result);
        if (resp.result.level === 'danger' || resp.result.level === 'warn') {
          anchor.dataset.linkguardRisk = resp.result.level;
          if (activeHoverAnchor === anchor) {
            showHoverBadge(anchor, resp.result);
          }
        }
      }, HOVER_DEBOUNCE_MS);
    },
    true
  );

  document.addEventListener(
    'mouseout',
    (e) => {
      const anchor = e.target?.closest?.('a[href]');
      if (!anchor) return;
      if (activeHoverAnchor === anchor) {
        clearTimeout(hoverTimer);
        activeHoverAnchor = null;
        hideHoverBadge();
      }
    },
    true
  );

  // 2. Pre-click interception (click + middle click)
  async function handleLinkActivation(e) {
    if (e.defaultPrevented) return;
    if (e.type === 'click' && e.button !== 0) return;
    if (e.type === 'auxclick' && e.button !== 1) return;
    if (!latestSettings.enabled || !latestSettings.enablePreClickIntercept) return;

    const anchor = e.target?.closest?.('a[href]');
    if (!anchor) return;
    const url = isInspectableAnchor(anchor);
    if (!url) return;

    const openNewTab =
      e.type === 'auxclick' ||
      e.ctrlKey ||
      e.metaKey ||
      e.shiftKey ||
      anchor.getAttribute('target') === '_blank';

    // Fast path from hover prefetch cache: 0ms latency!
    const cached = getCached(url);
    if (cached && cached.level === 'safe') {
      return;
    }

    if (cached && shouldBlockResult(cached, latestSettings)) {
      e.preventDefault();
      e.stopImmediatePropagation();
      // Still notify background to record interception stat & log
      sendRuntimeMessage({ type: 'CHECK_URL', url });
      showWarningModal(cached, openNewTab);
      return;
    }

    // Not cached yet or notify-only check: intercept momentarily and evaluate
    e.preventDefault();
    e.stopImmediatePropagation();

    let toastTimer = setTimeout(() => {
      showCornerToast('LinkGuard 灵盾正在预检目标链接...', 'loading');
    }, 120);

    const resp = await sendRuntimeMessage({ type: 'CHECK_URL', url }, CHECK_TIMEOUT_MS);
    clearTimeout(toastTimer);
    hideCornerToast();

    if (!resp || !resp.ok || !resp.result) {
      // Fail-open on unexpected timeout/error so normal browsing never hangs
      proceedNavigation(url, openNewTab);
      return;
    }

    if (resp.settings) latestSettings = resp.settings;
    setCached(url, resp.result);

    if (resp.bypass || !latestSettings.enabled || !latestSettings.enablePreClickIntercept) {
      proceedNavigation(resp.result.finalUrl || url, openNewTab);
      return;
    }

    if (latestSettings.protectionLevel === 'notify') {
      if (resp.result.level === 'danger' || resp.result.level === 'warn') {
        showCornerToast(
          `灵盾提示：目标存在风险 (${resp.result.score}分) - ${resp.result.reasons?.[0]?.title || ''}`,
          resp.result.level,
          3500
        );
      }
      proceedNavigation(resp.result.finalUrl || url, openNewTab);
      return;
    }

    if (shouldBlockResult(resp.result, latestSettings)) {
      showWarningModal(resp.result, openNewTab);
      return;
    }

    proceedNavigation(resp.result.finalUrl || url, openNewTab);
  }

  document.addEventListener('click', handleLinkActivation, true);
  document.addEventListener('auxclick', handleLinkActivation, true);

  // 3. ClickFix / Fake-CAPTCHA Clipboard Trojan Guard
  document.addEventListener(
    'copy',
    (e) => {
      if (!latestSettings.enabled || !latestSettings.enableClickFixGuard) return;

      let copiedText = '';
      try {
        copiedText = e.clipboardData?.getData('text/plain') || '';
      } catch {
        copiedText = '';
      }
      if (!copiedText) {
        copiedText = String(window.getSelection?.() || '');
      }
      if (!copiedText || copiedText.length < 6) return;

      const isMalicious = CLICKFIX_PATTERNS.some((re) => re.test(copiedText));
      if (!isMalicious) return;

      e.preventDefault();
      e.stopImmediatePropagation();
      try {
        e.clipboardData?.setData('text/plain', '[LinkGuard 灵盾已拦截恶意剪贴板命令]');
      } catch {
        // Ignore if clipboardData is read-only
      }

      const snippet = copiedText.trim().slice(0, 200);
      sendRuntimeMessage({
        type: 'LOG_CLICKFIX',
        pageUrl: window.location.href,
        domain: window.location.hostname,
        snippet,
      });
      showClickFixModal(snippet);
    },
    true
  );

  // 4. Listen for MAIN-world navigator.clipboard.writeText blocks
  window.addEventListener('linkguard:clickfix-blocked', (e) => {
    if (!latestSettings.enabled || !latestSettings.enableClickFixGuard) return;
    const snippet = e?.detail?.snippet || '[Clipboard API Command]';
    sendRuntimeMessage({
      type: 'LOG_CLICKFIX',
      pageUrl: window.location.href,
      domain: window.location.hostname,
      snippet,
    });
    showClickFixModal(snippet);
  });

  // 5. Search Engine Result Page (Baidu / Bing / Google) inline risk badges
  const SEARCH_HOSTS = new Set([
    'www.baidu.com',
    'cn.bing.com',
    'www.bing.com',
    'www.google.com',
  ]);

  function injectInlinePill(anchor, label, kind) {
    if (!anchor || anchor.dataset.linkguardPillDone) return;
    anchor.dataset.linkguardPillDone = '1';

    const pill = document.createElement('span');
    pill.setAttribute('data-linkguard-pill', '1');
    pill.textContent = label;
    const bg = kind === 'danger' ? '#dc2626' : '#d97706';
    pill.style.cssText = [
      'display:inline-flex',
      'align-items:center',
      'margin-left:8px',
      'padding:2px 7px',
      'border-radius:999px',
      'font-size:11px',
      'font-weight:700',
      'line-height:1.4',
      'color:#ffffff',
      `background:${bg}`,
      'vertical-align:middle',
      'font-family:-apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif',
    ].join(';');
    anchor.insertAdjacentElement('afterend', pill);
  }

  function markBaiduAdCards() {
    if (window.location.hostname !== 'www.baidu.com') return;
    const adCards = document.querySelectorAll('[data-tuiguang], .ec_tuiguang_link');
    for (const el of adCards) {
      const card = el.closest('[id], .c-container, div') || el;
      if (!card || card.dataset.linkguardAdMarked) continue;
      card.dataset.linkguardAdMarked = '1';
      const titleAnchor = card.querySelector('h3 a[href], a[href]');
      if (titleAnchor && !titleAnchor.dataset.linkguardPillDone) {
        injectInlinePill(titleAnchor, '商业推广 · 谨防假官网/下载器', 'warn');
      }
    }

    // Fallback check for explicit ad label spans inside result containers
    const containers = document.querySelectorAll('#content_left > div');
    for (const card of containers) {
      if (card.dataset.linkguardAdMarked) continue;
      const text = card.textContent || '';
      if (/\b(?:广告|商业推广)\b/.test(text) || text.includes('商业推广')) {
        const hasAdBadge = Array.from(card.querySelectorAll('span, a')).some((n) => {
          const t = (n.textContent || '').trim();
          return t === '广告' || t === '商业推广';
        });
        if (hasAdBadge) {
          card.dataset.linkguardAdMarked = '1';
          const titleAnchor = card.querySelector('h3 a[href], h2 a[href]');
          if (titleAnchor && !titleAnchor.dataset.linkguardPillDone) {
            injectInlinePill(titleAnchor, '商业推广 · 谨防假官网/下载器', 'warn');
          }
        }
      }
    }
  }

  async function scanSearchResults() {
    if (!latestSettings.enabled || !latestSettings.enableSearchPageBadges) return;
    markBaiduAdCards();

    const anchors = Array.from(
      document.querySelectorAll('h3 a[href], h2 a[href], .t a[href], .b_algo h2 a[href]')
    );
    const pendingPairs = [];
    for (const anchor of anchors) {
      if (anchor.dataset.linkguardScanned) continue;
      const url = isInspectableAnchor(anchor);
      if (!url) continue;
      try {
        const u = new URL(url);
        if (u.hostname === window.location.hostname) continue;
      } catch {
        continue;
      }

      anchor.dataset.linkguardScanned = '1';
      const cached = getCached(url);
      if (cached) {
        if (cached.level === 'danger') {
          injectInlinePill(anchor, `灵盾高危 (${cached.score}分)`, 'danger');
        } else if (cached.level === 'warn') {
          injectInlinePill(anchor, `灵盾可疑 (${cached.score}分)`, 'warn');
        }
        continue;
      }

      pendingPairs.push({ anchor, url });
      if (pendingPairs.length >= 25) break;
    }

    if (pendingPairs.length === 0) return;
    const urls = pendingPairs.map((p) => p.url);
    const resp = await sendRuntimeMessage({ type: 'PREFETCH_BATCH', urls }, 3500);
    if (!resp || !resp.ok || resp.disabled || !resp.results) return;

    for (const { anchor, url } of pendingPairs) {
      const res = resp.results[url];
      if (!res) continue;
      setCached(url, res);
      if (res.level === 'danger') {
        injectInlinePill(anchor, `灵盾高危 (${res.score}分)`, 'danger');
      } else if (res.level === 'warn') {
        injectInlinePill(anchor, `灵盾可疑 (${res.score}分)`, 'warn');
      }
    }
  }

  function initSearchPageEnhancer() {
    if (!SEARCH_HOSTS.has(window.location.hostname)) return;
    let scanTimer = null;
    const scheduleScan = () => {
      clearTimeout(scanTimer);
      scanTimer = setTimeout(() => {
        scanSearchResults().catch(() => {});
      }, 350);
    };

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', scheduleScan, { once: true });
    } else {
      scheduleScan();
    }

    const observer = new MutationObserver(() => scheduleScan());
    const startObserve = () => {
      const target = document.body || document.documentElement;
      if (target) {
        observer.observe(target, { childList: true, subtree: true });
      }
    };
    if (document.body) {
      startObserve();
    } else {
      document.addEventListener('DOMContentLoaded', startObserve, { once: true });
    }
  }

  // Sync initial settings quietly
  sendRuntimeMessage({ type: 'GET_TAB_STATUS', url: window.location.href }, 1500).then((resp) => {
    if (resp && resp.settings) {
      latestSettings = resp.settings;
    }
    initSearchPageEnhancer();
  });
})();
