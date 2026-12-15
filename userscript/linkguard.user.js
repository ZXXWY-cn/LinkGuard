// ==UserScript==
// @name         LinkGuard 灵盾 — Safari 前置恶意链接防护
// @namespace    https://github.com/ZXXWY-cn/LinkGuard
// @version      1.1.0
// @description  悬停预检、点击前拦截恶意链接/仿冒钓鱼/假高速下载器木马/Open-Redirect 跳转、搜索页风险标注、ClickFix 剪贴板拦截，并每日自动同步公开钓鱼/中文恶意网址库。
// @author       LinkGuard
// @match        http://*/*
// @match        https://*/*
// @run-at       document-start
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_xmlhttpRequest
// @grant        GM_registerMenuCommand
// @connect      openphish.com
// @connect      raw.githubusercontent.com
// ==/UserScript==

(() => {
  if (window.__linkGuardUserScriptLoaded) return;
  window.__linkGuardUserScriptLoaded = true;

  const SYNC_INTERVAL_MS = 20 * 60 * 60 * 1000;
  const HOVER_DEBOUNCE_MS = 150;
  const MAX_SYNC_DOMAINS = 12000;
  const STORAGE_KEYS = {
    WHITELIST: 'lg_us_whitelist',
    BLOCKLIST: 'lg_us_synced_blocklist',
    BYPASS: 'lg_us_bypass',
  };

  const PUBLIC_FEEDS = [
    {
      id: 'openphish',
      name: 'OpenPhish',
      url: 'https://openphish.com/feed.txt',
    },
    {
      id: 'cn-malicious',
      name: '中文恶意网址库',
      url: 'https://raw.githubusercontent.com/zzhihao2017/CN-Malicious-website-list/master/%E6%A0%B8%E5%BF%83%E5%88%97%E8%A1%A8%E5%90%88%E9%9B%86.txt',
    },
    {
      id: 'phishing-db',
      name: 'Phishing.Database',
      url: 'https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt',
    },
  ];

  const TWO_PART_SUFFIXES = new Set([
    'com.cn', 'gov.cn', 'edu.cn', 'org.cn', 'net.cn', 'ac.cn', 'mil.cn',
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.hk', 'edu.hk', 'gov.hk',
    'com.tw', 'edu.tw', 'gov.tw', 'co.jp', 'or.jp', 'ne.jp', 'com.au',
    'com.sg', 'com.my', 'co.kr',
  ]);

  const TRUSTED_DOMAINS = new Set([
    'gov.cn', 'edu.cn', 'qq.com', 'weixin.qq.com', 'wechat.com', 'taobao.com',
    'tmall.com', 'jd.com', 'alipay.com', '1688.com', 'pinduoduo.com', 'meituan.com',
    'douyin.com', 'bytedance.com', 'baidu.com', 'bilibili.com', 'zhihu.com',
    'weibo.com', 'xiaohongshu.com', '163.com', '126.com', 'sina.com.cn', '12306.cn',
    'sf-express.com', 'icbc.com.cn', 'ccb.com', 'abchina.com', 'boc.cn',
    'cmbchina.com', 'bankcomm.com', 'psbc.com', 'github.com', 'githubusercontent.com',
    'google.com', 'microsoft.com', 'apple.com', 'cloudflare.com', 'mozilla.org',
    'wikipedia.org', 'stackoverflow.com', 'npmjs.com', 'pypi.org', 'openai.com',
    'anthropic.com', 'aliyun.com', 'tencent.com', 'huawei.com', 'xiaomi.com',
    'feishu.cn', 'dingtalk.com', 'wps.cn', 'csdn.net', 'juejin.cn', 'gitee.com',
    'cnblogs.com', 'douban.com', 'ctrip.com', 'ele.me', 'amap.com', 'chsi.com.cn',
    'xuexi.cn', 'deepseek.com', 'moonshot.cn', 'qwen.ai', 'gitlab.com',
    'huggingface.co', 'docker.com', 'vercel.com', 'notion.so', 'youtube.com',
    'reddit.com', 'x.com', 'linkedin.com',
  ]);

  const DEMO_BLOCKED_DOMAINS = new Set([
    'malware-test.linkguard.invalid',
    'phish-demo.linkguard.invalid',
    'trojan-dl.linkguard.invalid',
    'fake-alipay-refund.linkguard.invalid',
  ]);

  const BRAND_TARGETS = [
    { brand: '支付宝 Alipay', keywords: ['alipay', 'zhifubao'], officialDomains: ['alipay.com', 'alipayobjects.com', 'antgroup.com'] },
    { brand: '淘宝 Taobao', keywords: ['taobao', 'tmall'], officialDomains: ['taobao.com', 'tmall.com', 'alicdn.com', 'alibaba.com'] },
    { brand: '微信 WeChat', keywords: ['wechat', 'weixin'], officialDomains: ['weixin.qq.com', 'wechat.com', 'qq.com'] },
    { brand: '腾讯 QQ', keywords: ['tenpay', 'qq-login', 'qqlogin', 'qqmail'], officialDomains: ['qq.com', 'tenpay.com'] },
    { brand: '京东 JD', keywords: ['jdpay', 'jingdong', 'jd-verify', 'jd-refund'], officialDomains: ['jd.com', 'jdpay.com', '360buyimg.com'] },
    { brand: '工商银行 ICBC', keywords: ['icbc'], officialDomains: ['icbc.com.cn'] },
    { brand: '建设银行 CCB', keywords: ['ccb-bank', 'ccbbank', 'ccb-'], officialDomains: ['ccb.com'] },
    { brand: '农业银行 ABC', keywords: ['abchina', 'abcbank'], officialDomains: ['abchina.com'] },
    { brand: '中国银行 BOC', keywords: ['boc-bank', 'bocchina'], officialDomains: ['boc.cn'] },
    { brand: '招商银行 CMB', keywords: ['cmbchina'], officialDomains: ['cmbchina.com'] },
    { brand: '铁路 12306', keywords: ['12306'], officialDomains: ['12306.cn'] },
    { brand: '顺丰速运 SF Express', keywords: ['sf-express', 'sfexpress', 'shunfeng'], officialDomains: ['sf-express.com'] },
    { brand: '中国邮政 China Post', keywords: ['chinapost', 'ems-cn', 'youzheng'], officialDomains: ['chinapost.com.cn', 'ems.com.cn'] },
    { brand: '国家政务/税务/社保', keywords: ['chinatax', 'mohrss', 'gjzwfw', 'shebao', 'gongjijin'], officialDomains: ['gov.cn', 'chinatax.gov.cn', 'gjzwfw.gov.cn'] },
    { brand: 'Steam', keywords: ['steamcommunit', 'steampowered', 'steamlogin', 'steamgift'], officialDomains: ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com'] },
    { brand: 'Apple', keywords: ['icloud', 'appleid', 'apple-support'], officialDomains: ['apple.com', 'icloud.com'] },
    { brand: 'Microsoft', keywords: ['microsoft', 'office365', 'onedrive', 'sharepoint'], officialDomains: ['microsoft.com', 'live.com', 'office.com', 'sharepoint.com'] },
    { brand: 'PayPal', keywords: ['paypal', 'pypal'], officialDomains: ['paypal.com'] },
    { brand: '抖音 Douyin', keywords: ['douyin'], officialDomains: ['douyin.com', 'bytedance.com'] },
    { brand: '拼多多 Pinduoduo', keywords: ['pinduoduo', 'yangkeduo'], officialDomains: ['pinduoduo.com', 'yangkeduo.com'] },
    { brand: '美团 Meituan', keywords: ['meituan', 'dianping'], officialDomains: ['meituan.com', 'dianping.com'] },
  ];

  const SHORTENER_DOMAINS = new Set([
    't.cn', 'url.cn', 'dwz.cn', 'b23.tv', 'mrw.so', 'suo.im', 'bit.ly',
    'tinyurl.com', 't.co', 'is.gd', 'reurl.cc', 'u.nu', 'cutt.ly', 'v.gd',
    'rb.gy', 'shorturl.at', '3.cn',
  ]);

  const RISKY_TLDS = new Set([
    '.xyz', '.top', '.cc', '.icu', '.vip', '.buzz', '.click', '.tk', '.ml',
    '.ga', '.cf', '.gq', '.pw', '.work', '.cfd', '.sbs', '.loan', '.zip',
    '.mov', '.xin', '.kim',
  ]);

  const DANGEROUS_EXT = new Set([
    '.exe', '.msi', '.bat', '.cmd', '.scr', '.vbs', '.vbe', '.js', '.jse',
    '.wsf', '.ps1', '.hta', '.lnk', '.apk', '.dmg', '.pkg', '.iso', '.jar',
  ]);

  const SAFE_DOC_EXT = new Set([
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt',
    '.jpg', '.jpeg', '.png', '.gif', '.mp4', '.mp3', '.zip', '.rar',
  ]);

  const FAKE_DOWNLOADER_PATTERNS = [
    /高速下载器?/i, /安全下载器?/i, /极速下载器?/i, /官方下载器/i,
    /普通下载.*高速/i, /downloader/i, /_setup_\d{4,}\.exe/i, /@\d+\.exe/i,
    /softdown/i, /xiazai.*_setup/i, /setup_down.*\.exe/i,
  ];

  const SCAM_KEYWORDS = [
    /\blogin\b/i, /\bsignin\b/i, /\bverify\b/i, /\bsecure\b/i, /\baccount\b/i,
    /\bupdate\b/i, /\bwallet\b/i, /\brefund\b/i, /\bsubsidy\b/i, /\bbonus\b/i,
    /denglu/i, /lingqu/i, /butie/i, /yanzheng/i, /kuaidi/i, /jiaowu/i,
    /chaxun/i, /fapiao/i, /tuikuan/i, /hongbao/i, /fuli/i, /gongjijin/i,
    /shebao/i, /shuishou/i,
  ];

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

  const REDIRECT_PARAMS = new Set([
    'redirect', 'redirect_url', 'redirect_uri', 'url', 'target', 'goto',
    'next', 'dest', 'destination', 'jump', 'link', 'to',
  ]);

  // ---------- Storage Helpers (Userscripts / Tampermonkey / localStorage fallback) ----------

  async function gmGet(key, fallback) {
    try {
      if (typeof GM_getValue === 'function') {
        const res = await GM_getValue(key, fallback);
        return res === undefined ? fallback : res;
      }
      if (typeof GM !== 'undefined' && typeof GM.getValue === 'function') {
        const res = await GM.getValue(key, fallback);
        return res === undefined ? fallback : res;
      }
    } catch {
      // Fallback below
    }
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  async function gmSet(key, value) {
    try {
      if (typeof GM_setValue === 'function') {
        await GM_setValue(key, value);
        return;
      }
      if (typeof GM !== 'undefined' && typeof GM.setValue === 'function') {
        await GM.setValue(key, value);
        return;
      }
    } catch {
      // Fallback below
    }
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch {
      // Ignore quota errors
    }
  }

  function gmFetchText(url, timeoutMs = 12000) {
    return new Promise((resolve, reject) => {
      const xhrFn =
        typeof GM_xmlhttpRequest === 'function'
          ? GM_xmlhttpRequest
          : typeof GM !== 'undefined' && typeof GM.xmlHttpRequest === 'function'
            ? GM.xmlHttpRequest
            : null;

      if (!xhrFn) {
        reject(new Error('No GM_xmlhttpRequest available'));
        return;
      }

      xhrFn({
        method: 'GET',
        url,
        timeout: timeoutMs,
        onload: (resp) => {
          if (resp.status >= 200 && resp.status < 300) {
            resolve(resp.responseText || '');
          } else {
            reject(new Error(`HTTP ${resp.status}`));
          }
        },
        onerror: () => reject(new Error('Network error')),
        ontimeout: () => reject(new Error('Timeout')),
      });
    });
  }

  // ---------- URL & Domain Helpers ----------

  function isIpAddress(hostname) {
    const parts = hostname.split('.');
    if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
      return true;
    }
    return hostname.includes(':') && /^[0-9a-f:.]+$/i.test(hostname);
  }

  function isPrivateHost(hostname) {
    const h = (hostname || '').toLowerCase();
    if (!h) return true;
    if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h === '::1') {
      return true;
    }
    const ipv4 = h.split('.');
    if (ipv4.length === 4 && ipv4.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
      const [a, b] = ipv4.map(Number);
      if (a === 0 || a === 10 || a === 127) return true;
      if (a === 169 && b === 254) return true;
      if (a === 192 && b === 168) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
    }
    return h.startsWith('fe80:') || h.startsWith('fc00:') || h.startsWith('fd');
  }

  function getRegistrableDomain(hostname) {
    const clean = (hostname || '').toLowerCase().replace(/\.+$/, '');
    if (!clean || isIpAddress(clean)) return clean;
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (TWO_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
  }

  function hostMatches(hostname, domain) {
    const h = (hostname || '').toLowerCase();
    const d = (domain || '').toLowerCase();
    return h === d || h.endsWith(`.${d}`);
  }

  function normalizeLookalike(str) {
    return (str || '')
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

  function extractEmbeddedRedirect(search) {
    if (!search || search.length < 4) return null;
    const raw = search.startsWith('?') ? search.slice(1) : search;
    for (const pair of raw.split('&')) {
      const eq = pair.indexOf('=');
      if (eq === -1) continue;
      const key = pair.slice(0, eq).trim().toLowerCase();
      if (!REDIRECT_PARAMS.has(key)) continue;
      let val = pair.slice(eq + 1).replace(/\+/g, ' ');
      try {
        val = decodeURIComponent(val).trim();
      } catch {
        val = val.trim();
      }
      if (/^https?:\/\//i.test(val)) {
        try {
          const u = new URL(val);
          if (u.hostname) return u.href;
        } catch {
          // ignore
        }
      }
    }
    return null;
  }

  // ---------- Threat Data State & Auto Daily Sync ----------

  let userWhitelist = [];
  let syncedDomains = new Set(DEMO_BLOCKED_DOMAINS);
  const pageCache = new Map();
  const bypassTokens = new Set();

  function parseFeedText(text, maxCount = 6000) {
    const domRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$/;
    const list = [];
    const seen = new Set();

    for (const raw of text.split(/\r?\n/)) {
      let s = raw.trim().toLowerCase().replace(/^["']+|["',]+$/g, '');
      if (!s || s.startsWith('#') || s.startsWith('!') || s.startsWith('//')) continue;
      const hc = s.indexOf(' #');
      if (hc !== -1) s = s.slice(0, hc).trim();

      const hostsMatch = /^(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+([^\s]+)$/.exec(s);
      if (hostsMatch) {
        s = hostsMatch[1];
      } else if (s.startsWith('||')) {
        s = s.slice(2).split('^')[0].split('/')[0];
      } else if (s.includes('://')) {
        try {
          s = new URL(s).hostname.toLowerCase();
        } catch {
          continue;
        }
      } else {
        s = s.split('/')[0].split(':')[0];
      }
      s = s.replace(/^\.+|\.+$/g, '');
      if (!domRe.test(s) || isPrivateHost(s)) continue;
      const reg = getRegistrableDomain(s);
      if (TRUSTED_DOMAINS.has(s) || TRUSTED_DOMAINS.has(reg)) continue;

      if (!seen.has(s)) {
        seen.add(s);
        list.push(s);
        if (list.length >= maxCount) break;
      }
    }
    return list;
  }

  async function syncPublicFeeds(force = false) {
    const stored = await gmGet(STORAGE_KEYS.BLOCKLIST, null);
    if (stored && Array.isArray(stored.domains)) {
      syncedDomains = new Set([...DEMO_BLOCKED_DOMAINS, ...stored.domains]);
    }
    const updatedAt = stored?.updatedAt ? Date.parse(stored.updatedAt) : 0;
    const isStale = !updatedAt || Date.now() - updatedAt >= SYNC_INTERVAL_MS;
    if (!force && !isStale) return { ok: true, count: syncedDomains.size, cached: true };

    const merged = new Set(DEMO_BLOCKED_DOMAINS);
    const settled = await Promise.allSettled(
      PUBLIC_FEEDS.map(async (f) => parseFeedText(await gmFetchText(f.url, 12000), 4500))
    );

    let anySuccess = false;
    for (const item of settled) {
      if (item.status === 'fulfilled') {
        anySuccess = true;
        for (const d of item.value) {
          if (merged.size >= MAX_SYNC_DOMAINS) break;
          merged.add(d);
        }
      }
    }

    if (anySuccess) {
      syncedDomains = merged;
      pageCache.clear();
      await gmSet(STORAGE_KEYS.BLOCKLIST, {
        updatedAt: new Date().toISOString(),
        domains: Array.from(merged),
      });
      return { ok: true, count: merged.size, cached: false };
    }
    return { ok: false, count: syncedDomains.size };
  }

  async function loadUserState() {
    const wl = await gmGet(STORAGE_KEYS.WHITELIST, []);
    if (Array.isArray(wl)) userWhitelist = wl;
    await syncPublicFeeds(false).catch(() => {});
  }

  // ---------- Core URL Analyzer ----------

  function analyzeUrl(rawUrl, depth = 0) {
    if (!rawUrl || typeof rawUrl !== 'string') {
      return { url: rawUrl, finalUrl: rawUrl, domain: '', score: 0, level: 'safe', reasons: [] };
    }
    if (/^javascript:/i.test(rawUrl) || /^data:text\/html/i.test(rawUrl)) {
      return {
        url: rawUrl,
        finalUrl: rawUrl,
        domain: '',
        score: 90,
        level: 'danger',
        reasons: [{ severity: 'danger', title: '高危脚本伪协议链接', detail: '可能执行恶意脚本或窃取页面凭据。' }],
      };
    }

    let parsed;
    try {
      parsed = new URL(rawUrl, window.location.href);
    } catch {
      return { url: rawUrl, finalUrl: rawUrl, domain: '', score: 0, level: 'safe', reasons: [] };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { url: parsed.href, finalUrl: parsed.href, domain: '', score: 0, level: 'safe', reasons: [] };
    }

    const hostname = parsed.hostname.toLowerCase();
    const rootDomain = getRegistrableDomain(hostname);

    if (isPrivateHost(hostname)) {
      return { url: parsed.href, finalUrl: parsed.href, domain: hostname, score: 0, level: 'safe', reasons: [] };
    }

    let decodedPath = parsed.pathname;
    let decodedFull = parsed.href;
    try { decodedPath = decodeURIComponent(parsed.pathname); } catch {}
    try { decodedFull = decodeURIComponent(parsed.href); } catch {}

    const hasCredSpoof = Boolean(parsed.username || parsed.password);
    const dblMatch = /\.([a-z0-9]{2,5})\.(exe|scr|bat|cmd|ps1|vbs|js|hta|lnk|msi|apk)$/i.exec(decodedPath);
    const hasDoubleExt = Boolean(dblMatch) && SAFE_DOC_EXT.has(`.${dblMatch[1].toLowerCase()}`);

    // Open-redirect penetration
    let embeddedThreat = null;
    if (depth < 1 && parsed.search) {
      const embUrl = extractEmbeddedRedirect(parsed.search);
      if (embUrl) {
        try {
          const ep = new URL(embUrl);
          if (ep.hostname.toLowerCase() !== hostname) {
            const embRes = analyzeUrl(embUrl, depth + 1);
            if (embRes.level === 'warn' || embRes.level === 'danger') {
              embeddedThreat = { embUrl, embRes };
            }
          }
        } catch {}
      }
    }

    const trusted =
      TRUSTED_DOMAINS.has(hostname) ||
      TRUSTED_DOMAINS.has(rootDomain) ||
      userWhitelist.some((w) => hostMatches(hostname, w));

    if (trusted && !hasCredSpoof && !hasDoubleExt && !embeddedThreat) {
      return { url: parsed.href, finalUrl: parsed.href, domain: hostname, score: 0, level: 'safe', reasons: [] };
    }

    let score = 0;
    const reasons = [];

    // Blocklist check
    let hitBlocklist = syncedDomains.has(hostname) || syncedDomains.has(rootDomain);
    if (!hitBlocklist) {
      const parts = hostname.split('.');
      for (let i = 1; i < parts.length - 1; i += 1) {
        if (syncedDomains.has(parts.slice(i).join('.'))) {
          hitBlocklist = true;
          break;
        }
      }
    }
    if (hitBlocklist) {
      score += 95;
      reasons.push({
        severity: 'danger',
        title: '命中公开钓鱼/恶意网址库',
        detail: `域名 ${hostname} 已被公开安全威胁库标记为钓鱼或木马分发站点。`,
      });
    }

    if (hasCredSpoof) {
      score += 85;
      reasons.push({
        severity: 'danger',
        title: 'URL “@” 障眼法欺骗',
        detail: `链接在 “@” 前伪装了 "${parsed.username}"，实际将跳转到 ${hostname}。`,
      });
    }

    const isIp = isIpAddress(hostname);
    if (isIp) {
      score += 55;
      reasons.push({
        severity: 'warn',
        title: '使用纯 IP 地址直连',
        detail: `目标直接使用公网 IP（${hostname}），常见于临时木马或钓鱼服务器。`,
      });
    }

    const isPuny = hostname.split('.').some((l) => l.startsWith('xn--'));
    if (isPuny) {
      score += 45;
      reasons.push({
        severity: 'warn',
        title: '国际化编码域名（Punycode）',
        detail: `域名 ${hostname} 包含 "xn--" 编码，需警惕形似字仿冒攻击。`,
      });
    }

    const lastDot = hostname.lastIndexOf('.');
    const tld = lastDot !== -1 ? hostname.slice(lastDot) : '';
    const isRiskyTld = RISKY_TLDS.has(tld);
    if (isRiskyTld) {
      score += 25;
      reasons.push({
        severity: 'warn',
        title: `高风险滥用后缀 (${tld})`,
        detail: `域名后缀 ${tld} 在钓鱼诈骗与假软件下载站中被高频滥用。`,
      });
    }

    const normHost = normalizeLookalike(hostname);
    const normNoPuny = normHost.replace(/xn--/g, '');
    for (const t of BRAND_TARGETS) {
      if (t.officialDomains.some((od) => hostMatches(hostname, od))) continue;
      if (t.keywords.some((kw) => {
        const nkw = normalizeLookalike(kw);
        return hostname.includes(kw) || normHost.includes(nkw) || normNoPuny.includes(nkw);
      })) {
        score += 65 + (isPuny ? 15 : 0);
        reasons.push({
          severity: 'danger',
          title: `疑似仿冒知名品牌：${t.brand}`,
          detail: `域名 ${hostname} 含有 "${t.brand}" 相关特征但并非官方域名，极可能为钓鱼网站。`,
        });
        break;
      }
    }

    if (hasDoubleExt) {
      score += 80;
      reasons.push({
        severity: 'danger',
        title: '双扩展名伪装木马链接',
        detail: `文件以 ".${dblMatch[1]}.${dblMatch[2]}" 结尾，伪装成普通文档诱导运行恶意程序。`,
      });
    }

    if (FAKE_DOWNLOADER_PATTERNS.some((re) => re.test(decodedFull) || re.test(decodedPath))) {
      score += 70;
      reasons.push({
        severity: 'danger',
        title: '疑似“高速下载器”/山寨捆绑下载链接',
        detail: '链接符合中文流氓套壳下载器特征，极易捆绑木马或流氓软件。',
      });
    }

    const lastSeg = decodedPath.split('/').pop() || '';
    const extDot = lastSeg.lastIndexOf('.');
    const ext = extDot !== -1 ? lastSeg.slice(extDot).toLowerCase() : '';
    if (!hasDoubleExt && DANGEROUS_EXT.has(ext)) {
      score += 55;
      reasons.push({
        severity: 'warn',
        title: `直接指向高危可执行文件 (${ext})`,
        detail: `点击将直接下载或触发 ${ext} 文件，非官方站点来源极易携带木马。`,
      });
    }

    const pathQ = `${hostname.replace(`.${rootDomain}`, '')}${decodedPath}${parsed.search}`;
    const hitScam = SCAM_KEYWORDS.some((re) => re.test(pathQ));
    if (hitScam) {
      const boost = 25 + (isRiskyTld || isIp || parsed.protocol === 'http:' ? 20 : 0);
      score += boost;
      reasons.push({
        severity: boost >= 40 ? 'danger' : 'warn',
        title: '包含钓鱼/诈骗高频诱导关键词',
        detail: '路径或参数中包含登录验证、退款补贴、快递查询等常见钓鱼诱导词。',
      });
    }

    if (parsed.protocol === 'http:' && (hitScam || isIp || ext)) {
      score += 20;
      reasons.push({
        severity: 'warn',
        title: '明文 HTTP 非加密连接',
        detail: '敏感操作或文件下载未使用 HTTPS，存在劫持与篡改风险。',
      });
    }

    if (!isIp && (hostname.match(/\./g) || []).length >= 4) {
      score += 20;
      reasons.push({
        severity: 'warn',
        title: '多级异常子域名混淆',
        detail: `域名 ${hostname} 层级过多，常用于隐藏真实主域名。`,
      });
    }

    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
      score += 20;
      reasons.push({
        severity: 'warn',
        title: `使用非常规端口 (:${parsed.port})`,
        detail: `公开站点极少使用 :${parsed.port} 端口提供服务，需警惕临时搭建的恶意服务器。`,
      });
    }

    if (SHORTENER_DOMAINS.has(hostname) || SHORTENER_DOMAINS.has(rootDomain)) {
      score += 35;
      reasons.push({
        severity: 'warn',
        title: '短链接目标未知',
        detail: `该链接通过短链服务（${hostname}）隐藏真实落地地址，请谨慎点击。`,
      });
    }

    if (embeddedThreat) {
      const { embUrl, embRes } = embeddedThreat;
      score = Math.max(score, embRes.score);
      const topR = embRes.reasons?.[0];
      reasons.unshift({
        severity: embRes.level,
        title: '检测到跳转参数指向高危目标',
        detail: topR
          ? `外层链接包含跳转参数，实际指向（${embUrl}）：${topR.title}`
          : `外层链接包含跳转参数，实际指向高危地址：${embUrl}`,
      });
    }

    score = Math.min(100, score);
    const level = score >= 70 ? 'danger' : score >= 35 ? 'warn' : 'safe';

    return {
      url: parsed.href,
      finalUrl: parsed.href,
      domain: hostname,
      score,
      level,
      reasons,
    };
  }

  function getAnalyzedCached(url) {
    if (pageCache.has(url)) return pageCache.get(url);
    const res = analyzeUrl(url);
    if (pageCache.size > 400) pageCache.clear();
    pageCache.set(url, res);
    return res;
  }

  // ---------- Shadow DOM UI ----------

  let shadowHost = null;
  let shadowRoot = null;
  let modalOpen = false;
  let hoverTimer = null;
  let activeAnchor = null;

  function ensureShadowUi() {
    if (shadowRoot && shadowHost && shadowHost.isConnected) return shadowRoot;
    const parent = document.documentElement || document.body;
    if (!parent) return null;

    shadowHost = document.createElement('div');
    shadowHost.id = 'linkguard-safari-host';
    shadowHost.style.cssText =
      'all: initial; position: fixed; top: 0; left: 0; width: 0; height: 0; z-index: 2147483647; pointer-events: none;';
    parent.appendChild(shadowHost);

    shadowRoot = shadowHost.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = `
      :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", sans-serif; }
      .lg-badge {
        position: fixed; pointer-events: none; padding: 5px 10px; border-radius: 999px;
        font-size: 12px; font-weight: 600; color: #fff; white-space: nowrap;
        box-shadow: 0 6px 20px rgba(0,0,0,0.28); z-index: 2147483647;
      }
      .lg-badge.danger { background: rgba(220, 38, 38, 0.95); border: 1px solid #fca5a5; }
      .lg-badge.warn { background: rgba(217, 119, 6, 0.95); border: 1px solid #fcd34d; }
      .lg-overlay {
        position: fixed; inset: 0; pointer-events: auto; background: rgba(15, 23, 42, 0.72);
        -webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px);
        display: flex; align-items: center; justify-content: center; padding: 20px; z-index: 2147483647;
      }
      .lg-modal {
        width: 100%; max-width: 540px; background: #fff; color: #0f172a; border-radius: 16px;
        overflow: hidden; box-shadow: 0 25px 60px rgba(0,0,0,0.42); border: 1px solid #e2e8f0;
      }
      .lg-header {
        padding: 18px 22px; color: #fff; display: flex; align-items: center;
        justify-content: space-between; gap: 12px;
      }
      .lg-header.danger { background: linear-gradient(135deg, #991b1b, #dc2626); }
      .lg-header.warn { background: linear-gradient(135deg, #92400e, #d97706); }
      .lg-title { font-size: 16.5px; font-weight: 700; }
      .lg-pill {
        background: rgba(0,0,0,0.25); padding: 4px 10px; border-radius: 999px;
        font-size: 12px; font-weight: 600; white-space: nowrap;
      }
      .lg-body { padding: 18px 22px; font-size: 14px; line-height: 1.55; }
      .lg-url-box {
        background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 10px 12px;
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px;
        color: #334155; word-break: break-all; max-height: 90px; overflow-y: auto; margin-bottom: 14px;
      }
      .lg-reasons {
        margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column;
        gap: 8px; max-height: 210px; overflow-y: auto;
      }
      .lg-reason {
        background: #fef2f2; border-left: 3px solid #ef4444; border-radius: 6px; padding: 8px 11px;
      }
      .lg-reason.warn { background: #fffbeb; border-left-color: #f59e0b; }
      .lg-reason-title { font-weight: 700; font-size: 13px; margin-bottom: 2px; }
      .lg-reason-detail { font-size: 12.5px; color: #475569; }
      .lg-footer {
        padding: 14px 22px 18px; background: #f8fafc; border-top: 1px solid #e2e8f0;
        display: flex; flex-wrap: wrap; gap: 10px; justify-content: flex-end;
      }
      .lg-btn {
        border: none; border-radius: 8px; padding: 9px 14px; font-size: 13px;
        font-weight: 600; cursor: pointer;
      }
      .lg-btn-primary { background: #0f766e; color: #fff; margin-right: auto; }
      .lg-btn-secondary { background: #e2e8f0; color: #1e293b; }
      .lg-btn-ghost { background: transparent; color: #64748b; border: 1px solid #cbd5e1; }
    `;
    shadowRoot.appendChild(style);
    return shadowRoot;
  }

  function removeByClass(cls) {
    if (!shadowRoot) return;
    const el = shadowRoot.querySelector(`.${cls}`);
    if (el) el.remove();
  }

  function showHoverBadge(anchor, res) {
    if (!res || res.level === 'safe') return;
    const root = ensureShadowUi();
    if (!root) return;
    removeByClass('lg-badge');

    const rect = anchor.getBoundingClientRect();
    const badge = document.createElement('div');
    badge.className = `lg-badge ${res.level === 'danger' ? 'danger' : 'warn'}`;
    badge.textContent =
      res.level === 'danger' ? `灵盾高危拦截 (${res.score}分)` : `灵盾可疑提示 (${res.score}分)`;
    badge.style.top = `${Math.max(8, rect.top - 30)}px`;
    badge.style.left = `${Math.min(window.innerWidth - 190, Math.max(8, rect.left))}px`;
    root.appendChild(badge);
  }

  function closeModal() {
    removeByClass('lg-overlay');
    modalOpen = false;
  }

  function showWarningModal(res, openNewTab) {
    const root = ensureShadowUi();
    if (!root) return;
    closeModal();
    modalOpen = true;

    const overlay = document.createElement('div');
    overlay.className = 'lg-overlay';
    const modal = document.createElement('div');
    modal.className = 'lg-modal';

    const header = document.createElement('div');
    header.className = `lg-header ${res.level === 'danger' ? 'danger' : 'warn'}`;
    const title = document.createElement('div');
    title.className = 'lg-title';
    title.textContent =
      res.level === 'danger'
        ? 'LinkGuard 灵盾：检测到高危恶意链接'
        : 'LinkGuard 灵盾：目标链接存在可疑风险';
    const pill = document.createElement('span');
    pill.className = 'lg-pill';
    pill.textContent = `风险评分 ${res.score}/100`;
    header.appendChild(title);
    header.appendChild(pill);

    const body = document.createElement('div');
    body.className = 'lg-body';
    const urlBox = document.createElement('div');
    urlBox.className = 'lg-url-box';
    urlBox.textContent = res.url;
    body.appendChild(urlBox);

    const ul = document.createElement('ul');
    ul.className = 'lg-reasons';
    for (const r of res.reasons) {
      const li = document.createElement('li');
      li.className = `lg-reason ${r.severity === 'warn' ? 'warn' : ''}`;
      const rt = document.createElement('div');
      rt.className = 'lg-reason-title';
      rt.textContent = r.title;
      const rd = document.createElement('div');
      rd.className = 'lg-reason-detail';
      rd.textContent = r.detail;
      li.appendChild(rt);
      li.appendChild(rd);
      ul.appendChild(li);
    }
    body.appendChild(ul);

    const footer = document.createElement('div');
    footer.className = 'lg-footer';

    const btnBack = document.createElement('button');
    btnBack.type = 'button';
    btnBack.className = 'lg-btn lg-btn-primary';
    btnBack.textContent = '返回安全页面（推荐）';
    btnBack.addEventListener('click', closeModal);
    footer.appendChild(btnBack);

    if (res.domain) {
      const btnTrust = document.createElement('button');
      btnTrust.type = 'button';
      btnTrust.className = 'lg-btn lg-btn-secondary';
      btnTrust.textContent = '信任此域名并访问';
      btnTrust.addEventListener('click', async () => {
        if (!userWhitelist.includes(res.domain)) {
          userWhitelist.push(res.domain);
          await gmSet(STORAGE_KEYS.WHITELIST, userWhitelist);
        }
        pageCache.clear();
        bypassTokens.add(res.url);
        closeModal();
        if (openNewTab) window.open(res.url, '_blank', 'noopener,noreferrer');
        else window.location.assign(res.url);
      });
      footer.appendChild(btnTrust);
    }

    const btnProceed = document.createElement('button');
    btnProceed.type = 'button';
    btnProceed.className = 'lg-btn lg-btn-ghost';
    btnProceed.textContent = '忽略风险继续访问';
    btnProceed.addEventListener('click', () => {
      bypassTokens.add(res.url);
      closeModal();
      if (/^javascript:/i.test(res.url)) return;
      if (openNewTab) window.open(res.url, '_blank', 'noopener,noreferrer');
      else window.location.assign(res.url);
    });
    footer.appendChild(btnProceed);

    modal.appendChild(header);
    modal.appendChild(body);
    modal.appendChild(footer);
    overlay.appendChild(modal);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) closeModal();
    });
    root.appendChild(overlay);
    btnBack.focus();
  }

  function showClickFixModal(snippet) {
    const root = ensureShadowUi();
    if (!root) return;
    closeModal();
    modalOpen = true;

    const overlay = document.createElement('div');
    overlay.className = 'lg-overlay';
    const modal = document.createElement('div');
    modal.className = 'lg-modal';

    const header = document.createElement('div');
    header.className = 'lg-header danger';
    const title = document.createElement('div');
    title.className = 'lg-title';
    title.textContent = '高危警告：拦截到 ClickFix 剪贴板木马指令！';
    header.appendChild(title);

    const body = document.createElement('div');
    body.className = 'lg-body';
    const p = document.createElement('p');
    p.style.margin = '0 0 12px 0';
    p.textContent =
      '当前网页试图将高危系统命令写入您的剪贴板（常见于假人机验证诱导粘贴运行木马）。LinkGuard 已阻止写入，请勿在终端中粘贴执行！';
    const box = document.createElement('div');
    box.className = 'lg-url-box';
    box.textContent = snippet;
    body.appendChild(p);
    body.appendChild(box);

    const footer = document.createElement('div');
    footer.className = 'lg-footer';
    const btnOk = document.createElement('button');
    btnOk.type = 'button';
    btnOk.className = 'lg-btn lg-btn-primary';
    btnOk.textContent = '我知道了（已安全拦截）';
    btnOk.addEventListener('click', closeModal);
    footer.appendChild(btnOk);

    modal.appendChild(header);
    modal.appendChild(body);
    modal.appendChild(footer);
    overlay.appendChild(modal);
    root.appendChild(overlay);
    btnOk.focus();
  }

  // ---------- Event Listeners ----------

  function isInspectableAnchor(anchor) {
    if (!anchor) return null;
    const raw = anchor.getAttribute('href');
    if (!raw) return null;
    const t = raw.trim();
    if (!t || t.startsWith('#')) return null;
    if (/^javascript:/i.test(t) || /^data:text\/html/i.test(t)) return t;
    try {
      const u = new URL(t, window.location.href);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
      if (
        u.origin === window.location.origin &&
        u.pathname === window.location.pathname &&
        u.search === window.location.search &&
        u.hash
      ) {
        return null;
      }
      return u.href;
    } catch {
      return null;
    }
  }

  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Escape' && modalOpen) closeModal();
    },
    true
  );

  document.addEventListener(
    'mouseover',
    (e) => {
      const anchor = e.target?.closest?.('a[href]');
      if (!anchor) return;
      const url = isInspectableAnchor(anchor);
      if (!url) return;

      activeAnchor = anchor;
      clearTimeout(hoverTimer);
      hoverTimer = setTimeout(() => {
        if (activeAnchor !== anchor) return;
        const res = getAnalyzedCached(url);
        if (res.level === 'danger' || res.level === 'warn') {
          showHoverBadge(anchor, res);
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
      if (activeAnchor === anchor) {
        clearTimeout(hoverTimer);
        activeAnchor = null;
        removeByClass('lg-badge');
      }
    },
    true
  );

  function handleClick(e) {
    if (e.defaultPrevented) return;
    if (e.type === 'click' && e.button !== 0) return;
    if (e.type === 'auxclick' && e.button !== 1) return;

    const anchor = e.target?.closest?.('a[href]');
    if (!anchor) return;
    const url = isInspectableAnchor(anchor);
    if (!url || bypassTokens.has(url)) return;

    const res = getAnalyzedCached(url);
    if (res.level === 'safe') return;

    const openNewTab =
      e.type === 'auxclick' ||
      e.ctrlKey ||
      e.metaKey ||
      e.shiftKey ||
      anchor.getAttribute('target') === '_blank';

    e.preventDefault();
    e.stopImmediatePropagation();
    showWarningModal(res, openNewTab);
  }

  document.addEventListener('click', handleClick, true);
  document.addEventListener('auxclick', handleClick, true);

  // ClickFix protection (copy event + navigator.clipboard.writeText)
  document.addEventListener(
    'copy',
    (e) => {
      let text = '';
      try { text = e.clipboardData?.getData('text/plain') || ''; } catch {}
      if (!text) text = String(window.getSelection?.() || '');
      if (!text || text.length < 6) return;
      if (!CLICKFIX_PATTERNS.some((re) => re.test(text))) return;

      e.preventDefault();
      e.stopImmediatePropagation();
      try { e.clipboardData?.setData('text/plain', '[LinkGuard 灵盾已拦截恶意剪贴板命令]'); } catch {}
      showClickFixModal(text.trim().slice(0, 200));
    },
    true
  );

  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      const origWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = function patchedWriteText(text) {
        if (typeof text === 'string' && text.length >= 6 && CLICKFIX_PATTERNS.some((re) => re.test(text))) {
          showClickFixModal(text.trim().slice(0, 200));
          return Promise.reject(new DOMException('Blocked by LinkGuard', 'NotAllowedError'));
        }
        return origWriteText(text);
      };
    }
  } catch {
    // Ignore strict non-writable clipboard objects
  }

  // Search Engine Result Badges (Baidu / Bing / Google)
  const SEARCH_HOSTS = new Set(['www.baidu.com', 'cn.bing.com', 'www.bing.com', 'www.google.com']);

  function injectSearchPill(anchor, label, kind) {
    if (!anchor || anchor.dataset.lgPillDone) return;
    anchor.dataset.lgPillDone = '1';
    const pill = document.createElement('span');
    pill.textContent = label;
    pill.style.cssText = `display:inline-flex;align-items:center;margin-left:8px;padding:2px 7px;border-radius:999px;font-size:11px;font-weight:700;color:#fff;background:${
      kind === 'danger' ? '#dc2626' : '#d97706'
    };vertical-align:middle;`;
    anchor.insertAdjacentElement('afterend', pill);
  }

  function scanSearchPage() {
    if (!SEARCH_HOSTS.has(window.location.hostname)) return;
    if (window.location.hostname === 'www.baidu.com') {
      for (const el of document.querySelectorAll('[data-tuiguang], .ec_tuiguang_link')) {
        const card = el.closest('[id], .c-container, div') || el;
        if (!card || card.dataset.lgAdMarked) continue;
        card.dataset.lgAdMarked = '1';
        const a = card.querySelector('h3 a[href], a[href]');
        if (a) injectSearchPill(a, '商业推广 · 谨防假官网/下载器', 'warn');
      }
    }
    for (const a of document.querySelectorAll('h3 a[href], h2 a[href], .t a[href], .b_algo h2 a[href]')) {
      if (a.dataset.lgScanned) continue;
      const url = isInspectableAnchor(a);
      if (!url) continue;
      try {
        if (new URL(url).hostname === window.location.hostname) continue;
      } catch {
        continue;
      }
      a.dataset.lgScanned = '1';
      const res = getAnalyzedCached(url);
      if (res.level === 'danger') injectSearchPill(a, `灵盾高危 (${res.score}分)`, 'danger');
      else if (res.level === 'warn') injectSearchPill(a, `灵盾可疑 (${res.score}分)`, 'warn');
    }
  }

  function initSearchEnhancer() {
    if (!SEARCH_HOSTS.has(window.location.hostname)) return;
    let t = null;
    const trigger = () => {
      clearTimeout(t);
      t = setTimeout(scanSearchPage, 350);
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', trigger, { once: true });
    else trigger();

    const obs = new MutationObserver(trigger);
    const startObs = () => {
      const target = document.body || document.documentElement;
      if (target) obs.observe(target, { childList: true, subtree: true });
    };
    if (document.body) startObs();
    else document.addEventListener('DOMContentLoaded', startObs, { once: true });
  }

  // Menu commands (if supported by UserScript manager)
  if (typeof GM_registerMenuCommand === 'function') {
    GM_registerMenuCommand('LinkGuard：立即同步公开钓鱼库', async () => {
      const r = await syncPublicFeeds(true);
      alert(r.ok ? `同步完成，当前威胁库共 ${r.count} 条域名规则。` : '同步失败，请检查网络连接。');
    });
    GM_registerMenuCommand('LinkGuard：信任当前域名', async () => {
      const dom = window.location.hostname.toLowerCase();
      if (!userWhitelist.includes(dom)) {
        userWhitelist.push(dom);
        await gmSet(STORAGE_KEYS.WHITELIST, userWhitelist);
      }
      pageCache.clear();
      alert(`已将 ${dom} 加入 LinkGuard 白名单。`);
    });
  }

  loadUserState().then(initSearchEnhancer);
})();
