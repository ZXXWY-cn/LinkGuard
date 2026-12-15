/**
 * Core LinkGuard URL Threat Analyzer.
 * Combines local lists, Chinese internet threat heuristics, and optional cloud signals.
 */

import {
  BRAND_TARGETS,
  DANGEROUS_FILE_EXTENSIONS,
  FAKE_DOWNLOADER_PATTERNS,
  RISKY_TLDS,
  SAFE_DOC_OR_MEDIA_EXTENSIONS,
  SCAM_PATH_KEYWORDS,
  SHORTENER_DOMAINS,
  isHostTrusted,
} from './rules.js';
import {
  getRegistrableDomain,
  hasPunycode,
  hostMatchesDomain,
  isIpAddress,
  isPrivateOrLocalHost,
  normalizeLookalike,
  parseUrl,
} from './url-utils.js';

const REDIRECT_PARAM_NAMES = new Set([
  'redirect',
  'redirect_url',
  'redirect_uri',
  'url',
  'target',
  'goto',
  'next',
  'dest',
  'destination',
  'jump',
  'link',
  'to',
]);

/**
 * Extract an embedded external http(s) target URL from query parameters
 * without relying on global URLSearchParams (compatible with macOS jsc).
 */
function extractEmbeddedRedirectUrl(search) {
  if (!search || search.length < 4) return null;
  const raw = search.startsWith('?') ? search.slice(1) : search;
  const pairs = raw.split('&');
  for (const pair of pairs) {
    if (!pair) continue;
    const eqIdx = pair.indexOf('=');
    if (eqIdx === -1) continue;
    const key = pair.slice(0, eqIdx).trim().toLowerCase();
    if (!REDIRECT_PARAM_NAMES.has(key)) continue;

    let val = pair.slice(eqIdx + 1).replace(/\+/g, ' ');
    try {
      val = decodeURIComponent(val).trim();
    } catch {
      val = val.trim();
    }
    if (/^https?:\/\//i.test(val)) {
      const p = parseUrl(val);
      if (p && p.hostname) return p.href;
    }
  }
  return null;
}

/**
 * Analyze a URL and return structured risk assessment.
 *
 * @param {string} rawUrl
 * @param {object} context
 * @param {string[]} [context.whitelist]
 * @param {string[]} [context.customBlacklist]
 * @param {Set<string>} [context.blocklistDomains]
 * @param {string[]} [context.blocklistPatterns]
 * @param {object} [context.cloudSignals] - Optional { gsb, vt, urlhaus }
 * @param {boolean} [context.shortExpanded] - True if already expanded from a shortener
 */
export function analyzeUrl(rawUrl, context = {}) {
  const checkedAt = Date.now();
  const whitelist = context.whitelist || [];
  const customBlacklist = context.customBlacklist || [];
  const blocklistDomains = context.blocklistDomains || new Set();
  const blocklistPatterns = context.blocklistPatterns || [];
  const cloudSignals = context.cloudSignals || null;

  const parsed = parseUrl(rawUrl);
  if (!parsed) {
    return {
      url: rawUrl,
      finalUrl: rawUrl,
      domain: '',
      rootDomain: '',
      score: 0,
      level: 'safe',
      reasons: [],
      isShortLink: false,
      source: 'invalid',
      checkedAt,
    };
  }

  // Handle non-HTTP schemes
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    if (
      parsed.protocol === 'javascript:' ||
      (parsed.protocol === 'data:' && /^text\/html/i.test(parsed.pathname))
    ) {
      return {
        url: parsed.href,
        finalUrl: parsed.href,
        domain: '',
        rootDomain: '',
        score: 90,
        level: 'danger',
        reasons: [
          {
            code: 'DANGEROUS_SCHEME',
            severity: 'danger',
            title: '高危脚本伪协议链接',
            detail: `检测到 ${parsed.protocol} 协议链接，可能用于执行恶意脚本或 XSS 窃密。`,
          },
        ],
        isShortLink: false,
        source: 'heuristic',
        checkedAt,
      };
    }

    return {
      url: parsed.href,
      finalUrl: parsed.href,
      domain: parsed.hostname || '',
      rootDomain: '',
      score: 0,
      level: 'safe',
      reasons: [],
      isShortLink: false,
      source: 'scheme-exempt',
      checkedAt,
    };
  }

  const hostname = parsed.hostname;
  const rootDomain = getRegistrableDomain(hostname);

  // Exempt localhost / private LAN addresses
  if (isPrivateOrLocalHost(hostname)) {
    return {
      url: parsed.href,
      finalUrl: parsed.href,
      domain: hostname,
      rootDomain,
      score: 0,
      level: 'safe',
      reasons: [],
      isShortLink: false,
      source: 'local-network',
      checkedAt,
    };
  }

  // 1. User custom blacklist takes highest precedence
  for (const blocked of customBlacklist) {
    if (blocked && hostMatchesDomain(hostname, blocked)) {
      return {
        url: parsed.href,
        finalUrl: parsed.href,
        domain: hostname,
        rootDomain,
        score: 100,
        level: 'danger',
        reasons: [
          {
            code: 'CUSTOM_BLACKLIST',
            severity: 'danger',
            title: '命中个人黑名单',
            detail: `域名 ${hostname} 已被您手动加入拦截黑名单。`,
          },
        ],
        isShortLink: false,
        source: 'custom-blacklist',
        checkedAt,
      };
    }
  }

  // Decode pathname safely for file extension / Chinese keyword inspection
  let decodedPath = parsed.pathname;
  try {
    decodedPath = decodeURIComponent(parsed.pathname);
  } catch {
    // keep raw
  }
  let decodedFull = parsed.href;
  try {
    decodedFull = decodeURIComponent(parsed.href);
  } catch {
    // keep raw
  }

  const hasCredentialSpoof = Boolean(parsed.username || parsed.password);
  const doubleExtMatch = /\.([a-z0-9]{2,5})\.(exe|scr|bat|cmd|ps1|vbs|js|hta|lnk|msi|apk)$/i.exec(
    decodedPath
  );
  const hasDoubleExt =
    Boolean(doubleExtMatch) && SAFE_DOC_OR_MEDIA_EXTENSIONS.has(`.${doubleExtMatch[1].toLowerCase()}`);

  // 2. Open-redirect penetration check (even on trusted domains like github.com/out?url=...)
  let embeddedRedirectThreat = null;
  if ((context._redirectDepth || 0) < 1 && parsed.search) {
    const embeddedUrl = extractEmbeddedRedirectUrl(parsed.search);
    if (embeddedUrl) {
      const embeddedParsed = parseUrl(embeddedUrl);
      if (embeddedParsed && embeddedParsed.hostname && embeddedParsed.hostname !== hostname) {
        const embeddedRes = analyzeUrl(embeddedUrl, {
          ...context,
          _redirectDepth: 1,
        });
        if (embeddedRes.level === 'warn' || embeddedRes.level === 'danger') {
          embeddedRedirectThreat = { embeddedUrl, embeddedRes };
        }
      }
    }
  }

  // 3. Trusted domains / user whitelist (unless @ spoof, double-ext trojan, or malicious open redirect)
  const trusted = isHostTrusted(hostname, whitelist);
  if (trusted && !hasCredentialSpoof && !hasDoubleExt && !embeddedRedirectThreat) {
    return {
      url: parsed.href,
      finalUrl: parsed.href,
      domain: hostname,
      rootDomain,
      score: 0,
      level: 'safe',
      reasons: [],
      isShortLink: false,
      source: 'whitelist',
      checkedAt,
    };
  }

  const reasons = [];
  let score = 0;
  let source = 'heuristic';

  // 3. Built-in / synced threat blocklist check
  let hitBlocklist = blocklistDomains.has(hostname) || blocklistDomains.has(rootDomain);
  if (!hitBlocklist && blocklistDomains.size > 0) {
    // Check parent subdomains if multi-level
    const parts = hostname.split('.');
    for (let i = 1; i < parts.length - 1; i += 1) {
      const sub = parts.slice(i).join('.');
      if (blocklistDomains.has(sub)) {
        hitBlocklist = true;
        break;
      }
    }
  }

  if (hitBlocklist) {
    score += 95;
    source = 'blocklist';
    reasons.push({
      code: 'BLOCKLIST_DOMAIN',
      severity: 'danger',
      title: '命中恶意网址黑名单',
      detail: `域名 ${hostname} 已被安全威胁库标记为恶意/钓鱼或木马分发站点。`,
    });
  } else {
    for (const pat of blocklistPatterns) {
      if (pat && decodedFull.toLowerCase().includes(pat.toLowerCase())) {
        score += 95;
        source = 'blocklist';
        reasons.push({
          code: 'BLOCKLIST_PATTERN',
          severity: 'danger',
          title: '命中高危链接特征库',
          detail: `链接路径匹配恶意分发规则（${pat}）。`,
        });
        break;
      }
    }
  }

  // 4. Heuristic rules
  // 4a. @ credential spoofing (e.g. https://taobao.com@evil.top/pay)
  if (hasCredentialSpoof) {
    score += 85;
    reasons.push({
      code: 'CREDENTIAL_SPOOF',
      severity: 'danger',
      title: 'URL “@” 障眼法欺骗',
      detail: `链接在 “@” 前伪装了 "${parsed.username}"，实际将跳转到完全不同的服务器 ${hostname}。`,
    });
  }

  // 4b. Public IP address URL
  const isIp = isIpAddress(hostname);
  if (isIp) {
    score += 55;
    reasons.push({
      code: 'RAW_IP_HOST',
      severity: 'warn',
      title: '使用纯 IP 地址直连',
      detail: `目标直接使用公网 IP（${hostname}）而非正规域名，常见于临时木马服务器或钓鱼站点。`,
    });
  }

  // 4c. Punycode IDN homograph check
  const punycode = hasPunycode(hostname);
  if (punycode) {
    score += 45;
    reasons.push({
      code: 'PUNYCODE_HOMOGRAPH',
      severity: 'warn',
      title: '国际化编码域名（Punycode）',
      detail: `域名 ${hostname} 包含 "xn--" 编码，攻击者常借此利用形似字母仿冒知名网站。`,
    });
  }

  // 4d. Risky TLD check
  const lastDot = hostname.lastIndexOf('.');
  const tld = lastDot !== -1 ? hostname.slice(lastDot) : '';
  const isRiskyTld = RISKY_TLDS.has(tld);
  if (isRiskyTld) {
    score += 25;
    reasons.push({
      code: 'RISKY_TLD',
      severity: 'warn',
      title: `高风险滥用后缀 (${tld})`,
      detail: `域名后缀 ${tld} 因注册成本极低，在中文钓鱼、假软件站及诈骗活动中被高频滥用。`,
    });
  }

  // 4e. Brand impersonation / lookalike check
  const normalizedHost = normalizeLookalike(hostname);
  const normalizedHostNoPuny = normalizedHost.replace(/xn--/g, '');
  let matchedBrand = null;
  for (const target of BRAND_TARGETS) {
    const isOfficial = target.officialDomains.some((od) => hostMatchesDomain(hostname, od));
    if (isOfficial) continue;

    const hitKeyword = target.keywords.some((kw) => {
      const normKw = normalizeLookalike(kw);
      return (
        hostname.includes(kw) ||
        normalizedHost.includes(normKw) ||
        normalizedHostNoPuny.includes(normKw)
      );
    });
    if (hitKeyword) {
      matchedBrand = target.brand;
      break;
    }
  }

  if (matchedBrand) {
    score += 65;
    if (punycode) score += 15;
    reasons.push({
      code: 'BRAND_IMPERSONATION',
      severity: 'danger',
      title: `疑似仿冒知名品牌：${matchedBrand}`,
      detail: `域名 ${hostname} 包含 "${matchedBrand}" 相关特征，但并非其官方备案域名，极可能为钓鱼站点。`,
    });
  } else if (punycode && isRiskyTld) {
    score += 20;
  }

  // 4f. Double extension trojan in URL path
  if (hasDoubleExt) {
    score += 80;
    reasons.push({
      code: 'DOUBLE_EXTENSION',
      severity: 'danger',
      title: '双扩展名伪装木马链接',
      detail: `链接文件以 ".${doubleExtMatch[1]}.${doubleExtMatch[2]}" 结尾，试图伪装成普通文档诱导运行木马。`,
    });
  }

  // 4g. Fake Chinese high-speed downloader URL pattern
  const hitFakeDownloader = FAKE_DOWNLOADER_PATTERNS.some(
    (re) => re.test(decodedFull) || re.test(decodedPath)
  );
  if (hitFakeDownloader) {
    score += 70;
    reasons.push({
      code: 'FAKE_DOWNLOADER_URL',
      severity: 'danger',
      title: '疑似“高速下载器”/山寨捆绑下载链接',
      detail: '链接特征符合中文互联网常见的流氓套壳下载器模式，可能静默安装木马或捆绑软件。',
    });
  }

  // 4h. Direct executable file link on untrusted host
  const pathLastSegment = decodedPath.split('/').pop() || '';
  const extDot = pathLastSegment.lastIndexOf('.');
  const fileExt = extDot !== -1 ? pathLastSegment.slice(extDot).toLowerCase() : '';
  if (!hasDoubleExt && DANGEROUS_FILE_EXTENSIONS.has(fileExt)) {
    score += 55;
    reasons.push({
      code: 'DIRECT_EXECUTABLE_LINK',
      severity: 'warn',
      title: `直接指向高危可执行文件 (${fileExt})`,
      detail: `点击将直接下载或触发 ${fileExt} 程序，非官方站点来源极易携带木马病毒。`,
    });
  }

  // 4i. Scam / phishing lure keywords in path/query/subdomain
  const pathAndQuery = `${hostname.replace(`.${rootDomain}`, '')}${decodedPath}${parsed.search}`;
  const matchedScamKeywords = SCAM_PATH_KEYWORDS.filter((re) => re.test(pathAndQuery));
  if (matchedScamKeywords.length > 0) {
    let lureBoost = 25;
    if (isRiskyTld || isIp || parsed.protocol === 'http:') {
      lureBoost += 20;
    }
    score += lureBoost;
    reasons.push({
      code: 'SCAM_LURE_KEYWORDS',
      severity: lureBoost >= 40 ? 'danger' : 'warn',
      title: '包含钓鱼/诈骗高频诱导关键词',
      detail: '链接路径或参数中包含登录校验、退款补贴、快递查询、账户异常等常见诈骗诱导词。',
    });
  }

  // 4j. Unencrypted HTTP on sensitive or suspicious URL
  if (parsed.protocol === 'http:' && (matchedScamKeywords.length > 0 || isIp || fileExt)) {
    score += 20;
    reasons.push({
      code: 'INSECURE_HTTP',
      severity: 'warn',
      title: '明文 HTTP 非加密连接',
      detail: '敏感操作或文件下载页面未使用 HTTPS 加密，存在中间人劫持与篡改风险。',
    });
  }

  // 4k. Excessive subdomain depth
  const dotCount = (hostname.match(/\./g) || []).length;
  if (!isIp && dotCount >= 4) {
    score += 20;
    reasons.push({
      code: 'EXCESSIVE_SUBDOMAINS',
      severity: 'warn',
      title: '多级异常子域名混淆',
      detail: `域名包含 ${dotCount + 1} 段层级（${hostname}），常用于将真实主域名隐藏在长串伪装前缀后。`,
    });
  }

  // 4l. Non-standard port on public host
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    score += 20;
    reasons.push({
      code: 'NON_STANDARD_PORT',
      severity: 'warn',
      title: `使用非常规端口 (:${parsed.port})`,
      detail: `正规公开网站极少使用 :${parsed.port} 端口提供访问，需防范临时搭建的恶意服务。`,
    });
  }

  // 4m. Very long / heavily encoded URL obfuscation
  const pctCount = (parsed.href.match(/%[0-9a-fA-F]{2}/g) || []).length;
  if (parsed.href.length > 220 && pctCount >= 12) {
    score += 15;
    reasons.push({
      code: 'URL_OBFUSCATION',
      severity: 'warn',
      title: '超长编码混淆链接',
      detail: '链接异常冗长且包含大量编码字符，可能用于隐藏真实跳转目标或规避检测。',
    });
  }

  // 4n. Short-link domain check (if not yet expanded)
  const isShortLink = SHORTENER_DOMAINS.has(hostname) || SHORTENER_DOMAINS.has(rootDomain);
  if (isShortLink && !context.shortExpanded) {
    score += 35;
    reasons.push({
      code: 'UNRESOLVED_SHORTLINK',
      severity: 'warn',
      title: '短链接目标未知',
      detail: `该链接使用短链服务（${hostname}）隐藏真实落地点。可在设置中配置短链还原服务以自动透视最终网址。`,
    });
  }

  // 5. Merge embedded open-redirect threat if present
  if (embeddedRedirectThreat) {
    const { embeddedUrl, embeddedRes } = embeddedRedirectThreat;
    score = Math.max(score, embeddedRes.score);
    source = embeddedRes.source || 'open-redirect';
    const topEmbeddedReason = embeddedRes.reasons?.[0];
    reasons.unshift({
      code: 'OPEN_REDIRECT_TO_THREAT',
      severity: embeddedRes.level,
      title: '检测到跳转参数指向高危目标',
      detail: topEmbeddedReason
        ? `外层链接包含跳转参数，实际指向高危地址（${embeddedUrl}）：${topEmbeddedReason.title}`
        : `外层链接包含跳转参数，实际指向高危地址：${embeddedUrl}`,
    });
  }

  // 6. Merge optional cloud threat intelligence signals
  if (cloudSignals) {
    if (cloudSignals.gsb?.malicious) {
      score = Math.max(score, 95);
      source = 'cloud-gsb';
      reasons.unshift({
        code: 'CLOUD_GSB_MATCH',
        severity: 'danger',
        title: 'Google Safe Browsing 拦截威胁',
        detail: `威胁类型：${cloudSignals.gsb.threatType || 'MALWARE / SOCIAL_ENGINEERING'}`,
      });
    }
    if (cloudSignals.urlhaus?.malicious) {
      score = Math.max(score, 95);
      source = 'cloud-urlhaus';
      reasons.unshift({
        code: 'CLOUD_URLHAUS_MATCH',
        severity: 'danger',
        title: 'URLHaus 木马情报库命中',
        detail: `该网址被登记为活跃木马/恶意载荷分发源（${cloudSignals.urlhaus.threat || 'malware_download'}）。`,
      });
    }
    if (cloudSignals.vt?.malicious) {
      score = Math.max(score, 95);
      source = 'cloud-vt';
      reasons.unshift({
        code: 'CLOUD_VT_MALICIOUS',
        severity: 'danger',
        title: `VirusTotal 多引擎报毒 (${cloudSignals.vt.positives} 个引擎)`,
        detail: `VirusTotal 缓存检测显示有 ${cloudSignals.vt.positives} 家安全引擎将其判定为恶意。`,
      });
    } else if (cloudSignals.vt?.suspicious) {
      score = Math.max(score, 55);
      source = 'cloud-vt';
      reasons.unshift({
        code: 'CLOUD_VT_SUSPICIOUS',
        severity: 'warn',
        title: `VirusTotal 提示可疑 (${cloudSignals.vt.suspiciousCount} 个引擎)`,
        detail: 'VirusTotal 部分引擎将其标记为可疑链接，建议谨慎访问。',
      });
    }
  }

  score = Math.min(100, score);
  const level = score >= 70 ? 'danger' : score >= 35 ? 'warn' : 'safe';

  return {
    url: parsed.href,
    finalUrl: parsed.href,
    domain: hostname,
    rootDomain,
    score,
    level,
    reasons,
    isShortLink,
    source,
    checkedAt,
  };
}
