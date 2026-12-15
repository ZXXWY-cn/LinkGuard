/**
 * Threat detection rules, Chinese internet threat signatures, download guard,
 * and ClickFix clipboard inspection helpers.
 */

import { getRegistrableDomain, hostMatchesDomain, parseUrl } from './url-utils.js';

export const TRUSTED_DOMAINS = new Set([
  'gov.cn',
  'edu.cn',
  'qq.com',
  'weixin.qq.com',
  'wechat.com',
  'taobao.com',
  'tmall.com',
  'jd.com',
  'alipay.com',
  '1688.com',
  'pinduoduo.com',
  'meituan.com',
  'douyin.com',
  'bytedance.com',
  'baidu.com',
  'bilibili.com',
  'zhihu.com',
  'weibo.com',
  'xiaohongshu.com',
  '163.com',
  '126.com',
  'sina.com.cn',
  '12306.cn',
  'sf-express.com',
  'icbc.com.cn',
  'ccb.com',
  'abchina.com',
  'boc.cn',
  'cmbchina.com',
  'bankcomm.com',
  'psbc.com',
  'github.com',
  'githubusercontent.com',
  'google.com',
  'microsoft.com',
  'apple.com',
  'cloudflare.com',
  'mozilla.org',
  'wikipedia.org',
  'stackoverflow.com',
  'npmjs.com',
  'pypi.org',
  'openai.com',
  'anthropic.com',
  'aliyun.com',
  'tencent.com',
  'huawei.com',
  'xiaomi.com',
  'feishu.cn',
  'dingtalk.com',
  'wps.cn',
  'csdn.net',
  'juejin.cn',
  'gitee.com',
  'cnblogs.com',
  'douban.com',
  'ctrip.com',
  'ele.me',
  'amap.com',
  'chsi.com.cn',
  'xuexi.cn',
  'deepseek.com',
  'moonshot.cn',
  'qwen.ai',
  'gitlab.com',
  'huggingface.co',
  'docker.com',
  'vercel.com',
  'notion.so',
  'youtube.com',
  'reddit.com',
  'x.com',
  'linkedin.com',
]);

export const BRAND_TARGETS = [
  {
    brand: '支付宝 Alipay',
    keywords: ['alipay', 'zhifubao'],
    officialDomains: ['alipay.com', 'alipayobjects.com', 'antgroup.com'],
  },
  {
    brand: '淘宝 Taobao',
    keywords: ['taobao', 'tmall'],
    officialDomains: ['taobao.com', 'tmall.com', 'alicdn.com', 'alibaba.com'],
  },
  {
    brand: '微信 WeChat',
    keywords: ['wechat', 'weixin'],
    officialDomains: ['weixin.qq.com', 'wechat.com', 'qq.com'],
  },
  {
    brand: '腾讯 QQ',
    keywords: ['tenpay', 'qq-login', 'qqlogin', 'qqmail'],
    officialDomains: ['qq.com', 'tenpay.com'],
  },
  {
    brand: '京东 JD',
    keywords: ['jdpay', 'jingdong', 'jd-verify', 'jd-refund'],
    officialDomains: ['jd.com', 'jdpay.com', '360buyimg.com'],
  },
  {
    brand: '工商银行 ICBC',
    keywords: ['icbc'],
    officialDomains: ['icbc.com.cn'],
  },
  {
    brand: '建设银行 CCB',
    keywords: ['ccb-bank', 'ccbbank', 'ccb-'],
    officialDomains: ['ccb.com'],
  },
  {
    brand: '农业银行 ABC',
    keywords: ['abchina', 'abcbank'],
    officialDomains: ['abchina.com'],
  },
  {
    brand: '中国银行 BOC',
    keywords: ['boc-bank', 'bocchina'],
    officialDomains: ['boc.cn'],
  },
  {
    brand: '招商银行 CMB',
    keywords: ['cmbchina'],
    officialDomains: ['cmbchina.com'],
  },
  {
    brand: '铁路 12306',
    keywords: ['12306'],
    officialDomains: ['12306.cn'],
  },
  {
    brand: '顺丰速运 SF Express',
    keywords: ['sf-express', 'sfexpress', 'shunfeng'],
    officialDomains: ['sf-express.com'],
  },
  {
    brand: '中国邮政 China Post',
    keywords: ['chinapost', 'ems-cn', 'youzheng'],
    officialDomains: ['chinapost.com.cn', 'ems.com.cn'],
  },
  {
    brand: '国家政务/税务/社保',
    keywords: ['chinatax', 'mohrss', 'gjzwfw', 'shebao', 'gongjijin'],
    officialDomains: ['gov.cn', 'chinatax.gov.cn', 'gjzwfw.gov.cn'],
  },
  {
    brand: 'Steam',
    keywords: ['steamcommunit', 'steampowered', 'steamlogin', 'steamgift'],
    officialDomains: ['steampowered.com', 'steamcommunity.com', 'valvesoftware.com'],
  },
  {
    brand: 'Apple',
    keywords: ['icloud', 'appleid', 'apple-support'],
    officialDomains: ['apple.com', 'icloud.com'],
  },
  {
    brand: 'Microsoft',
    keywords: ['microsoft', 'office365', 'onedrive', 'sharepoint'],
    officialDomains: ['microsoft.com', 'live.com', 'office.com', 'sharepoint.com'],
  },
  {
    brand: 'PayPal',
    keywords: ['paypal', 'pypal'],
    officialDomains: ['paypal.com'],
  },
  {
    brand: '抖音 Douyin',
    keywords: ['douyin'],
    officialDomains: ['douyin.com', 'bytedance.com'],
  },
  {
    brand: '拼多多 Pinduoduo',
    keywords: ['pinduoduo', 'yangkeduo'],
    officialDomains: ['pinduoduo.com', 'yangkeduo.com'],
  },
  {
    brand: '美团 Meituan',
    keywords: ['meituan', 'dianping'],
    officialDomains: ['meituan.com', 'dianping.com'],
  },
];

export const SHORTENER_DOMAINS = new Set([
  't.cn',
  'url.cn',
  'dwz.cn',
  'b23.tv',
  'mrw.so',
  'suo.im',
  'bit.ly',
  'tinyurl.com',
  't.co',
  'is.gd',
  'reurl.cc',
  'u.nu',
  'cutt.ly',
  'v.gd',
  'rb.gy',
  'shorturl.at',
  '3.cn',
]);

export const RISKY_TLDS = new Set([
  '.xyz',
  '.top',
  '.cc',
  '.icu',
  '.vip',
  '.buzz',
  '.click',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.gq',
  '.pw',
  '.work',
  '.cfd',
  '.sbs',
  '.loan',
  '.zip',
  '.mov',
  '.xin',
  '.kim',
]);

export const DANGEROUS_FILE_EXTENSIONS = new Set([
  '.exe',
  '.msi',
  '.bat',
  '.cmd',
  '.scr',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.wsf',
  '.ps1',
  '.hta',
  '.lnk',
  '.apk',
  '.dmg',
  '.pkg',
  '.iso',
  '.jar',
]);

export const SAFE_DOC_OR_MEDIA_EXTENSIONS = new Set([
  '.pdf',
  '.doc',
  '.docx',
  '.xls',
  '.xlsx',
  '.ppt',
  '.pptx',
  '.txt',
  '.jpg',
  '.jpeg',
  '.png',
  '.gif',
  '.mp4',
  '.mp3',
  '.zip',
  '.rar',
]);

export const FAKE_DOWNLOADER_PATTERNS = [
  /高速下载器?/i,
  /安全下载器?/i,
  /极速下载器?/i,
  /官方下载器/i,
  /普通下载.*高速/i,
  /downloader/i,
  /_setup_\d{4,}\.exe/i,
  /@\d+\.exe/i,
  /softdown/i,
  /xiazai.*_setup/i,
  /setup_down.*\.exe/i,
];

export const BIG_SOFTWARE_KEYWORDS = [
  'photoshop',
  'premiere',
  'autocad',
  'office',
  'wechat',
  'weixin',
  'steam',
  'chrome',
  'wps',
  'winrar',
  'illustrator',
  'matlab',
  'vscode',
];

export const SCAM_PATH_KEYWORDS = [
  /\blogin\b/i,
  /\bsignin\b/i,
  /\bverify\b/i,
  /\bsecure\b/i,
  /\baccount\b/i,
  /\bupdate\b/i,
  /\bwallet\b/i,
  /\brefund\b/i,
  /\bsubsidy\b/i,
  /\bbonus\b/i,
  /denglu/i,
  /lingqu/i,
  /butie/i,
  /yanzheng/i,
  /kuaidi/i,
  /jiaowu/i,
  /chaxun/i,
  /fapiao/i,
  /tuikuan/i,
  /hongbao/i,
  /fuli/i,
  /gongjijin/i,
  /shebao/i,
  /shuishou/i,
];

export const CLICKFIX_COMMAND_PATTERNS = [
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

/**
 * Helper to check if a hostname is trusted (in default TRUSTED_DOMAINS or user whitelist).
 */
export function isHostTrusted(hostname, userWhitelist = []) {
  if (!hostname) return false;
  const regDomain = getRegistrableDomain(hostname);
  if (TRUSTED_DOMAINS.has(hostname) || TRUSTED_DOMAINS.has(regDomain)) {
    return true;
  }
  for (const item of userWhitelist) {
    if (!item) continue;
    if (hostMatchesDomain(hostname, item)) return true;
  }
  return false;
}

/**
 * Evaluate download risk for chrome.downloads.onCreated or unit testing.
 */
export function evaluateDownloadRisk(
  { url = '', filename = '', fileSize = -1, referrer = '' } = {},
  whitelistSet = new Set()
) {
  const reasons = [];
  let score = 0;

  const parsed = parseUrl(url);
  const hostname = parsed ? parsed.hostname : '';
  const refParsed = parseUrl(referrer);
  const refHost = refParsed ? refParsed.hostname : '';

  const whitelistArr = Array.from(whitelistSet || []);
  const trustedSource =
    (hostname && isHostTrusted(hostname, whitelistArr)) ||
    (!hostname && refHost && isHostTrusted(refHost, whitelistArr));

  let decodedName = filename || (parsed ? parsed.pathname.split('/').pop() || '' : '');
  try {
    decodedName = decodeURIComponent(decodedName);
  } catch {
    // Keep original if malformed percent-encoding
  }
  const lowerName = decodedName.toLowerCase();
  const lowerUrl = String(url).toLowerCase();

  let ext = '';
  const dotIdx = lowerName.lastIndexOf('.');
  if (dotIdx !== -1) {
    ext = lowerName.slice(dotIdx);
  }

  // 1. Double extension check (e.g. 2026年终奖明细.pdf.exe)
  const doubleExtMatch = /\.([a-z0-9]{2,5})\.(exe|scr|bat|cmd|ps1|vbs|js|hta|lnk|msi|apk)$/i.exec(
    lowerName
  );
  if (doubleExtMatch && SAFE_DOC_OR_MEDIA_EXTENSIONS.has(`.${doubleExtMatch[1]}`)) {
    score += 85;
    reasons.push({
      code: 'DOUBLE_EXTENSION_DOWNLOAD',
      severity: 'danger',
      title: '双扩展名伪装木马文件',
      detail: `文件名 "${decodedName}" 伪装成 .${doubleExtMatch[1]} 文档，实际为可执行程序 .${doubleExtMatch[2]}。`,
    });
  }

  // 2. Fake Chinese high-speed downloader pattern
  const matchedDownloader = FAKE_DOWNLOADER_PATTERNS.some(
    (re) => re.test(decodedName) || re.test(lowerUrl)
  );
  if (matchedDownloader && (!trustedSource || ext === '.exe' || ext === '.msi')) {
    score += 75;
    reasons.push({
      code: 'FAKE_DOWNLOADER',
      severity: 'danger',
      title: '疑似套壳“高速下载器”/捆绑木马',
      detail: `下载文件或链接命中常见山寨下载器特征（"${decodedName || url}"），极易捆绑流氓软件或木马。`,
    });
  }

  // 3. Tiny executable pretending to be large software (< 2 MB)
  const isExeLike = ext === '.exe' || ext === '.msi' || ext === '.dmg';
  const mentionsBigSoft = BIG_SOFTWARE_KEYWORDS.some((kw) => lowerName.includes(kw));
  if (isExeLike && mentionsBigSoft && typeof fileSize === 'number' && fileSize > 0 && fileSize < 2 * 1024 * 1024) {
    score += 75;
    reasons.push({
      code: 'TINY_INSTALLER_ANOMALY',
      severity: 'danger',
      title: '安装包体积异常过小',
      detail: `宣称为大型软件的安装包仅 ${Math.round(fileSize / 1024)} KB，高度符合盗版/木马引导器特征。`,
    });
  }

  // 4. Dangerous executable from untrusted source
  if (DANGEROUS_FILE_EXTENSIONS.has(ext) && !trustedSource) {
    score += 45;
    reasons.push({
      code: 'UNTRUSTED_EXECUTABLE',
      severity: 'warn',
      title: '来自非受信任站点的可执行文件',
      detail: `正在从陌生站点 (${hostname || refHost || '未知来源'}) 下载高危格式 ${ext}，请确认文件来源可信。`,
    });
  }

  score = Math.min(100, score);
  const level = score >= 70 ? 'danger' : score >= 35 ? 'warn' : 'safe';

  return {
    url,
    filename: decodedName,
    fileSize,
    domain: hostname,
    score,
    level,
    reasons,
  };
}

/**
 * Evaluate clipboard text for ClickFix / fake-CAPTCHA command injection trojans.
 */
export function evaluateClipboardText(text) {
  if (typeof text !== 'string' || !text.trim()) {
    return { isMalicious: false, matchedPatterns: [], snippet: '' };
  }

  const matchedPatterns = [];
  for (const re of CLICKFIX_COMMAND_PATTERNS) {
    if (re.test(text)) {
      matchedPatterns.push(re.source);
    }
  }

  return {
    isMalicious: matchedPatterns.length > 0,
    matchedPatterns,
    snippet: text.trim().slice(0, 180),
  };
}
