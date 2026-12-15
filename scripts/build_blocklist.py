#!/usr/bin/env python3
"""
Build compact threat blocklist JSON for LinkGuard from open-source threat feeds
(URLHaus, OpenPhish, and optional Chinese malicious domain feeds).
Uses Python stdlib only.
"""

from datetime import datetime, timezone
import json
import os
import re
import ssl
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_PATH = os.path.join(ROOT, "extension", "src", "data", "blocklist.json")

MAX_DOMAINS = 12000
PER_FEED_CAP = 5000

DEMO_TEST_DOMAINS = [
    "malware-test.linkguard.invalid",
    "phish-demo.linkguard.invalid",
    "trojan-dl.linkguard.invalid",
    "fake-alipay-refund.linkguard.invalid",
]

SAFE_ALLOWLIST = {
    "github.com",
    "githubusercontent.com",
    "google.com",
    "baidu.com",
    "qq.com",
    "taobao.com",
    "tmall.com",
    "jd.com",
    "alipay.com",
    "bilibili.com",
    "zhihu.com",
    "weibo.com",
    "microsoft.com",
    "apple.com",
    "gov.cn",
    "edu.cn",
    "aliyun.com",
    "tencent.com",
    "huawei.com",
    "cloudflare.com",
}

DEFAULT_URL_PATTERNS = [
    "高速下载器_setup_",
    "官方极速下载器.exe",
    "安全下载组件_",
]

FEED_URLS = [
    ("openphish", "https://openphish.com/feed.txt"),
    (
        "cn-malicious",
        "https://raw.githubusercontent.com/zzhihao2017/CN-Malicious-website-list/master/%E6%A0%B8%E5%BF%83%E5%88%97%E8%A1%A8%E5%90%88%E9%9B%86.txt",
    ),
    (
        "phishing-db",
        "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
    ),
]

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+$")


def _ssl_context() -> ssl.SSLContext:
    cafile = "/etc/ssl/cert.pem"
    if os.path.isfile(cafile):
        return ssl.create_default_context(cafile=cafile)
    return ssl.create_default_context()


def fetch_lines(url: str, timeout: int = 15) -> list[str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "LinkGuard-Blocklist-Builder/1.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
    return raw.splitlines()


def _is_safe_allowlisted(domain: str) -> bool:
    for safe in SAFE_ALLOWLIST:
        if domain == safe or domain.endswith("." + safe):
            return True
    return False


def extract_domain(line: str) -> str | None:
    s = line.strip().lower().strip("\"',")
    if not s or s.startswith("#") or s.startswith("!") or s.startswith("//"):
        return None
    if " #" in s:
        s = s.split(" #", 1)[0].strip()

    hosts_match = re.match(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1)\s+([^\s]+)$", s)
    if hosts_match:
        s = hosts_match.group(1)
    elif s.startswith("||"):
        s = s[2:].split("^", 1)[0].split("/", 1)[0]
    elif "://" in s:
        try:
            parsed = urllib.parse.urlparse(s)
            s = (parsed.hostname or "").lower()
        except ValueError:
            return None
    else:
        s = s.split("/", 1)[0]

    if ":" in s:
        s = s.split(":", 1)[0]
    s = s.strip(".")
    if DOMAIN_RE.match(s) and not _is_safe_allowlisted(s):
        return s
    return None


def main() -> None:
    domains: set[str] = set(DEMO_TEST_DOMAINS)

    for name, url in FEED_URLS:
        try:
            lines = fetch_lines(url)
            added = 0
            for line in lines:
                dom = extract_domain(line)
                if dom and dom not in domains:
                    domains.add(dom)
                    added += 1
                    if added >= PER_FEED_CAP or len(domains) >= MAX_DOMAINS:
                        break
            print(f"[{name}] extracted {added} domains")
        except Exception as exc:
            print(f"[{name}] skipped due to error: {exc}")

        if len(domains) >= MAX_DOMAINS:
            break

    sorted_domains = sorted(domains)[:MAX_DOMAINS]
    payload = {
        "version": datetime.now(timezone.utc).strftime("%Y.%m.%d"),
        "updatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "domains": sorted_domains,
        "urlPatterns": DEFAULT_URL_PATTERNS,
    }

    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, separators=(",", ":"))

    print(f"Wrote {len(sorted_domains)} domains to {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
