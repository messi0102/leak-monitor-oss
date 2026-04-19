#!/usr/bin/env python3
"""
Dark web / breach monitor via RSS feeds and public breach databases.

  1. The Hacker News RSS feed（via Tor，可访问）
  2. SearXNG breach news search（含 HIBP 相关查询，替代被 Tor 封锁的 HIBP RSS）

No API key required. Monitors for new breach events matching China/Chongqing keywords.
"""
import hashlib
import html
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

import requests
import yaml

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH = "/app/config/config.yaml"
STATE_FILE = "/app/data/darkweb_seen.json"

# HIBP 屏蔽 Tor 出口节点（403），改用 SearXNG 搜索替代
# THN 经 Tor 可正常访问
FEEDS = {
    "thn": "https://thehackernews.com/feeds/posts/default",
}

TOR_PROXY = {
    "http":  "socks5h://leak-tor:9050",
    "https": "socks5h://leak-tor:9050",
}

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "application/rss+xml, application/xml, text/xml, */*",
}


def ts():
    return datetime.now().strftime("%H:%M:%S")


def load_config():
    with open(CFG_PATH) as f:
        return yaml.safe_load(f)


def load_seen() -> set:
    try:
        with open(STATE_FILE) as f:
            return set(json.load(f))
    except Exception:
        return set()


def save_seen(seen: set):
    with open(STATE_FILE, "w") as f:
        json.dump(list(seen)[-5000:], f)


def strip_html(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    return text.strip()


def parse_rss(xml_text: str) -> list[dict]:
    """Parse RSS XML and return list of items."""
    items = []
    try:
        root = ET.fromstring(xml_text)
        for item in root.iter("item"):
            entry = {}
            for child in item:
                tag = child.tag.split("}")[-1]  # strip namespace
                entry[tag] = child.text or ""
            items.append(entry)
    except Exception as e:
        print(f"[{ts()}] RSS parse error: {e}")
    return items


def fetch_feed(url: str) -> list[dict]:
    for proxies, label in [(None, "direct"), (TOR_PROXY, "tor")]:
        try:
            r = requests.get(url, headers=HEADERS, proxies=proxies, timeout=30)
            if r.status_code == 200:
                return parse_rss(r.text)
            print(f"[{ts()}] Feed error {r.status_code} ({label}): {url}")
        except Exception as e:
            print(f"[{ts()}] Feed fetch error ({label}): {e}")
    return []


# Leak-related terms used for stricter SearXNG result filtering
_LEAK_TERMS = {"breach", "leak", "hacked", "exposed", "dump", "stolen", "compromised",
               "数据泄露", "数据库", "泄露", "黑客", "被盗", "入侵", "ransomware", "extortion"}

# Broad geographic terms that need leak context in SearXNG to avoid false positives
_BROAD_TERMS = {"china", "chinese", "chongqing", "prc", "sichuan"}


def match_item(title: str, desc: str, link: str, cfg: dict, require_leak_context: bool = False) -> tuple[bool, str]:
    """Check if an RSS item matches our monitoring criteria.
    Only core keywords (domains + keywords) trigger a match.
    When require_leak_context=True (for SearXNG), broad geographic terms
    must co-occur with leak-related terms to reduce false positives.
    """
    keywords = cfg.get("darkweb", {}).get("keywords", [])
    domains = cfg.get("darkweb", {}).get("domains", [])

    text = f"{title} {desc} {link}".lower()

    # Match 1: domain mentions
    if domains:
        for d in domains:
            if d.lower() in text:
                return True, f"domain: {d}"

    # Match 2: core keywords
    for kw in keywords:
        kw_lower = kw.lower()
        if kw_lower not in text:
            continue
        # For SearXNG: broad geographic terms need leak context
        if require_leak_context and kw_lower in _BROAD_TERMS:
            if not any(t in text for t in _LEAK_TERMS):
                continue
        return True, f"keyword: {kw}"

    return False, ""


def send_breach_alert(source: str, title: str, desc: str, link: str, reason: str, pub_date: str = ""):
    subject = f"[暗网情报] {source}: {title[:50]}"
    date_line = f"日期: {pub_date}\n" if pub_date else ""
    body = (
        f"来源: {source}\n"
        f"标题: {title}\n"
        + date_line
        + f"原因: {reason}\n"
        f"链接: {link}\n\n"
        f"{desc[:300]}"
    )
    send_alert("暗网/泄露情报监控", subject, body)


def searxng_search(query: str, limit: int = 10) -> list[dict]:
    """Search via SearXNG as fallback."""
    try:
        url = f"http://searxng:8080/search?q={requests.utils.quote(query)}&format=json&language=en&safesearch=0"
        r = requests.get(url, timeout=30)
        if r.status_code == 200:
            results = r.json().get("results", [])
            return results[:limit]
    except Exception as e:
        print(f"[{ts()}] SearXNG error: {e}")
    return []


def run_once(cfg: dict, seen: set) -> set:
    dw = cfg.get("darkweb", {})
    alert = cfg.get("alert", {})

    # ── RSS Feeds ──────────────────────────────────────────────
    for source, url in FEEDS.items():
        print(f"[{ts()}] Fetching {source} feed...")
        items = fetch_feed(url)
        print(f"[{ts()}] {source}: {len(items)} items")

        matched = 0
        for item in items:
            title = strip_html(item.get("title", ""))
            desc = strip_html(item.get("description", ""))
            link = item.get("link", "")
            pub_date = item.get("pubDate", "")
            guid = item.get("guid", link)

            uid = hashlib.md5(f"{source}:{guid}".encode()).hexdigest()
            if uid in seen:
                continue

            is_match, reason = match_item(title, desc, link, cfg)
            if is_match:
                matched += 1
                seen.add(uid)
                print(f"[{ts()}] [{source}] MATCH: {title[:80]} ({reason})")
                send_breach_alert(source.upper(), title, desc, link, reason, pub_date)

        print(f"[{ts()}] {source}: {matched} new matches")

    # ── SearXNG Search（含 HIBP 相关查询，替代被封的 HIBP RSS）──
    domains  = dw.get("domains", [])
    keywords = dw.get("keywords", [])
    base_queries = []
    for d in domains:
        base_queries.append(f'site:haveibeenpwned.com breach "{d}"')
        base_queries.append(f'"{d}" breach')
    for kw in keywords:
        base_queries.append(f'"{kw}" data leak')
        base_queries.append(f'"{kw}" database breach')

    print(f"[{ts()}] Running SearXNG fallback searches...")
    for q in base_queries:
        results = searxng_search(q, limit=5)
        for r in results:
            title = r.get("title", "")
            url = r.get("url", "")
            content = r.get("content", "")
            uid = hashlib.md5(f"searxng:{url}".encode()).hexdigest()
            if uid in seen:
                continue
            is_match, reason = match_item(title, content, url, cfg, require_leak_context=True)
            if is_match:
                seen.add(uid)
                print(f"[{ts()}] [SearXNG] MATCH: {title[:80]} ({reason})")
                send_breach_alert("SearXNG", title, content, url, reason)
        time.sleep(2)

    return seen


def main():
    print(f"[{ts()}] Dark web breach monitor started (THN via Tor + SearXNG)")
    while True:
        try:
            cfg = load_config()
            seen = load_seen()
            seen = run_once(cfg, seen)
            save_seen(seen)
        except Exception as e:
            print(f"[{ts()}] Error: {e}")

        interval = load_config().get("darkweb", {}).get("interval_hours", 24) * 3600
        print(f"[{ts()}] Next run in {interval // 3600}h")
        time.sleep(interval)


if __name__ == "__main__":
    main()
