#!/usr/bin/env python3
"""
Pastebin 关键词监控

流程：
  1. 轮询 pastebin.com/archive 获取最新 paste ID 列表
  2. 过滤出未处理的新 ID
  3. 逐条抓取 raw 内容
  4. 关键词命中 → AI 语义分析降噪
  5. 确认为真实泄露 → 推送告警

轮询间隔建议 5-10 分钟（archive 页面约每分钟更新一次）。
"""
import hashlib
import json
import os
import re
import sys
import time
import random
from datetime import datetime

import requests
import yaml
from bs4 import BeautifulSoup

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH  = "/app/config/config.yaml"
SEEN_FILE = "/app/data/pastebin_seen.json"

ARCHIVE_URL = "https://pastebin.com/archive"
RAW_URL     = "https://pastebin.com/raw/{}"

_proxy_url = os.environ.get("OUTBOUND_PROXY", "")
PROXY = {"http": _proxy_url, "https": _proxy_url} if _proxy_url else {}
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
}

import ai_client

# 触发 AI 分析的最少字符数（太短的内容直接跳过）
MIN_CONTENT_LEN = 50


def ts():
    return datetime.now().strftime("%H:%M:%S")

def load_config():
    with open(CFG_PATH) as f:
        return yaml.safe_load(f)

def load_seen() -> set:
    try:
        with open(SEEN_FILE) as f:
            return set(json.load(f))
    except Exception:
        return set()

def save_seen(seen: set):
    # 只保留最近 5000 条，防止文件无限增长
    with open(SEEN_FILE, "w") as f:
        json.dump(list(seen)[-5000:], f)


# ── 抓取 archive 页面，返回最新 paste ID 列表 ─────────────────────────────────
def fetch_archive() -> list:
    try:
        r = requests.get(ARCHIVE_URL, headers=HEADERS, proxies=PROXY, timeout=15)
        if r.status_code != 200:
            print(f"[{ts()}] Archive HTTP {r.status_code}")
            return []
        soup = BeautifulSoup(r.text, "html.parser")
        ids = []
        for a in soup.select("table tr td a[href]"):
            href = a["href"]
            # 格式：/XXXXXXXX?source=archive  或  /XXXXXXXX
            paste_id = href.lstrip("/").split("?")[0]
            if re.match(r"^[A-Za-z0-9]{8}$", paste_id):
                ids.append(paste_id)
        return ids
    except Exception as e:
        print(f"[{ts()}] Archive fetch error: {e}")
        return []


# ── 抓取单条 paste 的 raw 内容 ────────────────────────────────────────────────
def fetch_paste(paste_id: str) -> str:
    try:
        r = requests.get(
            RAW_URL.format(paste_id),
            headers=HEADERS,
            proxies=PROXY,
            timeout=10,
        )
        if r.status_code == 200:
            return r.text
        return ""
    except Exception:
        return ""


# ── 关键词命中检测 ────────────────────────────────────────────────────────────
def keyword_match(content: str, keywords: list) -> list:
    """返回命中的关键词列表。"""
    content_lower = content.lower()
    return [kw for kw in keywords if kw.lower() in content_lower]


# ── AI 语义分析 ───────────────────────────────────────────────────────────────
AI_PROMPT = """你是一名网络安全专家，负责"数字重庆"政务系统的敏感信息泄露监控。

以下内容来自 Pastebin，已触发关键词命中。请判断是否存在真实的信息泄露。

命中的关键词：{keywords}
Paste ID：{paste_id}
内容（前2000字）：
```
{content}
```

判断标准：
1. 是否含有真实凭证（密码/Token/密钥）而非占位符
2. 是否涉及重庆政务系统的内部数据、接口地址、账号信息
3. 是否为测试数据、教程示例、新闻转载（排除）
4. 风险等级：
   P0 = 明文密码/API Key/数据库凭证
   P1 = 内网接口/系统架构/用户数据
   P2 = 内部文档/配置片段但无直接凭证
   P3 = 仅关键词出现，无实质泄露

仅返回 JSON：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "leak_type": "credential|user_data|config|document|keyword_only",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(paste_id: str, content: str, keywords: list) -> dict:
    if not ai_client.ai_configured():
        return {
            "is_leak": True,
            "risk_level": "P2",
            "leak_type": "unknown",
            "reason": "AI 未配置，关键词命中即保留",
            "confidence": 0.6,
        }

    prompt = AI_PROMPT.format(
        keywords=", ".join(keywords),
        paste_id=paste_id,
        content=content[:2000],
    )
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("pastebin", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")

    # AI 失败降级：关键词命中就保留
    return {
        "is_leak": True,
        "risk_level": "P2",
        "leak_type": "unknown",
        "reason": "AI 失败，关键词命中降级保留",
        "confidence": 0.6,
    }


# ── 单轮扫描 ──────────────────────────────────────────────────────────────────
def run_once(seen: set, keywords: list) -> set:
    paste_ids = fetch_archive()
    if not paste_ids:
        print(f"[{ts()}] No pastes fetched")
        return seen

    new_ids = [pid for pid in paste_ids if pid not in seen]
    print(f"[{ts()}] Archive: {len(paste_ids)} pastes, {len(new_ids)} new")

    for paste_id in new_ids:
        seen.add(paste_id)
        content = fetch_paste(paste_id)

        if not content or len(content) < MIN_CONTENT_LEN:
            continue

        hits = keyword_match(content, keywords)
        if not hits:
            continue

        print(f"[{ts()}] HIT [{paste_id}] keywords={hits}")

        # AI 分析
        assessment = ai_analyze(paste_id, content, hits)
        risk  = assessment.get("risk_level", "P3")
        conf  = assessment.get("confidence", 0.0)
        ltype = assessment.get("leak_type", "")
        reason = assessment.get("reason", "")

        if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
            print(f"[{ts()}]   drop({risk}/conf={conf:.1f}): {paste_id}")
            continue

        # 告警
        subject = f"[{risk}] Pastebin/{paste_id}  关键词: {', '.join(hits[:3])}"
        body = (
            f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
            f"URL: https://pastebin.com/{paste_id}\n"
            f"风险: {reason}  类型: {ltype}\n"
            f"内容预览:\n{content[:300]}"
        )
        send_alert("Pastebin监控", subject, body)
        print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject}")

        time.sleep(random.uniform(1, 2))

    return seen


# ── 主循环 ────────────────────────────────────────────────────────────────────
def main():
    cfg       = load_config()
    pb_cfg    = cfg.get("pastebin", {})
    alert_cfg = cfg.get("alert", {})

    # 用 telegram keywords 作为 pastebin 的关键词（同一套监控词）
    keywords = cfg.get("telegram", {}).get("keywords", [])
    interval  = pb_cfg.get("interval_seconds", 300)   # 默认 5 分钟

    print(f"[{ts()}] Pastebin monitor started")
    print(f"[{ts()}] Keywords: {len(keywords)}, interval: {interval}s")
    print(f"[{ts()}] AI: on ({ai_client.active_model()})")

    while True:
        try:
            seen = load_seen()
            seen = run_once(seen, keywords)
            save_seen(seen)
        except Exception as e:
            import traceback
            print(f"[{ts()}] Error: {e}")
            traceback.print_exc()

        time.sleep(interval)


if __name__ == "__main__":
    main()
