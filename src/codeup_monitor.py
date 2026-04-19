#!/usr/bin/env python3
"""
阿里云云效 Codeup 代码泄露监控

Codeup (codeup.aliyun.com) 是阿里云的代码托管平台（基于 GitLab），
大量政府项目和外包商在此托管代码，是 GitHub/Gitee 之外的重要盲区。

流程：
  SearXNG site:codeup.aliyun.com
      ↓
  静态规则过滤
      ↓
  拉取 raw 文件内容
      ↓
  AI 语义分析
      ↓
  告警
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

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH  = "/app/config/config.yaml"
SEEN_FILE = "/app/data/codeup_seen.json"

import ai_client

SEARXNG_URL = "http://searxng:8080/search"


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
    with open(SEEN_FILE, "w") as f:
        json.dump(list(seen)[-30000:], f)


# ── 搜索关键词 ────────────────────────────────────────────────────────────────
_CRED_TERMS = [
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "access_key", "LTAI",
]

def _load_keyword_defs() -> list:
    try:
        with open(CFG_PATH) as f:
            kws = yaml.safe_load(f).get("codeup", {}).get("keywords", [])
        return [(k.get("keyword",""), k.get("tag", k.get("keyword",""))) for k in kws if isinstance(k, dict)]
    except Exception:
        return []

_KEYWORD_DEFS = _load_keyword_defs()

def _build_queries():
    queries = []
    for kw, tag in _KEYWORD_DEFS:
        for term in _CRED_TERMS:
            queries.append((f"{kw} {term}", tag, "credential"))
        for ext in ("yml", "yaml", ".env", "properties", "conf"):
            queries.append((f"{kw} {ext}", tag, "config"))
    # 从配置文件读取额外固定查询
    try:
        with open(CFG_PATH) as f:
            eqs = yaml.safe_load(f).get("codeup", {}).get("extra_queries", [])
        for q in eqs:
            queries.append((q.get("query",""), q.get("tag","custom"), q.get("type","custom")))
    except Exception:
        pass
    return queries

SEARCH_QUERIES = _build_queries()


# ── 静态降噪 ──────────────────────────────────────────────────────────────────
FILENAME_BLACKLIST = re.compile(
    r"(test|demo|example|tutorial|mock|fake|sample|fixture|spec|node_modules"
    r"|readme|changelog|locale[s]?|i18n)",
    re.IGNORECASE,
)

PLACEHOLDER_PATTERNS = re.compile(
    r"(YOUR_KEY_HERE|REPLACE_ME|<YOUR|xxx+|123456789|abcdefgh|placeholder|dummy|填写你的|此处填写)",
    re.IGNORECASE,
)

# 阿里云 AccessKey 实值检测
ALIYUN_AK = re.compile(r"LTAI[a-zA-Z0-9]{12,}")


def static_filter(file_path: str, content: str) -> tuple:
    if FILENAME_BLACKLIST.search(file_path):
        return False, f"filename_blacklist: {file_path}"
    if content and PLACEHOLDER_PATTERNS.search(content[:500]):
        return False, "placeholder_content"
    return True, "passed"


# ── AI 语义分析 ───────────────────────────────────────────────────────────────
AI_PROMPT = """你是一名资深网络安全审计专家，负责监控目标系统的敏感信息泄露。

分析以下 Codeup (阿里云云效) 代码/文档片段，判断是否存在真实的泄露风险。

输入：
- 文件路径: {path}
- 仓库名: {repo}
- 搜索关键字: {keyword}
- 内容片段（前2000字）:
```
{content}
```

分析标准：
1. 排除示例/测试/占位符（如 YOUR_KEY_HERE、123456、abcdef）
2. 重点关注阿里云 AccessKey（LTAI 前缀）、数据库连接串、内网接口地址
3. 判断是否明确涉及目标系统
4. 风险等级：P0=生产凭证/AK；P1=内网拓扑/建设方案；P2=内部接口文档；P3=仅提及关键词

仅返回 JSON，不要其他内容：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "leak_type": "credential|architecture|document|config|keyword_only",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(path: str, repo: str, keyword: str, content: str) -> dict:
    if not ai_client.ai_configured():
        return {"is_leak": True, "risk_level": "P2", "leak_type": "unknown",
                "reason": "AI 未配置", "confidence": 0.6}

    prompt = AI_PROMPT.format(
        path=path, repo=repo, keyword=keyword, content=content[:2000])
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("codeup", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")

    return {"is_leak": True, "risk_level": "P2", "leak_type": "unknown",
            "reason": "AI 失败，降级保留", "confidence": 0.6}


# ── Codeup 搜索 + raw 内容拉取 ───────────────────────────────────────────────
def _fetch_codeup_raw(blob_url: str) -> str:
    """
    Codeup 基于 GitLab，blob URL 格式：
      https://codeup.aliyun.com/{org}/{project}/-/blob/{branch}/{path}
    raw URL：
      https://codeup.aliyun.com/{org}/{project}/-/raw/{branch}/{path}
    若无 /-/ 则尝试直接替换 /blob/ -> /raw/
    """
    raw_url = blob_url.replace("/-/blob/", "/-/raw/", 1)
    if raw_url == blob_url:
        raw_url = blob_url.replace("/blob/", "/raw/", 1)
    raw_url = raw_url.split("?")[0]
    try:
        r = requests.get(raw_url, timeout=15)
        if r.status_code == 200:
            return r.text[:3000]
    except Exception:
        pass
    return ""


def codeup_search(query: str) -> list:
    try:
        r = requests.get(
            SEARXNG_URL,
            params={"q": f"{query} site:codeup.aliyun.com", "format": "json"},
            timeout=60,
        )
        if r.status_code != 200:
            print(f"[{ts()}] SearXNG {r.status_code}")
            return []
        results = r.json().get("results", [])
        items = []
        for item in results:
            url     = item.get("url", "")
            snippet = item.get("content", "") or ""
            if "codeup.aliyun.com" not in url:
                continue
            # 只处理文件页面（含 /blob/ 或 /-/blob/）
            m = re.match(
                r"https?://codeup\.aliyun\.com/([^/]+/[^/]+)(?:/-)?/blob/[^/]+(/.*?)(?:\?.*)?$",
                url)
            if not m:
                continue
            repo_full = m.group(1)
            file_path = m.group(2).lstrip("/")

            # 拉取文件真实内容
            file_content = _fetch_codeup_raw(url)
            content = file_content or snippet

            items.append({
                "html_url": url,
                "path":     file_path,
                "repo":     repo_full,
                "content":  content,
                "_snippet": snippet,
            })
        return items
    except Exception as e:
        print(f"[{ts()}] Codeup search error: {e}")
        return []


# ── 单轮扫描 ──────────────────────────────────────────────────────────────────
def run_once(seen: set) -> set:
    stats = {"queries": 0, "results": 0, "new": 0, "filtered": 0, "alerted": 0}

    for query, tag, qtype in SEARCH_QUERIES:
        stats["queries"] += 1
        results = codeup_search(query)
        stats["results"] += len(results)

        for item in results:
            url = item.get("html_url", "")
            if not url:
                continue
            uid = hashlib.md5(url.encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)
            stats["new"] += 1

            path    = item.get("path", "")
            repo    = item.get("repo", "")
            content = item.get("content", "")

            if not content.strip():
                stats["filtered"] += 1
                print(f"[{ts()}]   skip(no_content): {url}")
                continue

            keep, reason = static_filter(path, content)
            if not keep:
                stats["filtered"] += 1
                print(f"[{ts()}]   skip({reason}): {url}")
                continue

            # 阿里云 AK 直接命中 → P0，跳过 AI 分析直接告警
            ak_match = ALIYUN_AK.search(content)
            if ak_match:
                stats["alerted"] += 1
                subject = f"[P0] Codeup/阿里云AK  {repo}  {path.split('/')[-1]}"
                body = (f"研判模型: 直命中(AK规则)\n"
                        f"URL: {url}\n仓库: {repo}\n文件: {path}\n"
                        f"关键字: {query}\n"
                        f"命中 AccessKey: {ak_match.group()[:20]}...\n"
                        f"内容预览:\n{content[:300]}")
                send_alert("Codeup监控", subject, body)
                print(f"[{ts()}] !! ALERT P0(AK直命中): {subject}")
                continue

            assessment = ai_analyze(path, repo, query, content)
            risk  = assessment.get("risk_level", "P3")
            conf  = assessment.get("confidence", 0.0)
            ltype = assessment.get("leak_type", "")
            reason_ai = assessment.get("reason", "")

            if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
                stats["filtered"] += 1
                print(f"[{ts()}]   drop({risk}/conf={conf:.1f}): {url}")
                continue

            stats["alerted"] += 1
            subject = f"[{risk}] Codeup/{tag}  {repo}  {path.split('/')[-1]}"
            body = (f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
                    f"URL: {url}\n仓库: {repo}\n文件: {path}\n"
                    f"关键字: {query}\n风险: {reason_ai}  类型: {ltype}\n"
                    f"内容预览:\n{content[:300]}")
            send_alert("Codeup监控", subject, body)
            print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject}")

        time.sleep(random.uniform(3, 6))

    print(f"[{ts()}] Codeup done — queries={stats['queries']} results={stats['results']} "
          f"new={stats['new']} filtered={stats['filtered']} alerted={stats['alerted']}")
    return seen


def main():
    cfg       = load_config()
    alert_cfg = cfg.get("alert", {})
    interval_h = cfg.get("codeup", {}).get("interval_hours", 6)

    print(f"[{ts()}] Codeup monitor started")
    print(f"[{ts()}] Queries: {len(SEARCH_QUERIES)}, interval: {interval_h}h")
    print(f"[{ts()}] AI: on ({ai_client.active_model()})")

    while True:
        try:
            seen = load_seen()
            seen = run_once(seen)
            save_seen(seen)
        except Exception as e:
            import traceback
            print(f"[{ts()}] Error: {e}")
            traceback.print_exc()

        print(f"[{ts()}] Next run in {interval_h}h")
        time.sleep(interval_h * 3600)


if __name__ == "__main__":
    main()
