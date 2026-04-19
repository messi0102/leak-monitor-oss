#!/usr/bin/env python3
"""
Gitee (码云) 敏感信息泄露监控

流程：
  1. 用代码搜索 API 逐条关键词查询
  2. 静态规则过滤（测试文件、占位符、高 Star 公开库）
  3. AI 语义分析降噪（Kimi k2p5，与 GitHub 监控保持一致）
  4. 确认为真实泄露 → 推送告警

API 限制：
  - 未认证：10次/分钟（每小时 600）
  - 有 Token：30次/分钟（每小时 1800）
  建议间隔 6 小时，每次关键字约 30 个，发请求约 30×(1 + 扩展) 条
"""
import hashlib
import json
import os
import re
import sys
import time
import random
from datetime import datetime, timezone, timedelta

import requests
import yaml

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH  = "/app/config/config.yaml"
SEEN_FILE = "/app/data/gitee_seen.json"

GITEE_TOKEN = os.environ.get("GITEE_TOKEN", "")

import ai_client

_proxy_url = os.environ.get("OUTBOUND_PROXY", "")
PROXY = {"http": _proxy_url, "https": _proxy_url} if _proxy_url else {}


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


# ── 搜索关键词定义（与 GitHub 监控保持一致）──────────────────────────────────
def _load_keyword_defs() -> list:
    try:
        with open(CFG_PATH) as f:
            kws = yaml.safe_load(f).get("gitee", {}).get("keywords", [])
        return [(k.get("keyword",""), k.get("tag", k.get("keyword",""))) for k in kws if isinstance(k, dict)]
    except Exception:
        return []

_KEYWORD_DEFS = _load_keyword_defs()

_CRED_TERMS = [
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "access_key", "LTAI",
]

def _load_extra_queries() -> list:
    try:
        with open(CFG_PATH) as f:
            eqs = yaml.safe_load(f).get("gitee", {}).get("extra_queries", [])
        return [(q.get("query",""), q.get("tag","custom"), q.get("type","custom")) for q in eqs]
    except Exception:
        return []

def _build_queries():
    queries = []
    for kw, tag in _KEYWORD_DEFS:
        # 凭证词组合
        for term in _CRED_TERMS:
            queries.append((f"{kw} {term}", tag, "credential"))
        # 配置文件（仅中文全词，不加英文缩写）
        if not any(x in kw for x in ["ykz", "ykb", "yukui", "bigdatacq", "cq.gov", "IRS", "DRS", "1361"]):
            for ext in ("yml", "yaml", ".env", "properties", "conf"):
                queries.append((f"{kw} {ext}", tag, "config"))
    # 固定架构特征词
    queries += [
        ("uc-openplatform.bigdatacq.com", "bigdatacq",  "architecture"),
        ("cqql-mp-platform",              "cqql-mp",    "architecture"),
        ("chongqing.gov.cn password",     "cq.gov.cn",  "credential"),
        ("重庆政务 password",              "重庆政务",   "credential"),
    ]
    return queries


SEARCH_QUERIES = _build_queries()


# ── 静态降噪规则 ──────────────────────────────────────────────────────────────
FILENAME_BLACKLIST = re.compile(
    r"(test|demo|example|tutorial|mock|fake|sample|fixture|spec|\.min\.js|node_modules"
    r"|locale[s]?|l10n|i18n|readme|changelog)",
    re.IGNORECASE,
)

PLACEHOLDER_PATTERNS = re.compile(
    r"(YOUR_KEY_HERE|REPLACE_ME|<YOUR|xxx+|123456789|abcdefgh|placeholder|dummy|填写你的|此处填写)",
    re.IGNORECASE,
)

# 文件最近 commit 早于此日期则跳过
_FILE_MIN_COMMIT = datetime(2025, 1, 1, tzinfo=timezone.utc)


@retry(**PROFILE_API, exceptions=(requests.RequestException,))
def _gitee_get(url: str, params: dict = None) -> requests.Response:
    p = dict(params or {})
    if GITEE_TOKEN:
        p["access_token"] = GITEE_TOKEN
    r = requests.get(url, params=p, proxies=PROXY, timeout=15)
    r.raise_for_status()
    return r


def get_file_last_commit_date(repo_full: str, file_path: str) -> datetime | None:
    try:
        r = _gitee_get(
            f"https://gitee.com/api/v5/repos/{repo_full}/commits",
            params={"path": file_path, "per_page": 1},
        )
        data = r.json()
        if isinstance(data, list) and data:
            date_str = data[0].get("commit", {}).get("committer", {}).get("date", "")
            if date_str:
                dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
    except Exception as e:
        print(f"[{ts()}] file commit date error ({repo_full}/{file_path}): {e}")
    return None


def get_gitee_repo_meta(repo_full: str) -> dict:
    try:
        r = _gitee_get(f"https://gitee.com/api/v5/repos/{repo_full}")
        return r.json() if r.ok else {}
    except Exception as e:
        print(f"[{ts()}] Gitee repo meta error ({repo_full}): {e}")
    return {}




def static_filter(file_path: str, content: str, stars: int, forks: int, is_fork: bool) -> tuple:
    """返回 (keep: bool, reason: str)"""
    if FILENAME_BLACKLIST.search(file_path):
        return False, f"filename_blacklist: {file_path}"
    if stars > 100 and forks > 30:
        return False, f"popular_repo: stars={stars} forks={forks}"
    if is_fork:
        return False, "is_fork"
    if content and PLACEHOLDER_PATTERNS.search(content[:500]):
        return False, "placeholder_content"
    return True, "passed"


# ── AI 语义分析 ───────────────────────────────────────────────────────────────
AI_PROMPT = """你是一名资深网络安全审计专家，负责"数字重庆"政务系统的敏感信息泄露监控。

分析以下 Gitee 代码/文档片段，判断是否存在真实的泄露风险。

输入：
- 文件路径: {path}
- 仓库名: {repo}
- 仓库描述: {repo_desc}
- 搜索关键字: {keyword}
- 内容片段（前2000字）:
```
{content}
```

分析标准：
1. 排除示例/测试/占位符（如 YOUR_KEY_HERE、123456、abcdef）
2. 判断是否明确涉及重庆政务外网系统（非仅提及关键词）
3. 风险等级：P0=生产凭证/密钥；P1=内网拓扑/建设方案；P2=内部接口文档；P3=仅提及关键词

仅返回 JSON，不要其他内容：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "leak_type": "credential|architecture|document|config|keyword_only",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(path: str, repo: str, repo_desc: str, keyword: str, content: str) -> dict:
    if not ai_client.ai_configured():
        return {
            "is_leak": True,
            "risk_level": "P2",
            "leak_type": "unknown",
            "reason": "AI 未配置，关键词命中即保留",
            "confidence": 0.6,
        }

    prompt = AI_PROMPT.format(
        path=path, repo=repo, repo_desc=repo_desc,
        keyword=keyword, content=content[:2000],
    )
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("gitee", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")

    return {
        "is_leak": True,
        "risk_level": "P2",
        "leak_type": "unknown",
        "reason": "AI 失败，关键词命中降级保留",
        "confidence": 0.6,
    }


# ── Gitee 搜索（/api/v5/search/code 已下线，改用 SearXNG site:gitee.com）────
SEARXNG_URL = "http://searxng:8080/search"

def _fetch_gitee_raw(blob_url: str) -> str:
    """
    将 gitee blob URL 转换为 raw URL 并抓取文件内容。
    blob:  https://gitee.com/owner/repo/blob/branch/path/to/file
    raw:   https://gitee.com/owner/repo/raw/branch/path/to/file
    """
    raw_url = blob_url.replace("/blob/", "/raw/", 1).split("?")[0]
    try:
        headers = {}
        if GITEE_TOKEN:
            headers["Authorization"] = f"token {GITEE_TOKEN}"
        r = requests.get(raw_url, headers=headers, timeout=15)
        if r.status_code == 200:
            return r.text[:3000]
    except Exception:
        pass
    return ""


def gitee_search_code(query: str, page: int = 1, per_page: int = 20) -> list:
    """
    通过 SearXNG 搜索 site:gitee.com，然后拉取 raw 文件内容。
    """
    import re as _re
    try:
        r = requests.get(
            SEARXNG_URL,
            params={"q": f"{query} site:gitee.com", "format": "json"},
            timeout=60,
        )
        if r.status_code != 200:
            print(f"[{ts()}] SearXNG {r.status_code}")
            return []
        results = r.json().get("results", [])
        items = []
        for item in results:
            url     = item.get("url", "")
            title   = item.get("title", "") or ""
            snippet = item.get("content", "") or ""
            if "gitee.com" not in url:
                continue
            # 只处理文件页面（含 /blob/）
            m = _re.match(r"https?://gitee\.com/([^/]+/[^/]+)/blob/[^/]+(/.*?)(?:\?.*)?$", url)
            if not m:
                continue
            repo_full = m.group(1)
            file_path = m.group(2).lstrip("/")

            # 拉取真实文件内容（snippet 只有摘要，无法 AI 分析）
            file_content = _fetch_gitee_raw(url)
            # 拉不到则保留 snippet 作为 fallback
            content = file_content or snippet

            items.append({
                "html_url": url,
                "path":     file_path,
                "content":  "",
                "repository": {
                    "full_name":   repo_full,
                    "description": snippet[:200],
                    "stargazers_count": 0,
                    "forks_count": 0,
                    "fork": False,
                },
                "_title":   title,
                "_snippet": content,
            })
        return items
    except Exception as e:
        print(f"[{ts()}] Gitee search error: {e}")
        return []


def decode_content(raw: str) -> str:
    """Gitee code search 返回 base64 编码内容"""
    if not raw:
        return ""
    import base64
    try:
        return base64.b64decode(raw).decode("utf-8", errors="replace")
    except Exception:
        return raw


# ── 单轮扫描 ──────────────────────────────────────────────────────────────────
def run_once(seen: set) -> set:
    stats = {"queries": 0, "results": 0, "new": 0, "filtered": 0, "alerted": 0}

    for query, tag, qtype in SEARCH_QUERIES:
        stats["queries"] += 1
        results = gitee_search_code(query, per_page=20)
        stats["results"] += len(results)

        for item in results:
            # 唯一 ID：html_url 足够稳定
            url = item.get("html_url", "")
            if not url:
                continue
            uid = hashlib.md5(url.encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)
            stats["new"] += 1

            path     = item.get("path", "")
            repo_obj = item.get("repository", {})
            repo     = repo_obj.get("full_name", "")
            repo_desc = repo_obj.get("description", "") or ""
            stars    = repo_obj.get("stargazers_count", 0)
            forks    = repo_obj.get("forks_count", 0)
            is_fork  = repo_obj.get("fork", False)
            raw_content = item.get("content", "")
            content  = decode_content(raw_content) if raw_content else item.get("_snippet", "")

            # 静态过滤
            keep, reason = static_filter(path, content, stars, forks, is_fork)
            if not keep:
                stats["filtered"] += 1
                print(f"[{ts()}]   skip({reason}): {url}")
                continue

            # 文件 commit 日期过滤：跳过 2025-01-01 前从未更新过的老文件
            if repo:
                last_commit = get_file_last_commit_date(repo, path)
                if last_commit and last_commit < _FILE_MIN_COMMIT:
                    stats["filtered"] += 1
                    print(f"[{ts()}]   skip(stale_file {last_commit.date()}): {path}")
                    continue

            # 内容为空时尝试抓取页面 snippet，仍空则跳过（无法 AI 分析）
            if not content.strip():
                print(f"[{ts()}]   skip(no_content): {url}")
                stats["filtered"] += 1
                continue

            # AI 分析
            assessment = ai_analyze(path, repo, repo_desc, query, content)
            risk  = assessment.get("risk_level", "P3")
            conf  = assessment.get("confidence", 0.0)
            ltype = assessment.get("leak_type", "")
            reason_ai = assessment.get("reason", "")

            if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
                stats["filtered"] += 1
                print(f"[{ts()}]   drop({risk}/conf={conf:.1f}): {url}")
                continue

            stats["alerted"] += 1
            subject = f"[{risk}] Gitee/{tag}  {repo}  {path.split('/')[-1]}"
            body = (
                f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
                f"URL: {url}\n"
                f"仓库: {repo}  Stars:{stars}\n"
                f"文件: {path}\n"
                f"关键字: {query}\n"
                f"风险: {reason_ai}  类型: {ltype}\n"
                f"内容预览:\n{content[:300]}"
            )
            send_alert("Gitee监控", subject, body)
            print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject}")

        # 限速：Gitee 未认证 10次/分钟
        delay = random.uniform(3, 6) if not GITEE_TOKEN else random.uniform(1, 3)
        time.sleep(delay)

    print(f"[{ts()}] Gitee done — queries={stats['queries']} results={stats['results']} "
          f"new={stats['new']} filtered={stats['filtered']} alerted={stats['alerted']}")
    return seen


# ── 主循环 ────────────────────────────────────────────────────────────────────
def main():
    cfg       = load_config()
    alert_cfg = cfg.get("alert", {})
    interval_h = cfg.get("gitee", {}).get("interval_hours", 6)

    print(f"[{ts()}] Gitee monitor started")
    print(f"[{ts()}] Queries: {len(SEARCH_QUERIES)}, interval: {interval_h}h")
    print(f"[{ts()}] Token: {'yes' if GITEE_TOKEN else 'no (rate-limited)'}  "
          f"AI: on ({ai_client.active_model()})")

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
