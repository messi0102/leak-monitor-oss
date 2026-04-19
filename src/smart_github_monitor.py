#!/usr/bin/env python3
"""
GitHub 敏感信息泄露监控
三层降噪：静态规则 → AI 初筛 → 入库告警

HTTP 接口（供 n8n 调用）:
  POST /api/run          触发一次完整扫描
  GET  /api/findings     查询最近命中记录
  POST /api/whitelist    将 file_sha 加入白名单
  GET  /api/health       健康检查
"""
import base64
import json
import os
import re
import sys
import time
from datetime import datetime, timezone, timedelta
from threading import Thread

import psycopg2
import psycopg2.extras
import requests
import yaml
from flask import Flask, jsonify, request

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH = "/app/config/config.yaml"
DB_DSN   = os.environ.get("DB_DSN", "host=leak-db port=5432 dbname=leakmonitor user=leak password=leak")
GH_TOKEN = os.environ.get("GITHUB_TOKEN", "")

import ai_client

app = Flask(__name__)


def cfg():
    with open(CFG_PATH) as f:
        return yaml.safe_load(f)


def db():
    return psycopg2.connect(DB_DSN)


def ts():
    return datetime.now().strftime("%H:%M:%S")


# ── 搜索查询构建（从 config 读取关键词）──────────────────────────────────

_PATH_FILTER = (
    "path:*.env OR path:*.yml OR path:*.yaml OR path:*.toml OR path:*.ini "
    "OR path:*.properties OR path:*.conf OR path:*.config OR path:*.cfg "
    "OR path:*.key OR path:*.secret OR path:*.private OR path:*.prod "
    "OR path:*.json OR path:*.xml OR path:*.backup OR path:*.bak"
)

_KEYNAME_FILTER = (
    "access_key OR secret_key OR access_token OR api_key OR apikey "
    "OR api_secret OR apiSecret OR app_secret OR application_key "
    "OR app_key OR appkey OR auth_token OR authsecret "
    "OR password OR passwd OR token OR credential OR private_key"
)


_CRED_TERMS = ["password", "secret", "token", "api_key", "apikey", "passwd", "database"]

def build_queries(c: dict) -> list:
    """从 config.yaml 的 github.keywords / github.extra_queries 构建搜索查询列表。"""
    queries = []
    gh_cfg  = c.get("github", {})
    doc_exts = gh_cfg.get("doc_extensions", ["pdf", "docx", "md", "xlsx"])

    for kw_def in gh_cfg.get("keywords", []):
        kw  = kw_def.get("keyword", "")
        tag = kw_def.get("tag", kw)
        if not kw:
            continue
        anchor = f' "{kw_def["anchor_word"]}"' if kw_def.get("need_anchor") and kw_def.get("anchor_word") else ""

        # 凭证查询：keyword + 各个凭证词（简单二元查询，GitHub 稳定支持）
        for term in _CRED_TERMS:
            queries.append((f'{kw}{anchor} {term}', tag, "credential"))

        # 文档查询（无 anchor、且关键词不含点号才展开 extension，避免 GitHub 404）
        if not kw_def.get("need_anchor") and "." not in kw:
            for ext in doc_exts:
                queries.append((f'{kw} extension:{ext}', tag, "document"))

    for eq in gh_cfg.get("extra_queries", []):
        if eq.get("query"):
            queries.append((eq["query"], eq.get("tag", "custom"), eq.get("type", "custom")))

    return queries


# ── 静态降噪 ────────────────────────────────────────────────────────────

FILENAME_BLACKLIST = re.compile(
    r"(test|demo|example|tutorial|mock|fake|sample|fixture|spec|\.min\.js|node_modules"
    r"|localisation|localization|locale[s]?/zh|timezones?\.yml)",
    re.IGNORECASE,
)

PLACEHOLDER_PATTERNS = re.compile(
    r"(YOUR_KEY_HERE|REPLACE_ME|<YOUR|xxx+|123456789|abcdefgh|placeholder|dummy)",
    re.IGNORECASE,
)

_FILE_MIN_COMMIT = datetime(2025, 1, 1, tzinfo=timezone.utc)


def extract_query_terms(query: str) -> list:
    quoted = re.findall(r'"([^"]+)"', query)
    generic = {
        "env", "yml", "yaml", "toml", "ini", "properties", "conf", "config",
        "cfg", "key", "secret", "private", "prod", "json", "xml", "backup", "bak",
        "password", "passwd", "token", "apikey", "api_key", "api_secret",
        "app_secret", "app_key", "appkey", "auth_token", "authsecret",
        "access_key", "secret_key", "access_token", "application_key",
        "credential", "private_key",
    }
    platform_terms = [t for t in quoted if t.lower() not in generic and len(t) > 2]
    return platform_terms or quoted


def content_verify(content: str, query: str) -> bool:
    if not content:
        return False
    terms = extract_query_terms(query)
    content_lower = content.lower()
    return any(t.lower() in content_lower for t in terms)


def _repo_blacklist() -> list:
    try:
        return cfg().get("github", {}).get("repo_blacklist", [])
    except Exception:
        return []


def static_filter(item: dict, repo_meta: dict) -> tuple[bool, str]:
    import fnmatch
    path = item.get("path", "")
    repo = item.get("repository", {}).get("full_name", "").lower()
    if FILENAME_BLACKLIST.search(path):
        return False, f"filename_blacklist: {path}"
    for pat in _repo_blacklist():
        if fnmatch.fnmatch(repo, pat.lower()) or fnmatch.fnmatch(repo.split("/")[-1], pat.lower().strip("*/")):
            return False, f"repo_blacklist: {pat}"
    stars = repo_meta.get("stargazers_count", 0)
    forks = repo_meta.get("forks_count", 0)
    if stars > 100 and forks > 30:
        return False, f"popular_repo: stars={stars} forks={forks}"
    if repo_meta.get("fork"):
        return False, "is_fork"
    return True, "passed"


# ── AI 语义分析 ──────────────────────────────────────────────────────────

AI_PROMPT_TPL = """你是一名资深网络安全审计专家，负责对目标系统的敏感信息泄露进行监控。

分析以下 GitHub 代码/文档片段，判断是否存在真实的泄露风险。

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
2. 判断凭证/配置是否为真实生产环境值
3. 风险等级：P0=生产凭证/密钥；P1=内网拓扑/建设方案；P2=内部接口文档；P3=仅提及关键词

仅返回 JSON，不要其他内容：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "leak_type": "credential|document|ip|internal_architecture|keyword_only",
  "reason": "简要说明（30字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(item: dict, content: str, keyword: str, repo_meta: dict) -> dict:
    if not ai_client.ai_configured():
        return {
            "is_leak": True, "risk_level": "P3",
            "leak_type": "keyword_only", "reason": "AI key 未配置",
            "confidence": 0.5,
        }
    prompt = AI_PROMPT_TPL.format(
        path=item.get("path", ""),
        repo=item.get("repository", {}).get("full_name", ""),
        repo_desc=repo_meta.get("description", ""),
        keyword=keyword,
        content=content[:2000],
    )
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=20000,
            timeout=120,
        )
        ai_client.log_token_usage("smart_github", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")
    return {"is_leak": False, "risk_level": "P3", "leak_type": "unknown",
            "reason": "AI 分析失败", "confidence": 0.0}


# ── GitHub 工具函数 ──────────────────────────────────────────────────────

def gh_headers():
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if GH_TOKEN:
        h["Authorization"] = f"Bearer {GH_TOKEN}"
    return h


@retry(**PROFILE_API, exceptions=(requests.ConnectionError, requests.Timeout))
def _github_get(url: str, params: dict = None) -> requests.Response:
    r = requests.get(url, headers=gh_headers(), params=params, timeout=30)
    if r.status_code == 403:
        reset = int(r.headers.get("X-RateLimit-Reset", time.time() + 60))
        wait  = max(reset - time.time(), 1)
        print(f"[{ts()}] Rate limit, sleeping {int(wait)}s")
        time.sleep(wait)
        raise requests.ConnectionError("rate limited")
    # 4xx = bad query / not found — don't retry, return for caller to handle
    # 5xx = server error — also return, caller decides
    return r


def github_search(query: str) -> list:
    try:
        r = _github_get(
            "https://api.github.com/search/code",
            params={"q": query, "sort": "indexed", "order": "desc", "per_page": 30},
        )
        if r.status_code in (200,):
            return r.json().get("items", [])
        if r.status_code == 404:
            print(f"[{ts()}] Query too complex (404), skipping: {query[:80]}")
        elif r.status_code == 422:
            print(f"[{ts()}] Invalid query (422), skipping: {query[:80]}")
        else:
            print(f"[{ts()}] Search HTTP {r.status_code}, skipping")
        return []
    except Exception as e:
        print(f"[{ts()}] Search error: {e}")
        return []


def get_repo_meta(full_name: str) -> dict:
    try:
        r = _github_get(f"https://api.github.com/repos/{full_name}")
        return r.json() if r.ok else {}
    except Exception:
        return {}


def get_file_last_commit_date(repo_full: str, file_path: str) -> datetime | None:
    try:
        r = _github_get(
            f"https://api.github.com/repos/{repo_full}/commits",
            params={"path": file_path, "per_page": 1},
        )
        if r.ok:
            data = r.json()
            if data:
                date_str = data[0].get("commit", {}).get("committer", {}).get("date", "")
                if date_str:
                    return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
    except Exception as e:
        print(f"[{ts()}] file commit date error: {e}")
    return None


def fetch_raw_content(item: dict) -> str:
    try:
        name = item.get("name", "")
        if any(name.endswith(ext) for ext in (".pdf", ".docx", ".xlsx", ".png", ".jpg")):
            return f"[binary file: {name}]"
        r = requests.get(item.get("url", ""), headers=gh_headers(), timeout=20)
        if r.ok:
            content = base64.b64decode(r.json().get("content", "")).decode("utf-8", errors="replace")
            return content[:50000]
    except Exception as e:
        print(f"[{ts()}] fetch content error: {e}")
    return ""


# ── 数据库操作 ───────────────────────────────────────────────────────────

def is_whitelisted(conn, sha: str) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM leak_monitor.whitelist WHERE file_sha=%s", (sha,))
        return cur.fetchone() is not None


def is_known(conn, sha: str) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM leak_monitor.findings WHERE file_sha=%s", (sha,))
        return cur.fetchone() is not None


def insert_finding(conn, item: dict, keyword: str, query: str, analysis: dict, repo_meta: dict):
    repo = item.get("repository", {}).get("full_name", "")
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO leak_monitor.findings
              (file_sha, repo, file_path, file_url, raw_url, keyword, query,
               is_leak, risk_level, leak_type, reason, confidence)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (file_sha) DO NOTHING
        """, (
            item.get("sha", ""), repo, item.get("path", ""),
            item.get("html_url", ""),
            f"https://raw.githubusercontent.com/{repo}/HEAD/{item.get('path','')}",
            keyword, query,
            analysis.get("is_leak", False), analysis.get("risk_level", "P3"),
            analysis.get("leak_type", ""), analysis.get("reason", ""),
            analysis.get("confidence", 0),
        ))
    conn.commit()


def mark_alerted(conn, sha: str):
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE leak_monitor.findings SET alerted=TRUE, alerted_at=NOW() WHERE file_sha=%s",
            (sha,)
        )
    conn.commit()


# ── 主扫描逻辑 ───────────────────────────────────────────────────────────

def run_scan() -> dict:
    c = cfg()
    alert_cfg = c.get("alert", {})
    queries   = build_queries(c)

    stats = {"queries_run": 0, "items_found": 0, "items_new": 0, "alerts_sent": 0}

    try:
        conn = db()
    except Exception as e:
        return {**stats, "error": str(e)}

    with conn.cursor() as cur:
        cur.execute("INSERT INTO leak_monitor.scan_runs (monitor, started_at) VALUES ('github', NOW()) RETURNING id")
        run_id = cur.fetchone()[0]
    conn.commit()

    for query, keyword, q_type in queries:
        print(f"[{ts()}] Searching: {query[:70]}...")
        items = github_search(query)
        stats["queries_run"] += 1
        stats["items_found"] += len(items)

        for item in items:
            sha = item.get("sha", "")
            if not sha or is_whitelisted(conn, sha) or is_known(conn, sha):
                continue

            repo_name = item.get("repository", {}).get("full_name", "")
            repo_meta = get_repo_meta(repo_name)

            keep, reason = static_filter(item, repo_meta)
            if not keep:
                print(f"[{ts()}] drop({reason}): {item.get('path','')}")
                continue

            file_path = item.get("path", "")
            last_commit = get_file_last_commit_date(repo_name, file_path)
            if last_commit and last_commit < _FILE_MIN_COMMIT:
                print(f"[{ts()}] skip stale file ({last_commit.date()}): {file_path}")
                continue

            content = fetch_raw_content(item)
            if not content_verify(content, query):
                continue
            if PLACEHOLDER_PATTERNS.search(content):
                continue

            analysis = ai_analyze(item, content, keyword, repo_meta)
            print(f"[{ts()}] {analysis.get('risk_level')} conf={analysis.get('confidence')} {analysis.get('reason','')[:40]}")

            insert_finding(conn, item, keyword, query, analysis, repo_meta)
            stats["items_new"] += 1

            if (analysis.get("is_leak")
                    and analysis.get("risk_level") in ("P0", "P1")
                    and analysis.get("confidence", 0) >= 0.7):
                level   = analysis["risk_level"]
                subject = f"[{level}] {keyword} — {repo_name}"
                body    = (
                    f"研判模型: {analysis.get('_ai_provider','?')}/{analysis.get('_ai_model','?')}\n"
                    f"风险: {analysis.get('leak_type','')}  置信度: {analysis.get('confidence',0):.0%}\n"
                    f"原因: {analysis.get('reason','')}\n"
                    f"文件: {file_path}\n{item.get('html_url','')}"
                )
                sent = send_alert("GitHub泄露监控", subject, body)
                if sent:
                    mark_alerted(conn, sha)
                    stats["alerts_sent"] += 1

        time.sleep(5 if GH_TOKEN else 10)

    with conn.cursor() as cur:
        cur.execute("""
            UPDATE leak_monitor.scan_runs
            SET finished_at=NOW(), queries_run=%s, items_found=%s, items_new=%s, alerts_sent=%s
            WHERE id=%s
        """, (stats["queries_run"], stats["items_found"], stats["items_new"], stats["alerts_sent"], run_id))
    conn.commit()
    conn.close()
    return stats


# ── Flask HTTP 接口 ───────────────────────────────────────────────────────

_scan_running = False


@app.route("/api/run", methods=["POST"])
def api_run():
    global _scan_running
    if _scan_running:
        return jsonify({"status": "already_running"}), 409
    def _run():
        global _scan_running
        _scan_running = True
        try:
            run_scan()
        finally:
            _scan_running = False
    Thread(target=_run, daemon=True).start()
    return jsonify({"status": "started"})


@app.route("/api/findings", methods=["GET"])
def api_findings():
    limit = min(int(request.args.get("limit", 50)), 500)
    try:
        conn = db()
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT file_sha, repo, file_path, file_url, keyword,
                       is_leak, risk_level, leak_type, reason, confidence,
                       alerted, found_at
                FROM leak_monitor.findings
                WHERE is_leak = TRUE
                ORDER BY found_at DESC LIMIT %s
            """, (limit,))
            rows = cur.fetchall()
        conn.close()
        return jsonify([dict(r) for r in rows])
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/whitelist", methods=["POST"])
def api_whitelist():
    data = request.get_json() or {}
    sha  = data.get("sha", "")
    if not sha:
        return jsonify({"error": "sha required"}), 400
    try:
        conn = db()
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO leak_monitor.whitelist (file_sha, reason) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (sha, data.get("reason", ""))
            )
        conn.commit()
        conn.close()
        return jsonify({"ok": True})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "ai_configured": bool(ai_client.ai_configured())})


def _cleanup_stale_runs():
    """Mark any scan_run left open by a previous crash as errored."""
    try:
        conn = db()
        with conn.cursor() as cur:
            cur.execute("""
                UPDATE leak_monitor.scan_runs
                SET finished_at = NOW(), error = 'interrupted by restart'
                WHERE finished_at IS NULL
            """)
            rows = cur.rowcount
        conn.commit()
        conn.close()
        if rows:
            print(f"[{ts()}] Cleaned up {rows} stale scan_run(s) from previous crash")
    except Exception as e:
        print(f"[{ts()}] cleanup warn: {e}")


def main():
    _cleanup_stale_runs()
    c = cfg()
    interval_h = c.get("github", {}).get("interval_hours", 6)
    queries    = build_queries(c)
    print(f"[{ts()}] GitHub monitor started, {len(queries)} queries, interval={interval_h}h")

    def _schedule():
        while True:
            try:
                run_scan()
            except Exception as e:
                import traceback
                print(f"[{ts()}] Error: {e}")
                traceback.print_exc()
            print(f"[{ts()}] Next run in {interval_h}h")
            time.sleep(interval_h * 3600)

    Thread(target=_schedule, daemon=True).start()
    app.run(host="0.0.0.0", port=8080, use_reloader=False)


if __name__ == "__main__":
    main()
