#!/usr/bin/env python3
"""
语雀 (yuque.com) 知识库泄露监控

认证方式：_yuque_session Cookie（从浏览器/桌面客户端 DevTools 提取，免费账号即可）
  Chrome/Edge: F12 → Application → Cookies → www.yuque.com → _yuque_session
  Safari:      开发菜单 → 显示 Web 检查器 → 存储 → Cookie → www.yuque.com

流程：
  语雀搜索 API (/api/v2/search)
      ↓
  拉取文档正文 (/api/v2/repos/{ns}/docs/{slug})
      ↓
  静态规则过滤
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
SEEN_FILE = "/app/data/yuque_seen.json"

# _yuque_session Cookie 值（从浏览器 DevTools 提取）
YUQUE_SESSION = os.environ.get("YUQUE_SESSION", "")
YUQUE_BASE    = "https://www.yuque.com/api/v2"

import ai_client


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
def _load_search_keywords() -> list:
    try:
        with open(CFG_PATH) as f:
            kws = yaml.safe_load(f).get("yuque", {}).get("keywords", [])
        return [(k[0], k[1]) if isinstance(k, list) else (k, k) for k in kws]
    except Exception:
        return []

SEARCH_KEYWORDS = _load_search_keywords()


# ── 静态降噪 ──────────────────────────────────────────────────────────────────
PLACEHOLDER_PATTERNS = re.compile(
    r"(YOUR_KEY_HERE|REPLACE_ME|<YOUR|xxx+|123456789|abcdefgh|placeholder|dummy|填写你的|此处填写)",
    re.IGNORECASE,
)
LEAK_SIGNALS = re.compile(
    r"(password|passwd|secret|token|api.?key|apikey|access.?key|private.?key"
    r"|LTAI[a-zA-Z0-9]{12}"
    r"|database|connection.?string|db_pass"
    r"|密码|口令|凭证|私钥|数据库连接|内网地址|部署密钥)",
    re.IGNORECASE,
)
ALIYUN_AK = re.compile(r"LTAI[a-zA-Z0-9]{12,}")
DOC_TITLE_NOISE = re.compile(
    r"(通知|公告|新闻|介绍|简介|概述|招标|采购|使用手册$|用户指南$)",
    re.IGNORECASE,
)


def static_filter(title: str, body: str) -> tuple:
    if DOC_TITLE_NOISE.search(title) and not LEAK_SIGNALS.search(body[:1000]):
        return False, "noise_title_no_signal"
    if body and PLACEHOLDER_PATTERNS.search(body[:500]):
        return False, "placeholder_content"
    return True, "passed"


# ── AI 语义分析 ───────────────────────────────────────────────────────────────
AI_PROMPT = """你是一名资深网络安全审计专家，负责"数字重庆"政务系统的敏感信息泄露监控。

分析以下语雀知识库文档，判断是否存在真实的泄露风险。

输入：
- 文档标题: {title}
- 知识库: {book}
- 文档 URL: {url}
- 搜索关键字: {keyword}
- 文档正文片段（前3000字）:
```
{body}
```

分析标准：
1. 排除官方公开政策文件、招标公告、新闻通知
2. 重点关注：接口文档含真实地址/AK、部署配置含密码、架构图含内网拓扑
3. 阿里云 AccessKey（LTAI前缀）是 P0 级别
4. 风险等级：
   P0 = 生产凭证/AK/密码明文
   P1 = 内网接口地址/系统架构/部署方案
   P2 = 内部业务文档意外公开
   P3 = 仅关键词出现，无实质泄露

仅返回 JSON，不要其他内容：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "leak_type": "credential|architecture|document|config|keyword_only",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(title, book, url, keyword, body) -> dict:
    if not ai_client.ai_configured():
        has_signal = bool(LEAK_SIGNALS.search(body[:2000]))
        return {"is_leak": has_signal, "risk_level": "P2" if has_signal else "P3",
                "leak_type": "unknown", "reason": "AI 未配置",
                "confidence": 0.6 if has_signal else 0.2}
    prompt = AI_PROMPT.format(title=title, book=book, url=url,
                              keyword=keyword, body=body[:3000])
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("yuque", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")
    return {"is_leak": True, "risk_level": "P2", "leak_type": "unknown",
            "reason": "AI 失败，降级保留", "confidence": 0.6}


# ── 语雀 API（Cookie 认证）────────────────────────────────────────────────────
def _session() -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                       "AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36"),
        "Referer": "https://www.yuque.com/",
        "Accept": "application/json",
    })
    if YUQUE_SESSION:
        s.cookies.set("_yuque_session", YUQUE_SESSION, domain="www.yuque.com")
    return s


def yuque_search(keyword: str, limit: int = 20) -> list:
    sess = _session()
    try:
        r = sess.get(f"{YUQUE_BASE}/search",
                     params={"q": keyword, "type": "doc",
                             "limit": limit, "offset": 0},
                     timeout=30)
        if r.status_code == 401:
            print(f"[{ts()}] 语雀 401 — YUQUE_SESSION 未配置或已过期")
            return []
        if r.status_code != 200:
            print(f"[{ts()}] 语雀搜索 {r.status_code}")
            return []
        data = r.json().get("data", [])
        return data if isinstance(data, list) else []
    except Exception as e:
        print(f"[{ts()}] 语雀搜索异常: {e}")
        return []


def yuque_doc_body(namespace: str, slug: str) -> str:
    sess = _session()
    try:
        r = sess.get(f"{YUQUE_BASE}/repos/{namespace}/docs/{slug}",
                     params={"raw": 1}, timeout=30)
        if r.status_code == 200:
            doc = r.json().get("data", {})
            return doc.get("body", "") or doc.get("body_html", "") or ""
    except Exception as e:
        print(f"[{ts()}] 语雀文档拉取异常: {e}")
    return ""


# ── 单轮扫描 ──────────────────────────────────────────────────────────────────
def run_once(seen: set) -> set:
    if not YUQUE_SESSION:
        print(f"[{ts()}] YUQUE_SESSION 未配置，跳过")
        print(f"[{ts()}] 获取方式：浏览器/客户端登录语雀 → F12 → Application → Cookies → _yuque_session")
        return seen

    stats = {"queries": 0, "results": 0, "new": 0, "filtered": 0, "alerted": 0}

    for keyword, tag in SEARCH_KEYWORDS:
        stats["queries"] += 1
        results = yuque_search(keyword)
        stats["results"] += len(results)

        for doc in results:
            doc_id    = str(doc.get("id") or doc.get("target_id") or "")
            url       = doc.get("url", "") or doc.get("target", {}).get("url", "")
            title     = doc.get("title", "") or doc.get("target", {}).get("title", "")
            book      = (doc.get("book") or {}).get("name", "")
            namespace = (doc.get("book") or {}).get("namespace", "") or \
                        (doc.get("target", {}).get("book") or {}).get("namespace", "")
            slug      = doc.get("slug", "") or doc.get("target", {}).get("slug", "")
            summary   = doc.get("summary", "") or doc.get("target", {}).get("summary", "")

            if not (doc_id or url):
                continue
            uid = hashlib.md5((doc_id or url).encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)
            stats["new"] += 1

            keep, reason = static_filter(title, summary)
            if not keep:
                stats["filtered"] += 1
                print(f"[{ts()}]   skip({reason}): {title[:50]}")
                continue

            body = yuque_doc_body(namespace, slug) if namespace and slug else ""
            content = body or summary

            if not content.strip():
                stats["filtered"] += 1
                print(f"[{ts()}]   skip(no_content): {title[:50]}")
                continue

            ak_match = ALIYUN_AK.search(content)
            if ak_match:
                stats["alerted"] += 1
                subject = f"[P0] 语雀/阿里云AK  {book or tag}  {title[:30]}"
                body_msg = (f"研判模型: 直命中(AK规则)\n"
                            f"URL: {url}\n知识库: {book}\n文档: {title}\n"
                            f"关键字: {keyword}\n命中 AK: {ak_match.group()[:20]}...\n"
                            f"内容预览:\n{content[:300]}")
                send_alert("语雀监控", subject, body_msg)
                print(f"[{ts()}] !! ALERT P0(AK): {subject}")
                continue

            assessment = ai_analyze(title, book, url, keyword, content)
            risk      = assessment.get("risk_level", "P3")
            conf      = assessment.get("confidence", 0.0)
            ltype     = assessment.get("leak_type", "")
            reason_ai = assessment.get("reason", "")

            if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
                stats["filtered"] += 1
                print(f"[{ts()}]   drop({risk}/conf={conf:.1f}): {title[:50]}")
                continue

            stats["alerted"] += 1
            subject = f"[{risk}] 语雀/{tag}  {book or '?'}  {title[:30]}"
            body_msg = (f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
                        f"URL: {url}\n知识库: {book}\n文档: {title}\n"
                        f"关键字: {keyword}\n风险: {reason_ai}  类型: {ltype}\n"
                        f"内容预览:\n{content[:400]}")
            send_alert("语雀监控", subject, body_msg)
            print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject}")

        time.sleep(random.uniform(2, 4))

    print(f"[{ts()}] 语雀 done — queries={stats['queries']} results={stats['results']} "
          f"new={stats['new']} filtered={stats['filtered']} alerted={stats['alerted']}")
    return seen


def main():
    cfg        = load_config()
    alert_cfg  = cfg.get("alert", {})
    webhook    = alert_cfg.get("imsg_webhook", "")
    imsg_to    = alert_cfg.get("imsg_to", "")
    interval_h = cfg.get("yuque", {}).get("interval_hours", 6)

    print(f"[{ts()}] 语雀 monitor started")
    print(f"[{ts()}] Keywords: {len(SEARCH_KEYWORDS)}, interval: {interval_h}h")
    print(f"[{ts()}] Session: {'yes' if YUQUE_SESSION else 'NO'}")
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
