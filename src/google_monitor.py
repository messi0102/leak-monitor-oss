#!/usr/bin/env python3
"""
Dork 泄露监控 — SearXNG + 三层降噪

查询流水线：
  SearXNG (Google+Bing+Brave)
      ↓
  第一层：静态规则（官方域名白名单、噪音 URL 模式）
      ↓
  第二层：AI 语义分析（Kimi，判断是否真实泄露及风险等级）
      ↓
  第三层：置信度阈值 + 去重入库告警

仅 P0/P1/P2 且 confidence >= 0.6 才触发告警；P3（仅关键词出现）静默记录。
"""
import hashlib
import json
import os
import re
import sys
import time
import random
from datetime import datetime
from pathlib import Path

import requests
import yaml

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

# ── 配置 ──────────────────────────────────────────────────────────────────────
CFG_PATH  = "/app/config/config.yaml"
SEEN_FILE = "/app/data/google_seen.json"

SEARXNG_URL = "http://searxng:8080/search"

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
        json.dump(list(seen)[-20000:], f)


# ── 查询构建 ──────────────────────────────────────────────────────────────────
def build_queries(keywords: list, filetypes: list) -> list:
    queries = []
    for kw in keywords:
        for ft in filetypes:
            queries.append((f'"{kw}" filetype:{ft}', kw, "document"))
        queries.append((f'"{kw}" site:pastebin.com', kw, "paste"))
        queries.append((f'"{kw}" password OR token OR secret OR apikey', kw, "credential"))

    # ── CSDN 定向监控 ──────────────────────────────────────────────────────
    # CSDN 是最大中文开发者社区，外包开发者频繁发布含凭证的配置片段
    # 只针对核心词，避免查询数量暴增
    CSDN_KEYWORDS = ["数字重庆", "渝快政", "渝快办", "bigdatacq.com", "cq.gov.cn"]
    for kw in CSDN_KEYWORDS:
        if kw in keywords:
            queries.append((f'"{kw}" site:csdn.net', kw, "csdn"))
            queries.append((f'"{kw}" password site:csdn.net', kw, "csdn_cred"))

    # ── OSS/COS 公开桶监控 ─────────────────────────────────────────────────
    # 阿里云 OSS / 腾讯 COS 配置错误桶，通过 SearXNG 搜索已被索引的桶 URL
    OSS_KEYWORDS = ["数字重庆", "渝快政", "cq.gov.cn", "bigdatacq.com"]
    for kw in OSS_KEYWORDS:
        if kw in keywords:
            queries.append((f'"{kw}" site:oss.aliyuncs.com', kw, "oss"))
            queries.append((f'"{kw}" site:myqcloud.com', kw, "cos"))

    # ── 语雀知识库泄露监控 ────────────────────────────────────────────────
    # 语雀是阿里系内部知识库工具，政府 IT 团队广泛使用，页面经常误设为公开
    # 重点搜索接口文档、部署手册、配置信息
    YUQUE_KEYWORDS = ["数字重庆", "渝快政", "渝快办", "bigdatacq.com", "cq.gov.cn",
                      "山城链", "基层智治", "重庆数据资源"]
    for kw in YUQUE_KEYWORDS:
        if kw in keywords:
            queries.append((f'"{kw}" site:yuque.com', kw, "yuque"))

    # 语雀高价值定向：接口文档/部署手册类
    queries += [
        ('"数字重庆" "接口文档" site:yuque.com',  "数字重庆", "yuque"),
        ('"渝快政" "部署" site:yuque.com',         "渝快政",   "yuque"),
        ('"bigdatacq" site:yuque.com',              "bigdatacq","yuque"),
        ('"cq.gov.cn" password site:yuque.com',    "cq.gov.cn","yuque"),
    ]

    # ── 知乎/简书技术文章 ─────────────────────────────────────────────────
    # 外包开发者发技术文章时有时直接贴真实配置
    BLOG_KEYWORDS = ["数字重庆", "渝快政", "bigdatacq.com"]
    for kw in BLOG_KEYWORDS:
        if kw in keywords:
            queries.append((f'"{kw}" site:zhihu.com', kw, "blog"))
            queries.append((f'"{kw}" site:jianshu.com', kw, "blog"))

    # ── 微信公众号 ────────────────────────────────────────────────────────
    queries += [
        ('"bigdatacq.com" site:mp.weixin.qq.com',  "bigdatacq", "wechat"),
        ('"渝快政" "接口" site:mp.weixin.qq.com',   "渝快政",    "wechat"),
    ]

    return queries


# ── 第一层：静态规则降噪 ──────────────────────────────────────────────────────

# 官方/合法域名：搜索结果中含这些域的通常是公开信息，不是泄露
OFFICIAL_DOMAINS = re.compile(
    r"https?://(www\.)?(cq\.gov\.cn|zwykb\.cq\.gov\.cn|app\.cq\.gov\.cn"
    r"|lestore\.lenovo\.com|apps\.apple\.com|play\.google\.com"
    r"|[a-z]+\.baidu\.com|baidu\.com"          # 百度全域：经验/百科/知道/文库
    r"|cnblogs\.com|juejin\.cn"
    r"|weibo\.com|news\.qq\.com|qq\.com"
    r"|sina\.com\.cn|sohu\.com|163\.com|ifeng\.com"
    r"|wikipedia\.org|zhwikipedia\.org"
    r"|android\.myapp\.com|apk\.yisou\.com|xz\.aliyun\.com)",
    re.IGNORECASE,
)

# 噪音 URL 模式：应用商店、新闻、百科、招聘
NOISE_URL_PATTERNS = re.compile(
    r"(apkpure|apkmirror|appbrain|softonic|download\.cnet"
    r"|招聘|job|career|zhaopin|lagou|liepin"
    r"|news\.|xinhua|people\.com\.cn|chinadaily"
    r"|mall\.|shop\.|taobao\.com|jd\.com|tmall\.com)",
    re.IGNORECASE,
)

# 标题噪音（只是提到关键词，无泄露特征）
NOISE_TITLE_PATTERNS = re.compile(
    r"(下载|官网|介绍|新闻|通知|公告|招标|采购|简介|概述"
    r"|download|introduction|overview|announcement|tender)",
    re.IGNORECASE,
)

# 泄露特征词（出现则提升优先级）
LEAK_SIGNALS = re.compile(
    r"(password|passwd|secret|token|api.?key|apikey|credential|private.?key"
    r"|database|db_pass|access.?key|connection.?string"
    r"|LTAI[a-zA-Z0-9]{12}"          # 阿里云 AccessKeyId 前缀
    r"|密码|口令|凭证|私钥|数据库|配置文件|内网|vpn)",
    re.IGNORECASE,
)


def keyword_present(result: dict, keyword: str) -> bool:
    """
    核验关键词真的出现在标题或摘要中，防止 SearXNG 对中文词分词导致的误命中。
    例：搜 "数字重庆" 时，结果里必须真的含 "数字重庆" 这个词组。
    """
    text = (result.get("title", "") + " " + result.get("content", "")).lower()
    return keyword.lower() in text


def static_filter(result: dict, query_type: str, keyword: str = "") -> tuple:
    """
    返回 (keep: bool, reason: str, priority: str)
    priority: high / normal / low
    """
    url     = result.get("url", "")
    title   = result.get("title", "")
    snippet = result.get("content", "") or result.get("snippet", "")
    text    = f"{title} {snippet}"

    # 关键词命中核验：SearXNG 可能对中文词分词，结果里未必真含目标关键词
    if keyword and not keyword_present(result, keyword):
        return False, "keyword_not_found_in_content", "low"

    # CSDN 普通文章过滤：只保留含凭证信号的 csdn_cred 类型
    if "csdn.net" in url and query_type == "csdn":
        if not LEAK_SIGNALS.search(text):
            return False, "csdn_no_leak_signal", "low"

    # 语雀：专门走这里，直接进 AI 分析，优先级取决于是否有泄露信号
    if "yuque.com" in url:
        if LEAK_SIGNALS.search(text):
            return True, "yuque_leak_signal", "high"
        return True, "yuque_passed", "normal"

    # 知乎/简书/微信公众号 blog 类：有泄露信号才保留
    if query_type in ("blog", "wechat"):
        if not LEAK_SIGNALS.search(text):
            return False, "blog_no_signal", "low"
        return True, "blog_leak_signal", "normal"

    # 官方域名 → 只有 credential/paste 类型才保留，document 类直接丢弃
    if OFFICIAL_DOMAINS.search(url):
        if query_type == "document":
            return False, "official_domain_doc", "low"
        # credential/paste 搜索命中官方域：可能是真实配置泄露，保留但降低优先级
        return True, "official_domain_cred", "low"

    # 噪音 URL
    if NOISE_URL_PATTERNS.search(url):
        return False, "noise_url", "low"

    # 纯噪音标题且无泄露信号
    if NOISE_TITLE_PATTERNS.search(title) and not LEAK_SIGNALS.search(text):
        return False, "noise_title", "low"

    # 有明确泄露信号 → 高优先级
    if LEAK_SIGNALS.search(text):
        return True, "leak_signal", "high"

    return True, "passed", "normal"


# ── 第二层：AI 语义分析 ───────────────────────────────────────────────────────
AI_PROMPT = """你是一名资深网络安全审计专家，负责"数字重庆"政务系统的敏感信息泄露监控。

分析以下搜索结果，判断是否存在真实的泄露风险。

输入：
- 搜索查询: {query}
- 结果标题: {title}
- 结果 URL: {url}
- 摘要片段:
{snippet}

分析标准：
1. 排除官方公开信息（官方通知/招标/新闻/百科）
2. 关注：配置文件/凭证泄露、内网接口文档外泄、敏感架构信息、数据库转储
3. filetype:pdf/doc/xls 命中需判断是否为内部文档意外公开（非官方发布渠道）
4. 风险等级：
   P0 = 生产凭证/密钥/密码明文
   P1 = 内网拓扑/接口文档/系统架构
   P2 = 内部业务文档意外公开（敏感但无直接凭证）
   P3 = 仅关键词出现，无实质泄露

仅返回 JSON，不要其他内容：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "leak_type": "credential|document|architecture|paste|keyword_only",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(query: str, result: dict) -> dict:
    """调用 AI 分析搜索结果，返回风险评估。"""
    if not ai_client.ai_configured():
        # 无 AI key：有泄露信号的保留，其余丢弃
        has_signal = bool(LEAK_SIGNALS.search(
            result.get("title","") + " " + result.get("snippet","")
        ))
        return {
            "is_leak": has_signal,
            "risk_level": "P2" if has_signal else "P3",
            "leak_type": "unknown",
            "reason": "AI key 未配置，基于静态信号判断",
            "confidence": 0.5 if has_signal else 0.2,
        }

    prompt = AI_PROMPT.format(
        query   = query,
        title   = result.get("title", ""),
        url     = result.get("url", ""),
        snippet = result.get("snippet", "")[:800],
    )

    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("google", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e} — falling back to static signal")

    # AI 失败降级：用静态信号判断，不丢弃
    text = result.get("title", "") + " " + result.get("snippet", "")
    has_signal = bool(LEAK_SIGNALS.search(text))
    return {
        "is_leak": has_signal,
        "risk_level": "P1" if has_signal else "P3",
        "leak_type": "credential" if has_signal else "keyword_only",
        "reason": "AI 不可用，静态信号判断",
        "confidence": 0.65 if has_signal else 0.1,
    }


# ── SearXNG 查询 ──────────────────────────────────────────────────────────────
def search(query: str) -> list:
    try:
        r = requests.get(
            SEARXNG_URL,
            params={
                "q":        query,
                "format":   "json",
                "language": "zh-CN",
                "engines":  "google,bing,duckduckgo,brave",
            },
            timeout=30,
            headers={"User-Agent": "leak-monitor/1.0"},
        )
        if r.status_code != 200:
            print(f"[{ts()}] SearXNG HTTP {r.status_code} for '{query}'")
            return []
        return [
            {
                "title":   item.get("title", ""),
                "url":     item.get("url", ""),
                "snippet": item.get("content", ""),
                "engine":  item.get("engine", ""),
            }
            for item in r.json().get("results", [])
        ]
    except Exception as e:
        print(f"[{ts()}] SearXNG error: {e}")
        return []


# ── 主扫描循环 ────────────────────────────────────────────────────────────────
def run_once(seen: set) -> set:
    cfg       = load_config()
    g         = cfg.get("google", {})
    alert_cfg = cfg.get("alert", {})

    keywords  = g.get("core_keywords", [])
    filetypes = g.get("filetypes", ["pdf", "doc", "docx", "xls", "xlsx", "csv"])
    queries   = build_queries(keywords, filetypes)

    stats = {"total": 0, "static_dropped": 0, "ai_dropped": 0, "alerted": 0, "p3_silent": 0}
    print(f"[{ts()}] Dork scan: {len(queries)} queries, AI=on ({ai_client.active_model()})")

    for i, (query, keyword, qtype) in enumerate(queries):
        raw_results = search(query)
        stats["total"] += len(raw_results)

        for r in raw_results:
            uid = hashlib.md5((query + r["url"]).encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)

            # ── 第一层：静态过滤 ──
            keep, reason, priority = static_filter(r, qtype, keyword)
            if not keep:
                stats["static_dropped"] += 1
                print(f"[{ts()}]   drop(static/{reason}): {r['url'][:70]}")
                continue

            # ── 跳过低优先级且无泄露信号的普通 document 结果 ──
            if priority == "low" and qtype == "document":
                stats["static_dropped"] += 1
                continue

            # ── 第二层：AI 分析 ──
            assessment = ai_analyze(query, r)
            risk  = assessment.get("risk_level", "P3")
            conf  = assessment.get("confidence", 0.0)
            ltype = assessment.get("leak_type", "")
            reason_ai = assessment.get("reason", "")

            if not assessment.get("is_leak") or conf < 0.6:
                stats["ai_dropped"] += 1
                print(f"[{ts()}]   drop(AI/{risk}/conf={conf:.1f}): {r['url'][:70]}")
                continue

            # P3 仅静默记录，不告警
            if risk == "P3":
                stats["p3_silent"] += 1
                print(f"[{ts()}]   P3(silent): {r['title'][:50]}")
                continue

            # ── 第三层：告警 ──
            stats["alerted"] += 1
            subject = f"[{risk}] {keyword}  {ltype}  {r['title'][:40]}"
            body    = f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n{r['url']}\n{reason_ai}\n{r['snippet'][:200]}"
            send_alert("Dork泄露监控", subject, body)
            print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject[:80]}")

        print(f"[{ts()}] [{i+1}/{len(queries)}] {query[:55]}  raw={len(raw_results)}")
        time.sleep(random.uniform(3, 6))

    print(f"[{ts()}] Scan done — total={stats['total']} "
          f"static_drop={stats['static_dropped']} "
          f"ai_drop={stats['ai_dropped']} "
          f"p3={stats['p3_silent']} "
          f"alerted={stats['alerted']}")
    return seen


def main():
    cfg        = load_config()
    interval_h = cfg.get("google", {}).get("interval_hours", 12)

    print(f"[{ts()}] Dork monitor started (SearXNG + 3-layer filter)")
    print(f"[{ts()}] AI model: {ai_client.active_model()}")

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
