#!/usr/bin/env python3
"""
云盘泄露监控

思路：不搜网盘内部（需要登录/验证码），而是通过 SearXNG 搜索
互联网上出现的网盘分享链接——当有人把含政务文件的网盘链接发到
CSDN、知乎、博客、论坛时，就会被搜索引擎索引，形成可监测的信号。

查询示例：
  "pan.baidu.com/s/" "数字重庆"   → 找包含百度网盘链接的页面
  "aliyundrive.com/s/" "渝快政"   → 找包含阿里云盘链接的页面

覆盖平台：百度网盘、阿里云盘、夸克网盘、天翼云盘、蓝奏云、坚果云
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
SEEN_FILE = "/app/data/cloudpan_seen.json"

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


# ── 网盘链接正则 ──────────────────────────────────────────────────────────────
# 用于从搜索结果页面提取具体分享链接
PAN_PATTERNS = [
    # 百度网盘
    (re.compile(r'pan\.baidu\.com/s/([A-Za-z0-9_-]{10,})'), "百度网盘"),
    (re.compile(r'pan\.baidu\.com/share/init\?surl=([A-Za-z0-9_-]+)'), "百度网盘"),
    # 阿里云盘
    (re.compile(r'aliyundrive\.com/s/([A-Za-z0-9]{8,})'), "阿里云盘"),
    (re.compile(r'alipan\.com/s/([A-Za-z0-9]{8,})'), "阿里云盘"),
    # 夸克网盘
    (re.compile(r'pan\.quark\.cn/s/([A-Za-z0-9]{8,})'), "夸克网盘"),
    # 天翼云盘
    (re.compile(r'cloud\.189\.cn/t/([A-Za-z0-9]+)'), "天翼云盘"),
    # 蓝奏云
    (re.compile(r'lanzou[a-z]\.com/[a-zA-Z0-9]{4,}'), "蓝奏云"),
    # 坚果云
    (re.compile(r'jianguoyun\.com/l/#/[A-Za-z0-9]+'), "坚果云"),
    # OneDrive
    (re.compile(r'1drv\.ms/[a-z]/[^"\s<>]{8,}'), "OneDrive"),
]


def extract_pan_links(text: str) -> list:
    """从文本（页面标题+摘要+URL）中提取网盘分享链接"""
    results = []
    for pattern, pan_name in PAN_PATTERNS:
        for m in pattern.finditer(text):
            results.append((m.group(0), pan_name))
    return results


# ── 查询构建 ──────────────────────────────────────────────────────────────────
# 策略：用「提取码」作为锚定词，大幅降低噪音
#   - "提取码" 是百度网盘分享的专有词，几乎只出现在真实分享帖里
#   - "分享链接" / "网盘" 作为补充锚定
#   - 中文关键词加引号防止被分词
#   - 英文/域名词直接和网盘关键词组合
#
# 查询模板分三类：
#   A. 中文专有词 + 提取码    → 高精度，覆盖百度网盘帖子
#   B. 中文专有词 + 阿里/夸克  → 这些平台分享不需要提取码
#   C. 域名/英文词 + 文件分享  → 覆盖技术论坛上的分享

_QUERIES = [
    # ── A: 中文核心词 + 提取码（百度网盘专有信号）────────────────────────
    ('"数字重庆" "提取码"',          "数字重庆", "百度网盘"),
    ('"渝快政" "提取码"',            "渝快政",   "百度网盘"),
    ('"渝快办" "提取码"',            "渝快办",   "百度网盘"),
    ('"山城链" "提取码"',            "山城链",   "百度网盘"),
    ('"基层智治" "重庆" "提取码"',   "基层智治", "百度网盘"),
    ('"城市感知" "重庆" "提取码"',   "城市感知", "百度网盘"),
    ('"三级治理" "重庆" "提取码"',   "三级治理", "百度网盘"),
    ('"一表通" "重庆" "提取码"',     "一表通",   "百度网盘"),
    ('"密码云" "重庆" "提取码"',     "密码云",   "百度网盘"),
    ('"重庆市数据资源管理系统" "提取码"', "DRS",  "百度网盘"),
    ('"重庆数据资源" "提取码"',      "重庆数据资源", "百度网盘"),

    # ── B: 中文核心词 + 阿里/夸克分享链接（无提取码，直接跳转）──────────
    ('"数字重庆" "aliyundrive.com"',  "数字重庆", "阿里云盘"),
    ('"渝快政" "aliyundrive.com"',    "渝快政",   "阿里云盘"),
    ('"数字重庆" "alipan.com"',       "数字重庆", "阿里云盘"),
    ('"渝快政" "pan.quark.cn"',       "渝快政",   "夸克网盘"),
    ('"数字重庆" "pan.quark.cn"',     "数字重庆", "夸克网盘"),

    # ── C: 域名/英文词 + 文件分享上下文 ────────────────────────────────
    ('"cq.gov.cn" "提取码"',          "cq.gov.cn",  "百度网盘"),
    ('"bigdatacq.com" "提取码"',      "bigdatacq",  "百度网盘"),
    ('"bigdatacq.com" "aliyundrive"', "bigdatacq",  "阿里云盘"),

    # ── D: 百度文库（wenku）直接搜索内部文档 ────────────────────────────
    # 文库里可能有人上传了内部 PPT/Word/PDF
    ('"数字重庆" site:wenku.baidu.com',     "数字重庆", "百度文库"),
    ('"渝快政" site:wenku.baidu.com',        "渝快政",   "百度文库"),
    ('"数字重庆" "内部" site:wenku.baidu.com', "数字重庆", "百度文库"),
    ('"数字重庆" "方案" site:wenku.baidu.com', "数字重庆", "百度文库"),
]


# ── SearXNG 搜索 ──────────────────────────────────────────────────────────────
def searxng_search(query: str) -> list:
    try:
        r = requests.get(
            SEARXNG_URL,
            params={"q": query, "format": "json"},
            timeout=60,
        )
        if r.status_code != 200:
            print(f"[{ts()}] SearXNG {r.status_code} for {query[:50]}")
            return []
        return r.json().get("results", [])
    except Exception as e:
        print(f"[{ts()}] SearXNG error: {e}")
        return []


# ── AI 语义分析 ───────────────────────────────────────────────────────────────
AI_PROMPT = """你是一名网络安全专家，负责"数字重庆"政务系统的信息泄露监控。

以下是在互联网上发现的一个网页，其中同时包含政务关键词和云盘分享链接。
请判断该网盘分享是否可能包含政务系统的敏感文件（内部文档、源码、配置等）。

页面信息：
- URL: {url}
- 标题: {title}
- 摘要: {snippet}
- 关键词命中: {keyword}
- 云盘平台: {pan_name}
- 提取到的分享链接: {pan_links}

判断标准：
1. 分享标题/描述是否明确涉及重庆政务系统文件
2. 是否为公开教程/测试资料（排除）
3. 风险等级：
   P0 = 分享链接明确标注含政务系统源码/配置/凭证
   P1 = 可能含内部文档/建设方案/接口文档
   P2 = 关键词相关但不确定是否内部文件
   P3 = 仅关键词出现，无实质泄露迹象

仅返回 JSON：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(url: str, title: str, snippet: str, keyword: str, pan_name: str, pan_links: list) -> dict:
    if not ai_client.ai_configured():
        return {
            "is_leak": True,
            "risk_level": "P2",
            "reason": "AI 未配置，网盘链接命中即保留",
            "confidence": 0.6,
        }

    prompt = AI_PROMPT.format(
        url=url, title=title, snippet=snippet[:500],
        keyword=keyword, pan_name=pan_name,
        pan_links=", ".join(l for l, _ in pan_links[:3]),
    )
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("cloudpan", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")

    return {
        "is_leak": True,
        "risk_level": "P2",
        "reason": "AI 失败，关键词+网盘链接命中降级保留",
        "confidence": 0.6,
    }


# ── 噪音过滤 ──────────────────────────────────────────────────────────────────
# 这些域名/模式通常是公开资料或与政务泄露无关
NOISE_URL_PATTERNS = re.compile(
    r"(weibo\.com|douyin\.com|bilibili\.com|twitter\.com|youtube\.com"
    r"|taobao\.com|jd\.com|tmall\.com|amazon\."
    r"|news\.qq\.com|news\.163\.com|xinhuanet\.com|people\.com\.cn"   # 新闻媒体
    r"|zhidao\.baidu\.com"       # 百度知道（通常是提问，非分享）
    r"|baike\.baidu\.com"        # 百科
    r"|cq\.gov\.cn(?!/.*pan)"    # 官方政府网站本身（除非含 pan 路径）
    r"|\.(gov|edu)\.cn/?$"       # 其他政府/教育官网首页
    r"|\/search\?|\/results\?"   # 搜索结果页
    r"|\.pdf$|\.doc$|\.docx$)",  # 直链文档（不含网盘，直接 fetch 处理）
    re.IGNORECASE,
)

# 页面内容里必须含有「分享」相关信号，纯巧合共现不算
SHARE_SIGNAL = re.compile(
    r"(提取码|分享链接|网盘链接|pan\.baidu\.com/s/|aliyundrive\.com/s/"
    r"|alipan\.com/s/|pan\.quark\.cn/s/|cloud\.189\.cn/t/"
    r"|百度网盘|阿里云盘|夸克网盘|天翼云盘|蓝奏云)",
    re.IGNORECASE,
)


def is_noise_url(url: str) -> bool:
    return bool(NOISE_URL_PATTERNS.search(url))


def has_share_signal(title: str, snippet: str) -> bool:
    """页面标题或摘要里必须有网盘/分享相关信号，排除巧合共现"""
    return bool(SHARE_SIGNAL.search(title + snippet))


# ── 单轮扫描 ──────────────────────────────────────────────────────────────────
def run_once(seen: set) -> set:
    stats = {"queries": 0, "results": 0, "pan_hits": 0, "alerted": 0}

    for query, keyword, pan_name in _QUERIES:
        stats["queries"] += 1
        results = searxng_search(query)
        stats["results"] += len(results)

        for item in results:
            url     = item.get("url", "")
            title   = item.get("title", "") or ""
            snippet = item.get("content", "") or ""

            # 去重
            uid = hashlib.md5(f"{url}|{keyword}".encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)

            # 噪音过滤
            if is_noise_url(url):
                continue

            # 必须含有分享信号（提取码、网盘域名等），排除巧合共现
            if not has_share_signal(title, snippet):
                continue

            # 从页面信息中提取具体的网盘分享链接
            full_text = f"{url} {title} {snippet}"
            pan_links = extract_pan_links(full_text)
            # 百度文库查询无法提取链接，但文库页本身就是分享，允许通过
            is_wenku = "wenku.baidu.com" in url
            if not pan_links and not is_wenku:
                continue

            stats["pan_hits"] += 1
            print(f"[{ts()}] PAN HIT [{pan_name}] kw={keyword!r} links={[l for l,_ in pan_links[:2]]}")

            # AI 分析
            assessment = ai_analyze(url, title, snippet, keyword, pan_name, pan_links)
            risk   = assessment.get("risk_level", "P3")
            conf   = assessment.get("confidence", 0.0)
            reason = assessment.get("reason", "")

            if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
                print(f"[{ts()}]   drop({risk}/conf={conf:.1f}): {url[:60]}")
                continue

            stats["alerted"] += 1
            pan_link_str = "\n".join(f"  {l} ({n})" for l, n in pan_links[:5])
            subject = f"[{risk}] 云盘泄露/{pan_name}  关键词: {keyword}"
            body = (
                f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
                f"来源页面: {url}\n"
                f"标题: {title[:100]}\n"
                f"关键词: {keyword}  平台: {pan_name}\n"
                f"风险: {reason}\n"
                f"分享链接:\n{pan_link_str}\n"
                f"摘要: {snippet[:200]}"
            )
            send_alert("云盘泄露监控", subject, body)
            print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject}")

        time.sleep(random.uniform(3, 6))

    print(f"[{ts()}] CloudPan done — queries={stats['queries']} results={stats['results']} "
          f"pan_hits={stats['pan_hits']} alerted={stats['alerted']}")
    return seen


# ── 主循环 ────────────────────────────────────────────────────────────────────
def main():
    cfg       = load_config()
    alert_cfg = cfg.get("alert", {})
    interval_h = cfg.get("cloudpan", {}).get("interval_hours", 12)

    print(f"[{ts()}] CloudPan monitor started")
    print(f"[{ts()}] Queries: {len(_QUERIES)}, interval: {interval_h}h")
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
