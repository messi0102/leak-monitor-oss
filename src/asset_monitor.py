#!/usr/bin/env python3
"""
网络空间资产暴露监控
支持 FOFA / 360 Quake / Shodan 三个平台，按已配置的 API key 自动启用。

监测目标：
  - 数据库 / 中间件直接暴露（MongoDB、Redis、ES、MySQL…）
  - 危险管理界面（Swagger、Actuator、Nacos、Druid…）
  - 登录页 / 管理后台非标端口
  - 证书关联的未知子域名资产

查询规则在 config.yaml 的 asset_queries 中统一定义，
系统自动对每个已配置平台执行对应语法的查询。
"""
import base64
import hashlib
import json
import os
import re
import sys
import time
import random
from datetime import datetime

import psycopg2
import requests
import yaml

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH  = "/app/config/config.yaml"
SEEN_FILE = "/app/data/asset_seen.json"
DB_DSN    = os.environ.get("DB_DSN", "host=leak-db port=5432 dbname=leakmonitor user=leak password=leak")

FOFA_EMAIL   = os.environ.get("FOFA_EMAIL", "")
FOFA_API_KEY = os.environ.get("FOFA_API_KEY", "")
QUAKE_KEY    = os.environ.get("QUAKE_API_KEY", "")
SHODAN_KEY   = os.environ.get("SHODAN_API_KEY", "")

import ai_client


def _db():
    return psycopg2.connect(DB_DSN)


def _upsert_asset_finding(conn, uid: str, asset: dict, assessment: dict, risk_type: str, query: str, alerted: bool):
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO leak_monitor.asset_findings
              (uid, source, ip, port, domain, title, service, org,
               risk_type, risk_level, reason, confidence, query, alerted, alerted_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (uid) DO UPDATE SET
              alerted    = EXCLUDED.alerted,
              alerted_at = EXCLUDED.alerted_at
        """, (
            uid, asset["source"], asset["ip"], str(asset["port"]),
            asset.get("domain"), asset.get("title"), asset.get("service"), asset.get("org"),
            risk_type, assessment.get("risk_level"), assessment.get("reason"),
            assessment.get("confidence", 0), query, alerted,
            datetime.utcnow() if alerted else None,
        ))
    conn.commit()


def ts():
    return datetime.now().strftime("%H:%M:%S")

def load_config() -> dict:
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


# ── FOFA ────────────────────────────────────────────────────────────────────

def fofa_search(query: str, size: int = 100) -> list:
    """FOFA API v1 搜索，返回资产列表。"""
    if not FOFA_EMAIL or not FOFA_API_KEY:
        return []
    try:
        q_b64 = base64.b64encode(query.encode()).decode()
        r = requests.get(
            "https://fofa.info/api/v1/search/all",
            params={
                "email":   FOFA_EMAIL,
                "key":     FOFA_API_KEY,
                "qbase64": q_b64,
                "fields":  "ip,port,host,title,domain,country,city,server,protocol",
                "size":    size,
                "full":    "false",
            },
            timeout=30,
        )
        data = r.json()
        if data.get("error"):
            print(f"[{ts()}] FOFA error: {data.get('errmsg','')}")
            return []
        results = []
        for row in data.get("results", []):
            ip, port, host, title, domain, country, city, server, protocol = (row + [""] * 9)[:9]
            results.append({
                "source":   "fofa",
                "ip":       ip,
                "port":     port,
                "domain":   host or domain,
                "title":    title,
                "service":  protocol or server,
                "org":      f"{country} {city}".strip(),
            })
        return results
    except Exception as e:
        print(f"[{ts()}] FOFA request error: {e}")
        return []


# ── 360 Quake ────────────────────────────────────────────────────────────────

def quake_search(query: str, size: int = 10) -> list:
    if not QUAKE_KEY:
        return []
    try:
        r = requests.post(
            "https://quake.360.net/api/v3/search/quake_service",
            headers={"X-QuakeToken": QUAKE_KEY, "Content-Type": "application/json"},
            json={"query": query, "start": 0, "size": size, "latest": True},
            timeout=20,
        )
        data = r.json()
        if data.get("code") != 0:
            print(f"[{ts()}] Quake error: {data.get('message','')}")
            return []
        results = []
        for item in data.get("data", []):
            svc  = item.get("service", {})
            http = svc.get("http", {})
            loc  = item.get("location", {})
            results.append({
                "source":  "quake",
                "ip":      item.get("ip", ""),
                "port":    str(item.get("port", "")),
                "domain":  item.get("domain", "") or item.get("hostname", ""),
                "title":   http.get("title", ""),
                "service": svc.get("name", ""),
                "org":     item.get("org", "") or loc.get("owner", ""),
            })
        return results
    except Exception as e:
        print(f"[{ts()}] Quake request error: {e}")
        return []


# ── Shodan ───────────────────────────────────────────────────────────────────

def shodan_search(query: str, size: int = 100) -> list:
    if not SHODAN_KEY:
        return []
    try:
        r = requests.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": SHODAN_KEY, "query": query, "minify": True},
            timeout=30,
        )
        data = r.json()
        if "error" in data:
            print(f"[{ts()}] Shodan error: {data['error']}")
            return []
        results = []
        for item in data.get("matches", [])[:size]:
            results.append({
                "source":  "shodan",
                "ip":      item.get("ip_str", ""),
                "port":    str(item.get("port", "")),
                "domain":  (item.get("hostnames") or [""])[0],
                "title":   (item.get("http") or {}).get("title", ""),
                "service": item.get("product", "") or item.get("_shodan", {}).get("module", ""),
                "org":     item.get("org", ""),
            })
        return results
    except Exception as e:
        print(f"[{ts()}] Shodan request error: {e}")
        return []


# ── AI 风险评估 ───────────────────────────────────────────────────────────────

AI_PROMPT = """你是一名网络安全专家，负责监控"数字重庆"政务系统在互联网上的暴露风险。

资产信息：
- 来源平台: {source}
- IP: {ip}:{port}
- 域名: {domain}
- 服务类型: {service}
- 页面标题: {title}
- 所属机构: {org}
- 初步风险类型: {risk_type}
- 查询语句: {query}

评估要点（两步判断，任一不符即 is_risk=false）：

第一步：是否与重庆政务系统相关？
- 必须与重庆市（Chongqing）政府、政务平台、bigdatacq.com、cq.gov.cn 直接相关
- 若仅是其他省市的同名系统、研究机构、商业公司，is_risk=false
- 若是营销/代办/SEO 类网站借用政务名词，is_risk=false
- 若域名为 axshare.com（Axure 原型托管）、figma.com、mockplus.cn 等原型/设计工具平台，is_risk=false
- 若页面标题或机构信息表明是公司介绍/推广页面而非实际运行的政务系统，is_risk=false

第二步：是否存在安全风险？
- 此服务是否不应对公网开放？（数据库/中间件/内部管理系统）
- 是否存在未授权访问、信息泄露风险？
- 是否为测试/开发环境意外暴露？

风险等级：
  P0 = 数据库/中间件直接暴露，或含明文凭证
  P1 = 管理界面/API文档/VPN登录/内部系统对外暴露（含 SSLVPN、Cisco AnyConnect 等）
  P2 = 非标准端口的政务系统，需确认是否授权公开
  P3 = 正常对外业务系统，无明显风险

注意：若页面标题含 "VPN登录"、"SSL VPN"、"管理后台"、"运维"，直接判 P1。

仅返回 JSON：
{{
  "is_risk": true/false,
  "risk_level": "P0|P1|P2|P3",
  "risk_type": "database|admin_panel|api_doc|middleware|government_portal|other",
  "reason": "简要说明（50字内）",
  "confidence": 0.0-1.0
}}"""


def ai_assess(asset: dict, risk_type: str, default_risk: str, query: str) -> dict:
    if not ai_client.ai_configured():
        is_risk = default_risk in ("P0", "P1")
        return {
            "is_risk": is_risk, "risk_level": default_risk,
            "risk_type": "unknown", "reason": "AI 未配置，按规则判断",
            "confidence": 0.7 if is_risk else 0.3,
        }
    prompt = AI_PROMPT.format(query=query, risk_type=risk_type, **asset)
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000, timeout=60,
        )
        ai_client.log_token_usage("asset", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")
    return {
        "is_risk": default_risk in ("P0", "P1"),
        "risk_level": default_risk, "risk_type": "unknown",
        "reason": "AI 失败，按规则降级", "confidence": 0.6,
    }


# ── 主扫描 ───────────────────────────────────────────────────────────────────

def run_once(seen: set) -> set:
    cfg       = load_config()
    rules     = cfg.get("asset_queries", [])
    alert_cfg = cfg.get("alert", {})

    fofa_size  = cfg.get("fofa",  {}).get("size", 100)
    quake_size = cfg.get("quake", {}).get("size", 10)
    shodan_size= cfg.get("shodan",{}).get("size", 100)

    stats = {"rules": len(rules), "total": 0, "new": 0, "alerted": 0}
    enabled = [p for p, k in [("FOFA", FOFA_API_KEY), ("Quake", QUAKE_KEY), ("Shodan", SHODAN_KEY)] if k]
    print(f"[{ts()}] Asset monitor: {len(rules)} rules, platforms={enabled}")

    try:
        conn = _db()
    except Exception as e:
        print(f"[{ts()}] DB connect failed: {e}, continuing without persistence")
        conn = None

    for rule in rules:
        risk_type    = rule.get("risk_type", "未知")
        default_risk = rule.get("default_risk", "P2")

        # 每个平台独立查询
        platform_results = []
        if FOFA_API_KEY and rule.get("query_fofa"):
            hits = fofa_search(rule["query_fofa"], fofa_size)
            for h in hits: h["_query"] = rule["query_fofa"]
            platform_results.extend(hits)

        if QUAKE_KEY and rule.get("query_quake"):
            hits = quake_search(rule["query_quake"], quake_size)
            for h in hits: h["_query"] = rule["query_quake"]
            platform_results.extend(hits)

        if SHODAN_KEY and rule.get("query_shodan"):
            hits = shodan_search(rule["query_shodan"], shodan_size)
            for h in hits: h["_query"] = rule["query_shodan"]
            platform_results.extend(hits)

        stats["total"] += len(platform_results)

        for asset in platform_results:
            uid = hashlib.md5(
                f"{asset['source']}:{asset['ip']}:{asset['port']}:{risk_type}".encode()
            ).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)
            stats["new"] += 1

            query_str  = asset.get("_query", "")
            assessment = ai_assess(asset, risk_type, default_risk, query_str)
            risk   = assessment.get("risk_level", "P3")
            conf   = assessment.get("confidence", 0.0)
            reason = assessment.get("reason", "")

            should_alert = assessment.get("is_risk") and conf >= 0.6 and risk != "P3"

            if conn:
                try:
                    _upsert_asset_finding(conn, uid, asset, assessment, risk_type, query_str, should_alert)
                except Exception as e:
                    print(f"[{ts()}] DB write error: {e}")

            if not should_alert:
                continue

            stats["alerted"] += 1
            source  = asset["source"].upper()
            subject = f"[{risk}] {source}/{risk_type}  {asset['domain'] or asset['ip']}:{asset['port']}"
            body = (
                f"平台: {source}  研判: {assessment.get('_ai_provider','?')}/{assessment.get('_ai_model','?')}\n"
                f"IP: {asset['ip']}:{asset['port']}\n"
                f"域名: {asset['domain']}\n"
                f"服务: {asset['service']}  标题: {asset['title']}\n"
                f"机构: {asset['org']}\n"
                f"风险: {reason}\n"
                f"查询: {query_str}"
            )
            send_alert("资产暴露监控", subject, body)
            print(f"[{ts()}] !! ALERT {risk}(conf={conf:.1f}): {subject}")

        time.sleep(random.uniform(2, 4))

    if conn:
        conn.close()
    print(f"[{ts()}] Asset done — rules={stats['rules']} total={stats['total']} "
          f"new={stats['new']} alerted={stats['alerted']}")
    return seen


def main():
    cfg        = load_config()
    interval_h = max(
        cfg.get("fofa",  {}).get("interval_hours", 24),
        cfg.get("quake", {}).get("interval_hours", 24),
        cfg.get("shodan",{}).get("interval_hours", 24),
    )
    print(f"[{ts()}] Asset monitor started, interval={interval_h}h")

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
