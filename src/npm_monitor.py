#!/usr/bin/env python3
"""
npm / PyPI 包注册表敏感信息监控

开发者在打包时意外把 .env、config.yaml、凭证文件一起 publish，
然后包就永久留在公开注册表里。

监测逻辑：
  1. npm  — 搜索包名/描述含政务关键词，下载 package.json + .npmignore
            检查文件列表，再下载可疑文件（*.env, *config*, *secret*）
  2. PyPI — 搜索包名/描述含政务关键词，检查 METADATA + 下载 wheel/sdist 文件列表

两个注册表都有公开搜索 API，无需认证。
"""
import hashlib
import json
import io
import os
import re
import sys
import tarfile
import time
import random
import zipfile
from datetime import datetime

import requests
import yaml

sys.path.insert(0, "/app/src")
from alert import send_alert
from utils.retry import retry, PROFILE_API

CFG_PATH  = "/app/config/config.yaml"
SEEN_FILE = "/app/data/npm_seen.json"

import ai_client

_proxy_url = os.environ.get("OUTBOUND_PROXY", "")
PROXY = {"http": _proxy_url, "https": _proxy_url} if _proxy_url else {}
HEADERS = {"User-Agent": "Mozilla/5.0 leak-monitor/1.0"}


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
        json.dump(list(seen)[-10000:], f)


# ── 关键词定义 ────────────────────────────────────────────────────────────────
def _load_keywords() -> list:
    try:
        with open(CFG_PATH) as f:
            return yaml.safe_load(f).get("npm", {}).get("keywords", [])
    except Exception:
        return []

SEARCH_KEYWORDS = _load_keywords()

# 包文件中的敏感文件模式
SENSITIVE_FILE_PATTERNS = re.compile(
    r"(\.env|\.env\.\w+|config\.(yaml|yml|json|toml|ini)|"
    r"application\.(properties|yml)|settings\.py|"
    r"secret|credential|private\.key|id_rsa|\.pem)",
    re.IGNORECASE,
)

# 凭证特征词
CRED_PATTERNS = re.compile(
    r"(password\s*[:=]\s*['\"]?[^\s'\"]{6,}"
    r"|secret\s*[:=]\s*['\"]?[^\s'\"]{8,}"
    r"|api[_-]?key\s*[:=]\s*['\"]?[^\s'\"]{8,}"
    r"|token\s*[:=]\s*['\"]?[^\s'\"]{8,}"
    r"|ACCESS_KEY|SECRET_KEY|DB_PASSWORD)",
    re.IGNORECASE,
)


# ── npm 搜索 ──────────────────────────────────────────────────────────────────
def npm_search(keyword: str) -> list:
    """搜索 npm 包，返回包元数据列表"""
    try:
        r = requests.get(
            "https://registry.npmjs.org/-/v1/search",
            params={"text": keyword, "size": 20},
            headers=HEADERS,
            proxies=PROXY,
            timeout=20,
        )
        if r.status_code == 200:
            return r.json().get("objects", [])
    except Exception as e:
        print(f"[{ts()}] npm search error: {e}")
    return []


def npm_get_files(pkg_name: str, version: str) -> list:
    """获取 npm 包的文件列表（通过 unpkg.com）"""
    try:
        r = requests.get(
            f"https://unpkg.com/{pkg_name}@{version}/?meta",
            headers=HEADERS,
            proxies=PROXY,
            timeout=15,
        )
        if r.status_code == 200:
            data = r.json()
            files = []
            def walk(node, path=""):
                if node.get("type") == "file":
                    files.append(path + "/" + node.get("path", ""))
                for child in node.get("files", []):
                    walk(child, path)
            walk(data)
            return files
    except Exception as e:
        print(f"[{ts()}] npm files error: {e}")
    return []


def npm_fetch_file(pkg_name: str, version: str, file_path: str) -> str:
    """下载 npm 包内的单个文件"""
    try:
        r = requests.get(
            f"https://unpkg.com/{pkg_name}@{version}{file_path}",
            headers=HEADERS,
            proxies=PROXY,
            timeout=15,
        )
        if r.status_code == 200:
            return r.text[:10000]
    except Exception:
        pass
    return ""


# ── PyPI 搜索 ─────────────────────────────────────────────────────────────────
def pypi_search(keyword: str) -> list:
    """通过 PyPI 搜索页面抓取包列表（XML-RPC 已下线）"""
    try:
        r = requests.get(
            "https://pypi.org/search/",
            params={"q": keyword},
            headers={**HEADERS, "Accept": "text/html"},
            proxies=PROXY,
            timeout=15,
        )
        if r.status_code != 200:
            return []
        from html.parser import HTMLParser

        class _Parser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.results, self._cur, self._in = [], {}, None

            def handle_starttag(self, tag, attrs):
                a = dict(attrs)
                if tag == "a" and "package-snippet" in a.get("class", ""):
                    self._cur = {}
                elif tag == "span" and "package-snippet__name" in a.get("class", ""):
                    self._in = "name"
                elif tag == "span" and "package-snippet__description" in a.get("class", ""):
                    self._in = "summary"

            def handle_data(self, data):
                if self._in:
                    self._cur[self._in] = data.strip()

            def handle_endtag(self, tag):
                if tag == "a" and self._cur.get("name"):
                    self.results.append(self._cur)
                    self._cur = {}
                if tag == "span":
                    self._in = None

        p = _Parser()
        p.feed(r.text)
        return p.results[:20]
    except Exception as e:
        print(f"[{ts()}] PyPI search error: {e}")
    return []


def pypi_get_package_info(pkg_name: str) -> dict:
    """获取 PyPI 包详情"""
    try:
        r = requests.get(
            f"https://pypi.org/pypi/{pkg_name}/json",
            headers=HEADERS,
            proxies=PROXY,
            timeout=15,
        )
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return {}


def pypi_check_sdist(pkg_info: dict) -> list:
    """下载 sdist 包，扫描文件列表中的敏感文件，返回可疑文件内容列表"""
    findings = []
    urls = pkg_info.get("urls", [])
    sdist_url = next((u["url"] for u in urls if u.get("packagetype") == "sdist"), None)
    if not sdist_url:
        return findings
    try:
        r = requests.get(sdist_url, headers=HEADERS, proxies=PROXY, timeout=30, stream=True)
        if r.status_code != 200:
            return findings
        content = b""
        for chunk in r.iter_content(65536):
            content += chunk
            if len(content) > 5 * 1024 * 1024:  # 超过 5MB 停止
                break
        tf = tarfile.open(fileobj=io.BytesIO(content), mode="r:gz")
        for member in tf.getmembers():
            if SENSITIVE_FILE_PATTERNS.search(member.name):
                try:
                    f = tf.extractfile(member)
                    if f:
                        text = f.read(5000).decode("utf-8", errors="replace")
                        if CRED_PATTERNS.search(text):
                            findings.append((member.name, text[:2000]))
                except Exception:
                    pass
    except Exception as e:
        print(f"[{ts()}] PyPI sdist error: {e}")
    return findings


# ── AI 分析 ───────────────────────────────────────────────────────────────────
AI_PROMPT = """你是一名网络安全专家，负责"数字重庆"政务系统的敏感信息泄露监控。

在公开的包注册表（npm/PyPI）中发现以下可疑内容，请判断是否存在真实泄露。

包信息：
- 包名: {pkg_name}
- 描述: {description}
- 注册表: {registry}
- 关键词命中: {keyword}
- 可疑文件: {filename}
- 文件内容（前2000字）:
```
{content}
```

判断标准：
1. 凭证是否为真实生产环境值（非占位符/示例）
2. 是否与重庆政务系统有关联（域名/IP/系统名）
3. 风险等级：P0=生产凭证；P1=内网配置；P2=可疑配置；P3=仅关键词

仅返回 JSON：
{{
  "is_leak": true/false,
  "risk_level": "P0|P1|P2|P3",
  "reason": "简要说明（40字内）",
  "confidence": 0.0-1.0
}}"""


def ai_analyze(pkg_name: str, description: str, registry: str,
               keyword: str, filename: str, content: str) -> dict:
    if not ai_client.ai_configured():
        return {"is_leak": True, "risk_level": "P2", "reason": "AI未配置", "confidence": 0.6}

    prompt = AI_PROMPT.format(
        pkg_name=pkg_name, description=description[:200],
        registry=registry, keyword=keyword,
        filename=filename, content=content[:2000],
    )
    try:
        result = ai_client.call_ai(
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            timeout=120,
        )
        ai_client.log_token_usage("npm", result)
        analysis = ai_client.parse_ai_json(result)
        if analysis:
            return analysis
    except Exception as e:
        print(f"[{ts()}] AI error: {e}")
    return {"is_leak": True, "risk_level": "P2", "reason": "AI失败降级", "confidence": 0.6}


# ── 主扫描 ────────────────────────────────────────────────────────────────────
def run_once(seen: set) -> set:
    stats = {"npm": 0, "pypi": 0, "alerted": 0}

    for keyword in SEARCH_KEYWORDS:
        # ── npm ──────────────────────────────────────────────────────────────
        npm_results = npm_search(keyword)
        for obj in npm_results:
            pkg  = obj.get("package", {})
            name = pkg.get("name", "")
            ver  = pkg.get("version", "")
            desc = pkg.get("description", "") or ""
            url  = pkg.get("links", {}).get("npm", f"https://www.npmjs.com/package/{name}")

            uid = hashlib.md5(f"npm:{name}:{ver}".encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)
            stats["npm"] += 1

            # 扫描包文件
            files = npm_get_files(name, ver)
            sensitive = [f for f in files if SENSITIVE_FILE_PATTERNS.search(f)]
            if not sensitive:
                continue

            for fpath in sensitive[:3]:
                content = npm_fetch_file(name, ver, fpath)
                if not content or not CRED_PATTERNS.search(content):
                    continue
                assessment = ai_analyze(name, desc, "npm", keyword, fpath, content)
                risk = assessment.get("risk_level", "P3")
                conf = assessment.get("confidence", 0.0)
                if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
                    continue
                stats["alerted"] += 1
                subject = f"[{risk}] npm/{name}  敏感文件: {fpath}"
                body = (f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
                        f"包: {name}@{ver}\n链接: {url}\n关键词: {keyword}\n"
                        f"文件: {fpath}\n风险: {assessment.get('reason','')}\n"
                        f"内容预览:\n{content[:300]}")
                send_alert("npm泄露监控", subject, body)
                print(f"[{ts()}] !! ALERT npm {risk}: {name}/{fpath}")

        time.sleep(random.uniform(2, 4))

        # ── PyPI ─────────────────────────────────────────────────────────────
        pypi_results = pypi_search(keyword)
        for item in pypi_results:
            name = item.get("name", "") if isinstance(item, dict) else (item[0] if item else "")
            if not name:
                continue

            uid = hashlib.md5(f"pypi:{name}".encode()).hexdigest()
            if uid in seen:
                continue
            seen.add(uid)
            stats["pypi"] += 1

            pkg_info = pypi_get_package_info(name)
            if not pkg_info:
                continue

            findings = pypi_check_sdist(pkg_info)
            for filename, content in findings:
                assessment = ai_analyze(
                    name,
                    pkg_info.get("info", {}).get("summary", ""),
                    "PyPI", keyword, filename, content,
                )
                risk = assessment.get("risk_level", "P3")
                conf = assessment.get("confidence", 0.0)
                if not assessment.get("is_leak") or conf < 0.6 or risk == "P3":
                    continue
                stats["alerted"] += 1
                ver = pkg_info.get("info", {}).get("version", "")
                subject = f"[{risk}] PyPI/{name}  敏感文件: {filename}"
                body = (f"研判模型: {assessment.get('_ai_provider','unknown')}/{assessment.get('_ai_model','unknown')}\n"
                        f"包: {name}@{ver}\n链接: https://pypi.org/project/{name}\n"
                        f"关键词: {keyword}\n文件: {filename}\n"
                        f"风险: {assessment.get('reason','')}\n内容预览:\n{content[:300]}")
                send_alert("PyPI泄露监控", subject, body)
                print(f"[{ts()}] !! ALERT PyPI {risk}: {name}/{filename}")

        time.sleep(random.uniform(2, 4))

    print(f"[{ts()}] npm/PyPI scan done — npm={stats['npm']} pypi={stats['pypi']} alerted={stats['alerted']}")
    return seen


def main():
    cfg       = load_config()
    alert_cfg = cfg.get("alert", {})
    interval_h = cfg.get("npm", {}).get("interval_hours", 24)

    print(f"[{ts()}] npm/PyPI monitor started, interval={interval_h}h")
    print(f"[{ts()}] Keywords: {len(SEARCH_KEYWORDS)}, AI: on ({ai_client.active_model()})")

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
