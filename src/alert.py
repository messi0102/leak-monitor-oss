#!/usr/bin/env python3
"""
Multi-channel alert adapter.

Supported channels:
  Global    : Telegram Bot, Email (SMTP), Generic Webhook
  China     : DingTalk (钉钉), Feishu (飞书), WeCom (企业微信),
              ServerChan (Server酱→微信), Bark (iOS push)

All channels are opt-in. Configure any combination in config.yaml alert section.
"""
import base64
import hashlib
import hmac
import os
import smtplib
import ssl
import time
import urllib.parse
from email.mime.text import MIMEText

import requests
import yaml

CFG_PATH = "/app/config/config.yaml"


def _load_cfg() -> dict:
    try:
        with open(CFG_PATH) as f:
            return yaml.safe_load(f).get("alert", {})
    except Exception:
        return {}


# ── Telegram ───────────────────────────────────────────────────────────────

def _send_telegram(cfg: dict, title: str, subject: str, body: str) -> bool:
    token   = cfg.get("bot_token") or os.environ.get("TELEGRAM_ALERT_BOT_TOKEN", "")
    chat_id = cfg.get("chat_id")   or os.environ.get("TELEGRAM_ALERT_CHAT_ID", "")
    if not token or not chat_id:
        return False
    text = f"[{title}] {subject}\n\n{body}"
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text},
            timeout=15,
        )
        return r.ok
    except Exception as e:
        print(f"[alert] Telegram error: {e}")
        return False


# ── Email ──────────────────────────────────────────────────────────────────

def _send_email(cfg: dict, title: str, subject: str, body: str) -> bool:
    host = cfg.get("smtp_host", "")
    port = int(cfg.get("smtp_port", 587))
    user = cfg.get("username") or os.environ.get("SMTP_USERNAME", "")
    pwd  = cfg.get("password") or os.environ.get("SMTP_PASSWORD", "")
    to   = cfg.get("to", user)
    if not host or not user:
        return False
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = f"[{title}] {subject}"
    msg["From"]    = user
    msg["To"]      = to
    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(host, port) as s:
            s.ehlo()
            s.starttls(context=ctx)
            s.login(user, pwd)
            s.sendmail(user, [to], msg.as_bytes())
        return True
    except Exception as e:
        print(f"[alert] Email error: {e}")
        return False


# ── DingTalk 钉钉 ──────────────────────────────────────────────────────────

def _dingtalk_sign(secret: str) -> tuple[str, str]:
    """Return (timestamp_ms, sign) for DingTalk webhook signature verification."""
    ts  = str(round(time.time() * 1000))
    raw = f"{ts}\n{secret}".encode()
    sig = base64.b64encode(
        hmac.new(secret.encode(), raw, digestmod=hashlib.sha256).digest()
    ).decode()
    return ts, urllib.parse.quote_plus(sig)


def _send_dingtalk(cfg: dict, title: str, subject: str, body: str) -> bool:
    url    = cfg.get("webhook") or os.environ.get("DINGTALK_WEBHOOK", "")
    secret = cfg.get("secret")  or os.environ.get("DINGTALK_SECRET", "")
    if not url:
        return False
    if secret:
        ts, sign = _dingtalk_sign(secret)
        url = f"{url}&timestamp={ts}&sign={sign}"
    content = f"【{title}】{subject}\n\n{body}"
    payload = {
        "msgtype": "text",
        "text":    {"content": content},
        "at":      {"isAtAll": False},
    }
    try:
        r = requests.post(url, json=payload, timeout=15)
        ok = r.ok and r.json().get("errcode", -1) == 0
        if not ok:
            print(f"[alert] DingTalk error: {r.text}")
        return ok
    except Exception as e:
        print(f"[alert] DingTalk error: {e}")
        return False


# ── Feishu 飞书 ────────────────────────────────────────────────────────────

def _send_feishu(cfg: dict, title: str, subject: str, body: str) -> bool:
    url = cfg.get("webhook") or os.environ.get("FEISHU_WEBHOOK", "")
    if not url:
        return False
    payload = {
        "msg_type": "post",
        "content": {
            "post": {
                "zh_cn": {
                    "title": f"[{title}] {subject}",
                    "content": [[{"tag": "text", "text": body}]],
                }
            }
        },
    }
    try:
        r = requests.post(url, json=payload, timeout=15)
        ok = r.ok and r.json().get("code", -1) == 0
        if not ok:
            print(f"[alert] Feishu error: {r.text}")
        return ok
    except Exception as e:
        print(f"[alert] Feishu error: {e}")
        return False


# ── WeCom 企业微信 ─────────────────────────────────────────────────────────

def _send_wecom(cfg: dict, title: str, subject: str, body: str) -> bool:
    url = cfg.get("webhook") or os.environ.get("WECOM_WEBHOOK", "")
    if not url:
        return False
    content = f"**[{title}] {subject}**\n{body}"
    payload = {"msgtype": "markdown", "markdown": {"content": content}}
    try:
        r = requests.post(url, json=payload, timeout=15)
        ok = r.ok and r.json().get("errcode", -1) == 0
        if not ok:
            print(f"[alert] WeCom error: {r.text}")
        return ok
    except Exception as e:
        print(f"[alert] WeCom error: {e}")
        return False


# ── ServerChan Server酱 (→微信) ────────────────────────────────────────────

def _send_serverchan(cfg: dict, title: str, subject: str, body: str) -> bool:
    key = cfg.get("send_key") or os.environ.get("SERVERCHAN_KEY", "")
    if not key:
        return False
    desp  = f"**{subject}**\n\n{body}"
    short = subject[:100]
    try:
        r = requests.post(
            f"https://sctapi.ftqq.com/{key}.send",
            data={"title": f"[{title}] {short}", "desp": desp},
            timeout=15,
        )
        ok = r.ok and r.json().get("code", -1) == 0
        if not ok:
            print(f"[alert] ServerChan error: {r.text}")
        return ok
    except Exception as e:
        print(f"[alert] ServerChan error: {e}")
        return False


# ── Bark (iOS push) ────────────────────────────────────────────────────────

def _send_bark(cfg: dict, title: str, subject: str, body: str) -> bool:
    key      = cfg.get("key")       or os.environ.get("BARK_KEY", "")
    server   = cfg.get("server", "https://api.day.app").rstrip("/")
    if not key:
        return False
    try:
        r = requests.post(
            f"{server}/push",
            json={
                "device_key": key,
                "title":      f"[{title}] {subject}",
                "body":       body[:500],
                "sound":      "alarm",
                "group":      title,
            },
            timeout=15,
        )
        ok = r.ok and r.json().get("code", -1) == 200
        if not ok:
            print(f"[alert] Bark error: {r.text}")
        return ok
    except Exception as e:
        print(f"[alert] Bark error: {e}")
        return False


# ── Generic webhook (Slack / Discord / custom) ─────────────────────────────

def _send_webhook(cfg: dict, title: str, subject: str, body: str) -> bool:
    url = cfg.get("url") or os.environ.get("ALERT_WEBHOOK_URL", "")
    if not url:
        return False
    text = f"[{title}] {subject}\n\n{body}"
    fmt  = cfg.get("format", "generic")
    if fmt == "slack":
        payload = {"text": text}
    elif fmt == "discord":
        payload = {"content": text[:2000]}
    else:
        payload = {"text": text}
    try:
        r = requests.post(url, json=payload, timeout=15)
        return r.ok
    except Exception as e:
        print(f"[alert] Webhook error: {e}")
        return False


# ── Public API ─────────────────────────────────────────────────────────────

_SENDERS = [
    ("telegram",   _send_telegram),
    ("email",      _send_email),
    ("dingtalk",   _send_dingtalk),
    ("feishu",     _send_feishu),
    ("wecom",      _send_wecom),
    ("serverchan", _send_serverchan),
    ("bark",       _send_bark),
    ("webhook",    _send_webhook),
]


def send_alert(title: str, subject: str, body: str) -> bool:
    """Send alert to all configured channels. Returns True if at least one succeeds."""
    cfg  = _load_cfg()
    sent = False
    for key, fn in _SENDERS:
        if cfg.get(key):
            sent |= fn(cfg[key], title, subject, body)
    if not sent:
        print(f"[alert] no channel configured — {subject}")
    return sent
