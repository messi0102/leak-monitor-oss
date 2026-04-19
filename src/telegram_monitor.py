#!/usr/bin/env python3
"""
Telegram public channel keyword monitor — no credentials required.

Scrapes https://t.me/s/<channel> (Telegram's public web preview) for new
messages and fires an alert when any configured keyword is found.

Only works on PUBLIC channels (no login needed).
"""
import json
import sys
import time
from datetime import datetime

import requests
import yaml
from bs4 import BeautifulSoup

sys.path.insert(0, "/app/src")
from alert import send_alert

CFG_PATH = "/app/config/config.yaml"
POLL_INTERVAL = 300   # seconds between full scan cycles
STATE_FILE = "/app/data/telegram_last_seen.json"

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}


def ts():
    return datetime.now().strftime("%H:%M:%S")


def load_config():
    with open(CFG_PATH) as f:
        return yaml.safe_load(f)


def load_state() -> dict:
    try:
        return json.load(open(STATE_FILE))
    except Exception:
        return {}


def save_state(state: dict):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f)


def fetch_messages(channel: str) -> list:
    """
    Fetch recent messages from a public Telegram channel via t.me/s/.
    Returns list of {id, text} dicts, ordered oldest-first.
    """
    url = f"https://t.me/s/{channel}"
    try:
        resp = requests.get(url, headers=HEADERS, timeout=20)
        if resp.status_code != 200:
            print(f"[{ts()}] [{channel}] HTTP {resp.status_code}")
            return []
    except Exception as e:
        print(f"[{ts()}] [{channel}] fetch error: {e}")
        return []

    soup = BeautifulSoup(resp.text, "html.parser")
    msgs = []
    for item in soup.select(".tgme_widget_message"):
        msg_id = item.get("data-post", "")
        text_el = item.select_one(".tgme_widget_message_text")
        text = text_el.get_text("\n", strip=True) if text_el else ""
        if msg_id:
            msgs.append({"id": msg_id, "text": text})

    msgs.sort(key=lambda m: m["id"])
    return msgs


def check_channel(channel: str, keywords: list, state: dict,
                  webhook: str, imsg_to: str):
    messages = fetch_messages(channel)
    if not messages:
        return

    last_seen = state.get(channel, "")
    new_last = last_seen
    hit_count = 0

    for msg in messages:
        msg_id = msg["id"]
        text = msg["text"]

        # Skip already-processed messages
        if last_seen and msg_id <= last_seen:
            continue

        if msg_id > new_last:
            new_last = msg_id

        text_lower = text.lower()
        for kw in keywords:
            if kw.lower() in text_lower:
                subject = f"关键字: {kw}  频道: {channel}"
                send_alert("Telegram监控", subject, text[:300])
                hit_count += 1
                break  # one alert per message

    if new_last != last_seen:
        state[channel] = new_last
        save_state(state)

    print(f"[{ts()}] [{channel}] {len(messages)} msgs, {hit_count} hit(s)")


def main():
    cfg = load_config()
    tg = cfg.get("telegram", {})
    alert = cfg.get("alert", {})

    keywords = tg.get("keywords", [])
    channels = tg.get("channels", [])
    webhook = alert.get("imsg_webhook", "")
    imsg_to = alert.get("imsg_to", "")

    if not channels:
        print("No Telegram channels configured. Edit config/config.yaml")
        sys.exit(1)

    if not keywords:
        print("No Telegram keywords configured.")
        sys.exit(1)

    print(f"[{ts()}] Telegram monitor started (web scrape mode, no credentials needed)")
    print(f"[{ts()}] Channels : {channels}")
    print(f"[{ts()}] Keywords : {keywords}")
    print(f"[{ts()}] Interval : {POLL_INTERVAL}s")

    while True:
        state = load_state()
        for channel in channels:
            try:
                check_channel(channel, keywords, state, webhook, imsg_to)
            except Exception as e:
                print(f"[{ts()}] [{channel}] unexpected error: {e}")
            time.sleep(5)   # stagger requests between channels
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
