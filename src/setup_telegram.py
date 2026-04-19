#!/usr/bin/env python3
"""
Interactive Telegram session setup.
Run once to generate a session string, then put it in .env as TELEGRAM_SESSION=...

Usage:
    docker compose run --rm telegram-monitor python3 /app/src/setup_telegram.py
"""
import asyncio
import yaml
from telethon import TelegramClient
from telethon.sessions import StringSession


async def main():
    try:
        cfg = yaml.safe_load(open("/app/config/config.yaml"))
        tg = cfg.get("telegram", {})
    except Exception:
        tg = {}

    api_id = tg.get("api_id") or input("API ID (from https://my.telegram.org/apps): ").strip()
    api_hash = tg.get("api_hash") or input("API Hash: ").strip()
    phone = tg.get("phone") or input("Phone number (+8613800138000): ").strip()

    print("\nConnecting to Telegram...")
    async with TelegramClient(StringSession(), int(api_id), api_hash) as client:
        await client.start(phone=phone)
        session_string = client.session.save()

    print("\n" + "=" * 60)
    print("✅ Session created. Add this line to .env:")
    print()
    print(f"TELEGRAM_SESSION={session_string}")
    print("=" * 60)
    print("\nThen restart: docker compose restart telegram-monitor")


if __name__ == "__main__":
    asyncio.run(main())
