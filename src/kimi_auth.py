"""
kimi_auth.py — Kimi Code API authentication helper

Reads OAuth token from the kimi-cli credential file and auto-refreshes
before expiry. Mount the host credential file into the container via:

  volumes:
    - ~/.kimi/credentials/kimi-code.json:/kimi/kimi-code.json:rw

Then set in .env:
  KIMI_CREDS_FILE=/kimi/kimi-code.json
"""
import json
import os
import time

import requests

CREDS_FILE  = os.environ.get("KIMI_CREDS_FILE", "/kimi/kimi-code.json")
REFRESH_URL = "https://auth.kimi.com/api/oauth/token"
CLIENT_ID   = "17e5f671-d194-4dfb-9706-5516cb48c098"
DEVICE_ID   = "aeb6371150a24cd1b89e90b9392128d4"

BASE_URL    = "https://api.kimi.com/coding/v1"
MODEL       = "kimi-for-coding"
UA          = "KimiCLI/1.35.0"
MSH_HEADERS = {
    "X-Msh-Platform":  "kimi_cli",
    "X-Msh-Version":   "1.35.0",
    "X-Msh-Device-Id": DEVICE_ID,
}

# kimi-for-coding requires thinking mode; omitting it causes a temperature error
THINKING = {"type": "enabled", "budget_tokens": 3000}


def _load() -> dict:
    try:
        with open(CREDS_FILE) as f:
            return json.load(f)
    except Exception:
        return {}


def _save(creds: dict):
    try:
        with open(CREDS_FILE, "w") as f:
            json.dump(creds, f)
    except Exception:
        pass


def _do_refresh(refresh_token: str) -> dict | None:
    try:
        r = requests.post(
            REFRESH_URL,
            data={
                "client_id":     CLIENT_ID,
                "grant_type":    "refresh_token",
                "refresh_token": refresh_token,
            },
            headers={"User-Agent": UA, **MSH_HEADERS},
            timeout=30,
        )
        if r.status_code == 200:
            p = r.json()
            return {
                "access_token":  p["access_token"],
                "refresh_token": p.get("refresh_token", refresh_token),
                "expires_at":    time.time() + float(p.get("expires_in", 900)),
                "expires_in":    float(p.get("expires_in", 900)),
                "scope":         p.get("scope", "kimi-code"),
                "token_type":    "Bearer",
            }
    except Exception as e:
        print(f"[kimi_auth] refresh error: {e}")
    return None


def get_token() -> str:
    """Return a valid access token, refreshing automatically if < 5 min left."""
    creds = _load()
    expires_at = float(creds.get("expires_at", 0))

    if creds.get("access_token") and time.time() < expires_at - 300:
        return creds["access_token"]

    rt = creds.get("refresh_token", "")
    if rt:
        new = _do_refresh(rt)
        if new:
            _save(new)
            return new["access_token"]

    return creds.get("access_token", "")


def api_headers() -> dict:
    """Return the full HTTP headers required for Kimi API calls."""
    return {
        "Authorization": f"Bearer {get_token()}",
        "Content-Type":  "application/json",
        "User-Agent":    UA,
        **MSH_HEADERS,
    }
