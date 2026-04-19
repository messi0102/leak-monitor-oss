"""
ai_client.py — Multi-provider AI client with automatic fallback.

Provider priority (first configured wins, rest are fallback):

  1. Kimi OAuth  — set KIMI_CREDS_FILE (kimi-cli credential file)
  2. Primary     — set AI_BASE_URL + AI_API_KEY + AI_MODEL
  3. Fallback    — set AI_FALLBACK_BASE_URL + AI_FALLBACK_API_KEY + AI_FALLBACK_MODEL

The Primary / Fallback slots accept any OpenAI-compatible /chat/completions
endpoint.  Examples:

  # OpenAI
  AI_BASE_URL=https://api.openai.com/v1
  AI_API_KEY=sk-...
  AI_MODEL=gpt-4o

  # DeepSeek
  AI_BASE_URL=https://api.deepseek.com/v1
  AI_API_KEY=sk-...
  AI_MODEL=deepseek-chat

  # Kimi / Moonshot (standard API key, no OAuth)
  AI_BASE_URL=https://api.moonshot.cn/v1
  AI_API_KEY=sk-...
  AI_MODEL=moonshot-v1-32k

  # Qwen / Alibaba Cloud
  AI_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
  AI_API_KEY=sk-...
  AI_MODEL=qwen-max

  # Local Ollama
  AI_BASE_URL=http://host.docker.internal:11434/v1
  AI_API_KEY=ollama
  AI_MODEL=llama3
"""

import json
import os
import re

import psycopg2
import requests

import kimi_auth
from utils.retry import retry, PROFILE_AI, PROFILE_DB

DB_DSN = os.environ.get("DB_DSN", "host=leak-db port=5432 dbname=leakmonitor user=leak password=leak")


# ── Build provider list at call time (env vars may change between runs) ────

def _build_providers() -> list[dict]:
    providers = []

    # 1. Kimi OAuth (kimi-for-coding)
    if kimi_auth.get_token():
        providers.append({
            "name":     "kimi-oauth",
            "type":     "kimi",
            "base_url": kimi_auth.BASE_URL,
            "model":    kimi_auth.MODEL,
        })

    # 2. Primary / Fallback OpenAI-compatible
    for prefix in ("AI", "AI_FALLBACK"):
        url   = os.environ.get(f"{prefix}_BASE_URL", "").rstrip("/")
        key   = os.environ.get(f"{prefix}_API_KEY", "")
        model = os.environ.get(f"{prefix}_MODEL", "")
        if url and key and model:
            providers.append({
                "name":     model,
                "type":     "openai",
                "base_url": url,
                "model":    model,
                "api_key":  key,
            })

    return providers


# ── Provider-specific call implementations ─────────────────────────────────

@retry(**PROFILE_AI, exceptions=(requests.RequestException, requests.HTTPError))
def _call_kimi(provider: dict, messages: list, max_tokens: int, timeout: int) -> dict:
    url     = f"{provider['base_url']}/chat/completions"
    headers = kimi_auth.api_headers()
    payload = {
        "model":      provider["model"],
        "messages":   messages,
        "max_tokens": max_tokens,
        "thinking":   kimi_auth.THINKING,
    }
    r = requests.post(url, headers=headers, json=payload, timeout=timeout)
    r.raise_for_status()
    return r.json()


@retry(**PROFILE_AI, exceptions=(requests.RequestException, requests.HTTPError))
def _call_openai(provider: dict, messages: list, max_tokens: int, timeout: int) -> dict:
    url     = f"{provider['base_url']}/chat/completions"
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {provider['api_key']}"}
    payload = {"model": provider["model"], "messages": messages, "max_tokens": max_tokens}
    r = requests.post(url, headers=headers, json=payload, timeout=timeout)
    r.raise_for_status()
    return r.json()


def _extract(data: dict, provider: dict) -> dict:
    usage = data.get("usage") or {}
    msg   = data.get("choices", [{}])[0].get("message", {})
    return {
        "content":           msg.get("content", ""),
        "reasoning_content": msg.get("reasoning_content", ""),
        "model":             data.get("model", provider["model"]),
        "provider":          provider["name"],
        "_usage": {
            "prompt_tokens":     usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "total_tokens":      usage.get("total_tokens"),
        },
    }


# ── JSON parsing with 3-level graceful degradation ─────────────────────────

def parse_ai_json(result: dict) -> dict | None:
    """
    Extract a JSON object from an AI response using 3-level fallback.

    Level 1 — direct parse of the content string.
    Level 2 — extract first {...} block via regex (handles leading/trailing prose).
    Level 3 — strip markdown code fences (```json ... ```) then retry.

    Returns the parsed dict (augmented with _ai_provider and _ai_model),
    or None if all levels fail.
    """
    raw = (result.get("content") or result.get("reasoning_content") or "").strip()
    if not raw:
        return None

    provider_meta = {
        "_ai_provider": result.get("provider", "unknown"),
        "_ai_model":    result.get("model", "unknown"),
    }

    # Level 1: direct parse
    try:
        return {**json.loads(raw), **provider_meta}
    except json.JSONDecodeError:
        pass

    # Level 2: extract first {...} block
    m = re.search(r"\{.*\}", raw, re.DOTALL)
    if m:
        try:
            return {**json.loads(m.group()), **provider_meta}
        except json.JSONDecodeError:
            pass

    # Level 3: strip markdown fences and retry
    stripped = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.MULTILINE).strip()
    m = re.search(r"\{.*\}", stripped, re.DOTALL)
    if m:
        try:
            return {**json.loads(m.group()), **provider_meta}
        except json.JSONDecodeError:
            pass

    print(f"[ai_client] parse_ai_json: all 3 levels failed. raw[:200]={raw[:200]!r}")
    return None


# ── Public API ─────────────────────────────────────────────────────────────

def ai_configured() -> bool:
    """Return True if at least one AI provider is available."""
    return bool(_build_providers())


def active_model() -> str:
    """Return the model name of the first available provider, or empty string."""
    providers = _build_providers()
    return providers[0]["model"] if providers else ""


def call_ai(messages: list, max_tokens: int = 4096, timeout: int = 120) -> dict:
    """
    Call AI providers in priority order, falling back automatically on failure.

    Returns:
        {
            "content": str,
            "reasoning_content": str,
            "model": str,
            "provider": str,
            "_usage": {"prompt_tokens": int, "completion_tokens": int, "total_tokens": int},
        }
    On total failure returns the same shape with empty strings and an "error" key.
    """
    providers = _build_providers()
    if not providers:
        return {
            "content": "", "reasoning_content": "", "model": "", "provider": "",
            "_usage": {},
            "error": (
                "No AI provider configured. "
                "Set KIMI_CREDS_FILE, or AI_BASE_URL + AI_API_KEY + AI_MODEL."
            ),
        }

    last_error = None
    for provider in providers:
        try:
            if provider["type"] == "kimi":
                data = _call_kimi(provider, messages, max_tokens, timeout)
            else:
                data = _call_openai(provider, messages, max_tokens, timeout)
            return _extract(data, provider)
        except Exception as e:
            last_error = f"[{provider['name']}] {e}"
            print(f"[ai_client] provider failed, trying next: {last_error}")

    return {"content": "", "reasoning_content": "", "model": "", "provider": "",
            "_usage": {}, "error": last_error or "All providers failed"}


@retry(**PROFILE_DB, exceptions=(Exception,))
def log_token_usage(monitor: str, result: dict) -> None:
    """Write token consumption to DB. Retries on transient DB errors."""
    usage = result.get("_usage") or {}
    conn  = psycopg2.connect(DB_DSN)
    try:
        with conn.cursor() as cur:
            cur.execute(
                """INSERT INTO leak_monitor.token_usage
                   (monitor, provider, model, input_tokens, output_tokens, total_tokens, success)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (
                    monitor,
                    result.get("provider", ""),
                    result.get("model", ""),
                    usage.get("prompt_tokens"),
                    usage.get("completion_tokens"),
                    usage.get("total_tokens"),
                    "error" not in result,
                ),
            )
        conn.commit()
    finally:
        conn.close()
