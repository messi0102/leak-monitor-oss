"""
retry.py — Exponential backoff retry decorator with named profiles.

Usage:
    from utils.retry import retry, PROFILE_API, PROFILE_AI, PROFILE_DB

    @retry(**PROFILE_API)
    def call_github(...): ...

    # or inline
    @retry(max_attempts=3, base_delay=5, max_delay=60, exceptions=(requests.RequestException,))
    def call_ai(...): ...
"""

import functools
import time
import logging

log = logging.getLogger(__name__)

# ── Named profiles ─────────────────────────────────────────────────────────

PROFILE_API = dict(   # External APIs: GitHub, FOFA, Quake, Shodan, Telegram
    max_attempts=5,
    base_delay=2.0,
    max_delay=30.0,
    backoff=2.0,
)

PROFILE_AI = dict(    # LLM providers: slower to recover, fewer retries
    max_attempts=3,
    base_delay=5.0,
    max_delay=60.0,
    backoff=2.0,
)

PROFILE_DB = dict(    # Database writes: fast recovery expected
    max_attempts=5,
    base_delay=1.0,
    max_delay=10.0,
    backoff=2.0,
)


# ── Decorator ──────────────────────────────────────────────────────────────

def retry(
    max_attempts: int = 3,
    base_delay: float = 1.0,
    max_delay: float = 60.0,
    backoff: float = 2.0,
    exceptions: tuple = (Exception,),
    on_retry=None,          # optional callable(attempt, exc, delay)
):
    """
    Retry decorator with exponential backoff.

    Args:
        max_attempts: Total attempts (including first try).
        base_delay:   Seconds to wait after first failure.
        max_delay:    Cap on wait time between retries.
        backoff:      Multiplier applied each retry.
        exceptions:   Tuple of exception types that trigger a retry.
        on_retry:     Optional hook called before each retry.
    """
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            delay = base_delay
            for attempt in range(1, max_attempts + 1):
                try:
                    return fn(*args, **kwargs)
                except exceptions as exc:
                    if attempt == max_attempts:
                        raise
                    wait = min(delay, max_delay)
                    if on_retry:
                        on_retry(attempt, exc, wait)
                    else:
                        log.warning(
                            "[retry] %s attempt %d/%d failed: %s — retrying in %.1fs",
                            fn.__name__, attempt, max_attempts, exc, wait,
                        )
                    time.sleep(wait)
                    delay *= backoff
        return wrapper
    return decorator
