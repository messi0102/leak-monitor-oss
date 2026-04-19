#!/usr/bin/env python3
"""每日监控报告：统计扫描量、token 消耗，发现异常推送告警。"""
import os
import sys
from datetime import datetime, timezone

import psycopg2
import yaml

sys.path.insert(0, "/app/src")
from alert import send_alert

CFG_PATH = "/app/config/config.yaml"
DB_DSN   = os.environ.get("DB_DSN", "host=leak-db port=5432 dbname=leakmonitor user=leak password=leak")

THRESHOLD_AI_ERRORS  = 5
THRESHOLD_TOKENS     = 500_000
THRESHOLD_SCAN_HOURS = 30


def _query(conn, sql, params=()) -> list:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


def fetch_stats() -> dict:
    conn = psycopg2.connect(DB_DSN)
    try:
        rows = _query(conn, "SELECT * FROM leak_monitor.daily_stats WHERE day = CURRENT_DATE")
        daily = rows[0] if rows else {}
        rows2 = _query(conn, "SELECT COUNT(*) AS cnt FROM leak_monitor.token_usage WHERE ts >= CURRENT_DATE AND NOT success")
        ai_errors = rows2[0]["cnt"] if rows2 else 0
        rows3 = _query(conn, "SELECT MAX(started_at) AS last_run FROM leak_monitor.scan_runs")
        last_scan = rows3[0]["last_run"] if rows3 else None
        rows4 = _query(conn, """
            SELECT COUNT(*) AS cnt FROM leak_monitor.findings
            WHERE found_at >= CURRENT_DATE AND is_leak = TRUE AND risk_level IN ('P0','P1')
        """)
        high_risk = rows4[0]["cnt"] if rows4 else 0
    finally:
        conn.close()
    return {"daily": daily, "ai_errors": ai_errors, "last_scan": last_scan, "high_risk": high_risk}


def check_alerts(data: dict) -> list[str]:
    alerts = []
    daily = data["daily"]
    if data["ai_errors"] > THRESHOLD_AI_ERRORS:
        alerts.append(f"AI errors today: {data['ai_errors']} (>{THRESHOLD_AI_ERRORS})")
    total_tokens = daily.get("total_tokens") or 0
    if total_tokens > THRESHOLD_TOKENS:
        alerts.append(f"Token usage high: {total_tokens:,} (>{THRESHOLD_TOKENS:,})")
    last = data["last_scan"]
    if last is None:
        alerts.append("No scan records found — monitors may be down")
    else:
        now = datetime.now(tz=last.tzinfo if last.tzinfo else timezone.utc)
        hours_ago = (now - last).total_seconds() / 3600
        if hours_ago > THRESHOLD_SCAN_HOURS:
            alerts.append(f"Scan stale: last run {hours_ago:.1f}h ago (>{THRESHOLD_SCAN_HOURS}h)")
    if data["high_risk"] > 0:
        alerts.append(f"New high-risk findings today: {data['high_risk']} P0/P1 — review immediately")
    return alerts


def format_report(data: dict, alerts: list[str]) -> str:
    daily   = data["daily"]
    last    = data["last_scan"]
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    if last:
        now = datetime.now(tz=last.tzinfo if last.tzinfo else timezone.utc)
        scan_ago = f"{(now - last).total_seconds() / 3600:.1f}h ago"
    else:
        scan_ago = "no record"

    lines = [
        f"LeakMonitor Daily Report  {now_str}",
        "-" * 40,
        f"Scans: {daily.get('scans_run', 0)}  Hits: {daily.get('items_new', 0)}  Alerts: {daily.get('alerts_sent', 0)}",
        f"P0/P1 findings today: {data['high_risk']}",
        f"AI calls: {daily.get('ai_calls', 0)}  Errors: {data['ai_errors']}",
        f"Tokens: in={daily.get('input_tokens', 0):,}  out={daily.get('output_tokens', 0):,}",
        f"Last scan: {scan_ago}",
        "-" * 40,
    ]
    if alerts:
        lines.append("ACTION REQUIRED:")
        for a in alerts:
            lines.append(f"  * {a}")
    else:
        lines.append("All clear — no issues detected.")
    return "\n".join(lines)


def main() -> int:
    data   = fetch_stats()
    alerts = check_alerts(data)
    report = format_report(data, alerts)
    print(report)
    send_alert("LeakMonitor Daily Report", f"Daily Report {datetime.now().strftime('%Y-%m-%d')}", report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
