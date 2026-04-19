# leak-monitor

An automated sensitive information leak monitoring system. It continuously scans code repositories, network assets, paste sites, and messaging channels for leaked credentials, internal architecture, and configuration data related to your target systems.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      leak-monitor                           │
│                                                             │
│  Code Repositories    Network Assets      Other Channels    │
│  ├─ GitHub            ├─ FOFA             ├─ Telegram       │
│  ├─ Gitee             ├─ 360 Quake        ├─ Pastebin       │
│  └─ Alibaba Codeup    └─ Shodan           ├─ Yuque          │
│                                           ├─ npm / PyPI     │
│                                           ├─ Cloud Storage  │
│                                           └─ Dark Web Intel │
│                                                             │
│  ┌─────────────────────────────────────────────────────┐   │
│  │  Static Filter → AI Analysis → Alert                │   │
│  │  (rule-based)    (LLM triage)   (Telegram/Email/    │   │
│  │                                  Webhook)           │   │
│  └─────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────┘
```

Each monitor runs as an independent Docker container. Results are stored in PostgreSQL. A daily summary report is sent at 09:00 each day.

## Requirements

- Docker & Docker Compose
- At least one API key (GitHub Token recommended as a starting point)
- At least one alert channel (Telegram Bot is the easiest)

## Quick Start

**1. Clone and configure**

```bash
git clone https://github.com/yourname/leak-monitor.git
cd leak-monitor

cp .env.example .env
cp config/config.example.yaml config/config.yaml
```

**2. Fill in `.env`**

Minimum required — a GitHub Token and one alert channel:

```bash
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Alert via Telegram Bot (get token from @BotFather)
TELEGRAM_ALERT_BOT_TOKEN=123456789:AAHxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
TELEGRAM_ALERT_CHAT_ID=123456789

# Optional: outbound HTTP/SOCKS proxy for monitors that need it
# (gitee, npm, pastebin — useful if running from a restricted network)
OUTBOUND_PROXY=http://127.0.0.1:7898
```

**3. Fill in `config/config.yaml`**

Define your monitoring targets. See [Configuration](#configuration) below.

**4. Start**

```bash
docker compose up -d
docker compose logs -f smart-monitor   # watch GitHub monitor
```

The first scan starts immediately. Subsequent scans follow the `interval_hours` set in config.

---

## Monitors

| Container | Description | Required Keys |
|---|---|---|
| `smart-monitor` | GitHub code search | `GITHUB_TOKEN` |
| `gitee-monitor` | Gitee code search | — (rate limited without token) |
| `codeup-monitor` | Alibaba Codeup search | `CODEUP_TOKEN` |
| `asset-monitor` | Network asset exposure (FOFA/Quake/Shodan) | Any one of the three |
| `yuque-monitor` | Yuque knowledge base | `YUQUE_SESSION` |
| `npm-monitor` | npm / PyPI package scan | — |
| `pastebin-monitor` | Pastebin keyword monitor | — (uses Tor proxy) |
| `google-monitor` | Google/Bing dork via SearXNG | — (self-hosted search) |
| `cloudpan-monitor` | Chinese cloud storage leak scan | — |
| `darkweb-monitor` | Dark web intel (THN RSS + SearXNG HIBP) | — |
| `telegram-monitor` | Telegram channel monitor | `TELEGRAM_*` (see setup) |
| `daily-report` | Daily summary at 09:00 | — |

Monitors without required keys will skip silently. Start with GitHub + asset monitors for the best signal-to-noise ratio.

---

## Configuration

All monitoring targets are defined in `config/config.yaml`. The system has **no hardcoded keywords** — everything is driven by your config.

### Alert channels

All channels are opt-in. Configure any combination in `config.yaml`:

| Channel | Config key | Notes |
|---|---|---|
| Telegram Bot | `telegram` | Global; `bot_token` + `chat_id` |
| Email (SMTP) | `email` | QQ/163/Gmail/corporate SMTP |
| 钉钉 DingTalk | `dingtalk` | Webhook + optional signature |
| 飞书 Feishu | `feishu` | Group bot webhook |
| 企业微信 WeCom | `wecom` | Group bot webhook, Markdown |
| Server酱 → 微信 | `serverchan` | SendKey from sct.ftqq.com |
| Bark (iOS push) | `bark` | Device Key from Bark app |
| Generic Webhook | `webhook` | Slack / Discord / custom |

```yaml
alert:
  telegram:
    bot_token: "123456:ABC..."
    chat_id: "-1001234567890"

  dingtalk:
    webhook: "https://oapi.dingtalk.com/robot/send?access_token=..."
    secret: "SEC..."          # optional signing key

  feishu:
    webhook: "https://open.feishu.cn/open-apis/bot/v2/hook/..."

  wecom:
    webhook: "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=..."

  serverchan:
    send_key: "SCT..."        # from https://sct.ftqq.com

  bark:
    key: "your-device-key"
    server: "https://api.day.app"   # or self-hosted

  email:
    smtp_host: "smtp.163.com"
    smtp_port: 587
    username: "you@163.com"
    password: "your-auth-code"
    to: "security@yourcompany.com"
```

### GitHub / Gitee / Codeup keywords

```yaml
github:
  interval_hours: 6
  keywords:
    - keyword: '"your-system-name"'   # exact match with quotes
      tag: "SystemName"
      need_anchor: false

    - keyword: '"short-abbr"'         # ambiguous short word
      tag: "System"
      need_anchor: true
      anchor_word: "your-company"     # auto-appended to narrow context

    - keyword: '"internal-domain.com"'
      tag: "Domain"
      need_anchor: false

  # Fixed queries that bypass the keyword builder
  extra_queries:
    - query: '"specific-internal-url.example.com"'
      tag: "InternalURL"
      type: "architecture"

  # Glob patterns — repos matching any pattern are silently skipped
  repo_blacklist:
    - "*iptv*"
    - "*live-tv*"
    - "*m3u*"
    - "*playlist*"
```

`repo_blacklist` accepts standard glob syntax (`*`, `?`). Patterns are matched against both the full repo name (`owner/repo`) and just the repo slug. This is useful for filtering high-volume noise repositories (IPTV lists, media proxies, etc.) that happen to contain your keywords.

Same structure applies to `gitee:` and `codeup:` (repo_blacklist is GitHub-only).

### Network asset monitoring (FOFA / Quake / Shodan)

Define rules once; the system runs them on every platform you have a key for. Each rule can specify platform-specific query syntax independently — platforms with no key are skipped automatically.

```yaml
asset_queries:
  # Domain-anchored: high confidence, known infrastructure
  - query_fofa:    'domain="your-domain.com" && protocol="mongodb"'
    query_quake:   'domain:"your-domain.com" AND service:"mongodb"'
    query_shodan:  'hostname:"your-domain.com" product:"MongoDB"'
    risk_type: "Database Exposed"
    default_risk: "P0"

  - query_fofa:    'domain="your-domain.com" && title="Swagger UI"'
    query_quake:   'domain:"your-domain.com" AND title:"Swagger UI"'
    query_shodan:  'hostname:"your-domain.com" http.title:"Swagger UI"'
    risk_type: "API Docs Exposed"
    default_risk: "P1"

  # Title-based: unique system name — any hit IS the system (P1 baseline)
  - query_quake: 'title:"Your Internal System Name"'
    risk_type: "Government Portal Exposed"
    default_risk: "P1"

  # Title + body anchor: common name that needs geographic/org context (P2 baseline)
  - query_quake: 'title:"Common System Name" AND body:"your-org"'
    risk_type: "Government Portal Exposed"
    default_risk: "P2"

  # Body search: internal URL appearing in third-party pages (architecture leak)
  - query_quake: 'body:"internal-api.your-domain.com"'
    risk_type: "Architecture Exposed"
    default_risk: "P0"

  # Certificate: discover unknown subdomains via TLS cert
  - query_quake: 'cert:"your-domain.com"'
    risk_type: "Certificate Asset"
    default_risk: "P2"
```

**Query strategy guide:**

| Pattern | When to use | Noise level |
|---|---|---|
| `domain:"x.com" AND service:"mongodb"` | Known domain, specific service | Very low |
| `title:"Unique System Name"` | Title is highly specific to your system | Low |
| `title:"Common Name" AND body:"org-name"` | Title alone matches many unrelated systems | Medium |
| `body:"internal-url.your-domain.com"` | Internal URLs exposed on third-party pages | Low |
| `cert:"your-domain.com"` | Discovering unknown subdomains | Medium |

AI triage performs a **two-step assessment** on every asset hit:
1. Is this actually related to your target organization? (filters geographic/name ambiguity)
2. Does it represent a security risk? (P0–P3 classification)

This means `default_risk` is only a hint — the AI can downgrade P0 to no-alert if the asset isn't related to your target.

### Telegram channel monitoring (optional)

```bash
# First-time setup: generate session string
docker compose run --rm telegram-monitor python3 /app/src/setup_telegram.py
# Copy the printed session string into .env → TELEGRAM_SESSION
```

```yaml
telegram:
  api_id: "12345678"
  api_hash: "abcdef1234567890abcdef1234567890"
  phone: "+8613800138000"
  channels:
    - "Dumpeddata"
    - "LeakBase"
    - "databreaches"
  keywords:
    - "your-system-name"
    - "your-domain.com"
```

Enable the container:

```bash
docker compose --profile telegram up -d telegram-monitor
```

---

## AI Triage

Without AI, every keyword hit triggers an alert (high noise). With AI, the system filters false positives through semantic analysis before alerting.

Three provider slots are tried in order — configure at least one.

### Option 1: Kimi OAuth (kimi-for-coding)

Install [kimi-cli](https://github.com/moonshot-ai/kimi-cli) on the host, log in, then point to the credential file:

```bash
# .env
KIMI_CREDS_FILE=/root/.kimi/credentials/kimi-code.json
```

```yaml
# docker-compose.yml — already included in the x-kimi-vol anchor
- ${KIMI_CREDS_FILE}:/kimi/kimi-code.json:rw
```

The OAuth token auto-refreshes — no manual renewal needed.

### Option 2: Any OpenAI-compatible API (primary)

Works with OpenAI, DeepSeek, Moonshot/Kimi, Qwen, GLM, Ollama, and any other `/chat/completions`-compatible service:

```bash
# .env
AI_BASE_URL=https://api.deepseek.com/v1
AI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxx
AI_MODEL=deepseek-chat
```

### Option 3: Fallback provider

Tried automatically if the primary fails:

```bash
# .env
AI_FALLBACK_BASE_URL=https://api.openai.com/v1
AI_FALLBACK_API_KEY=sk-xxxxxxxxxxxxxxxxxxxx
AI_FALLBACK_MODEL=gpt-4o-mini
```

### No AI (not recommended)

Leave all three options unconfigured and the system falls back to keyword-only matching. Expect significant noise.

---

## Risk Levels

| Level | Meaning | Alert |
|---|---|---|
| **P0** | Production credentials / API keys / plaintext passwords | Immediate |
| **P1** | Internal network topology / deployment configs / admin panels | Immediate |
| **P2** | Internal documents / config snippets without direct credentials | Daily report |
| **P3** | Keyword present but no substantive leak | Suppressed |

Only P0/P1 findings with AI confidence ≥ 0.7 trigger real-time alerts. Everything is stored in the database for review.

---

## Database

PostgreSQL with schema `leak_monitor`:

```
findings        — all code/document hits with AI assessment
asset_findings  — network asset exposure hits (FOFA/Quake/Shodan)
whitelist       — false positive suppression (by file SHA)
scan_runs       — scan history and stats per monitor
token_usage     — AI API token consumption per monitor call
daily_stats     — aggregated daily counts (used by daily-report)
```

Query recent high-risk code findings:

```bash
docker exec leak-db psql -U leak -d leakmonitor -c \
  "SELECT risk_level, repo, file_path, reason, found_at
   FROM leak_monitor.findings
   WHERE is_leak = TRUE AND risk_level IN ('P0','P1')
   ORDER BY found_at DESC LIMIT 20;"
```

Query recent asset exposure findings:

```bash
docker exec leak-db psql -U leak -d leakmonitor -c \
  "SELECT risk_level, source, ip, port, domain, reason, found_at
   FROM leak_monitor.asset_findings
   WHERE risk_level IN ('P0','P1')
   ORDER BY found_at DESC LIMIT 20;"
```

Mark a false positive (suppresses future alerts for the same file):

```bash
curl -X POST http://localhost:18081/api/whitelist \
  -H "Content-Type: application/json" \
  -d '{"sha": "abc123...", "reason": "example file in public tutorial"}'
```

---

## File Staleness Filter

To reduce noise from old repositories, the GitHub and Gitee monitors skip files whose last commit is older than **January 1, 2025**. Only recently modified files are sent for AI analysis.

To change the cutoff, edit `_FILE_MIN_COMMIT` in `src/smart_github_monitor.py` and `src/gitee_monitor.py`.

---

## Adding a New Monitor

1. Create `src/your_monitor.py` — follow the pattern of any existing monitor
2. Call `send_alert(title, subject, body)` from `alert.py` for notifications
3. Add a service to `docker-compose.yml`
4. Add your keyword section to `config/config.example.yaml`

---

## License

MIT
