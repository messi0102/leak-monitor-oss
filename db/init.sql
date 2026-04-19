-- leak-monitor database schema

CREATE SCHEMA IF NOT EXISTS leak_monitor;

-- All findings from every monitor
CREATE TABLE IF NOT EXISTS leak_monitor.findings (
    id          SERIAL PRIMARY KEY,
    file_sha    VARCHAR(64)  NOT NULL,          -- blob SHA / unique content fingerprint
    repo        VARCHAR(255) NOT NULL,
    file_path   TEXT         NOT NULL,
    file_url    TEXT         NOT NULL,
    raw_url     TEXT,
    keyword     VARCHAR(255) NOT NULL,          -- matched search keyword
    query       TEXT,                           -- full search query
    -- AI assessment
    is_leak     BOOLEAN      NOT NULL DEFAULT FALSE,
    risk_level  VARCHAR(4),                     -- P0 / P1 / P2 / P3
    leak_type   VARCHAR(100),                   -- credential / document / ip / internal_architecture
    reason      TEXT,
    confidence  FLOAT        DEFAULT 0,
    -- status
    alerted     BOOLEAN      DEFAULT FALSE,
    reviewed    BOOLEAN      DEFAULT FALSE,
    is_fp       BOOLEAN      DEFAULT FALSE,     -- marked as false positive
    -- timestamps
    found_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    alerted_at  TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS findings_sha_idx     ON leak_monitor.findings (file_sha);
CREATE INDEX        IF NOT EXISTS findings_risk_idx     ON leak_monitor.findings (risk_level, alerted);
CREATE INDEX        IF NOT EXISTS findings_found_at_idx ON leak_monitor.findings (found_at DESC);

-- False-positive suppression list (by file SHA)
CREATE TABLE IF NOT EXISTS leak_monitor.whitelist (
    id         SERIAL PRIMARY KEY,
    file_sha   VARCHAR(64)  NOT NULL UNIQUE,
    repo       VARCHAR(255),
    reason     TEXT,
    added_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- Scan run history
CREATE TABLE IF NOT EXISTS leak_monitor.scan_runs (
    id            SERIAL PRIMARY KEY,
    monitor       VARCHAR(64),
    started_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at   TIMESTAMPTZ,
    queries_run   INT         DEFAULT 0,
    items_found   INT         DEFAULT 0,
    items_new     INT         DEFAULT 0,
    alerts_sent   INT         DEFAULT 0,
    error         TEXT
);

-- AI token consumption per monitor call
CREATE TABLE IF NOT EXISTS leak_monitor.token_usage (
    id               SERIAL PRIMARY KEY,
    monitor          VARCHAR(64),
    provider         VARCHAR(128),
    model            VARCHAR(128),
    input_tokens     INT,
    output_tokens    INT,
    total_tokens     INT,
    success          BOOLEAN,
    recorded_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Asset exposure findings (FOFA / Quake / Shodan)
CREATE TABLE IF NOT EXISTS leak_monitor.asset_findings (
    id           SERIAL PRIMARY KEY,
    uid          VARCHAR(64)  NOT NULL UNIQUE,     -- md5(source:ip:port:risk_type)
    source       VARCHAR(32)  NOT NULL,            -- quake / fofa / shodan
    ip           VARCHAR(64)  NOT NULL,
    port         VARCHAR(16)  NOT NULL,
    domain       TEXT,
    title        TEXT,
    service      VARCHAR(64),
    org          TEXT,
    risk_type    VARCHAR(128),
    risk_level   VARCHAR(4),
    reason       TEXT,
    confidence   FLOAT        DEFAULT 0,
    query        TEXT,
    alerted      BOOLEAN      DEFAULT FALSE,
    found_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    alerted_at   TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS asset_findings_risk_idx     ON leak_monitor.asset_findings (risk_level, alerted);
CREATE INDEX IF NOT EXISTS asset_findings_found_at_idx ON leak_monitor.asset_findings (found_at DESC);

-- Daily aggregated stats (used by daily-report)
CREATE TABLE IF NOT EXISTS leak_monitor.daily_stats (
    id            SERIAL PRIMARY KEY,
    stat_date     DATE        NOT NULL UNIQUE,
    total_found   INT         DEFAULT 0,
    p0_count      INT         DEFAULT 0,
    p1_count      INT         DEFAULT 0,
    p2_count      INT         DEFAULT 0,
    p3_count      INT         DEFAULT 0,
    alerts_sent   INT         DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
