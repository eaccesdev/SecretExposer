-- SecretExposer — Distributed Scanning, Validation & Correlation Schema

-- ── Job Queue for Distributed Scanning ──
CREATE TABLE IF NOT EXISTS job_queue (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    job_type        TEXT    NOT NULL DEFAULT 'search_query',  -- search_query, validate_secret, file_fetch
    payload         TEXT    NOT NULL,     -- JSON: {"query": "...", "secret_type": "...", ...}
    priority        INTEGER NOT NULL DEFAULT 5,  -- 1=highest, 10=lowest
    status          TEXT    NOT NULL DEFAULT 'pending',  -- pending, claimed, running, completed, failed
    worker_id       TEXT,                -- which worker claimed this
    claimed_at      TEXT,
    completed_at    TEXT,
    result          TEXT,                -- JSON result or error message
    retry_count     INTEGER NOT NULL DEFAULT 0,
    max_retries     INTEGER NOT NULL DEFAULT 3,
    created_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE(job_type, payload)
);

CREATE INDEX IF NOT EXISTS idx_jobs_status ON job_queue(status, priority);
CREATE INDEX IF NOT EXISTS idx_jobs_worker ON job_queue(worker_id, status);

-- ── Validation Results ──
CREATE TABLE IF NOT EXISTS validation_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_id       INTEGER NOT NULL REFERENCES secrets(id),
    is_live         INTEGER NOT NULL DEFAULT 0,  -- 1 = live, 0 = dead/revoked
    validation_type TEXT    NOT NULL,     -- api_check, http_probe, format_only
    response_info   TEXT,                -- JSON: {"status_code": 200, "identity": "...", ...}
    validated_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    expires_at      TEXT,                -- when to re-validate
    UNIQUE(secret_id, validation_type)
);

CREATE INDEX IF NOT EXISTS idx_validation_secret ON validation_results(secret_id);
CREATE INDEX IF NOT EXISTS idx_validation_live ON validation_results(is_live);

-- ── Cross-Repo Correlation ──
CREATE TABLE IF NOT EXISTS secret_occurrences (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_hash     TEXT    NOT NULL,
    source_repo     TEXT    NOT NULL,
    source_file     TEXT,
    source_url      TEXT,
    author          TEXT,                -- GitHub username who committed this
    first_seen_at   TEXT    NOT NULL DEFAULT (datetime('now')),
    last_seen_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE(secret_hash, source_repo, source_file)
);

CREATE INDEX IF NOT EXISTS idx_occurrences_hash ON secret_occurrences(secret_hash);
CREATE INDEX IF NOT EXISTS idx_occurrences_repo ON secret_occurrences(source_repo);
CREATE INDEX IF NOT EXISTS idx_occurrences_author ON secret_occurrences(author);

-- ── Author Tracking ──
CREATE TABLE IF NOT EXISTS leaker_profiles (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    github_username TEXT    NOT NULL UNIQUE,
    total_leaks     INTEGER NOT NULL DEFAULT 0,
    unique_secrets  INTEGER NOT NULL DEFAULT 0,
    repos_affected  INTEGER NOT NULL DEFAULT 0,
    severity_score  REAL    NOT NULL DEFAULT 0.0,  -- weighted severity sum
    first_leak_at   TEXT    NOT NULL DEFAULT (datetime('now')),
    last_leak_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_leakers_username ON leaker_profiles(github_username);
CREATE INDEX IF NOT EXISTS idx_leakers_score ON leaker_profiles(severity_score DESC);

-- ── Smart Query Tracking ──
CREATE TABLE IF NOT EXISTS query_performance (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    query           TEXT    NOT NULL UNIQUE,
    times_used      INTEGER NOT NULL DEFAULT 0,
    secrets_found   INTEGER NOT NULL DEFAULT 0,
    hit_rate        REAL    NOT NULL DEFAULT 0.0,   -- secrets_found / times_used
    last_used_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    cooldown_until  TEXT                             -- query rotation cooldown
);

CREATE INDEX IF NOT EXISTS idx_query_perf_hitrate ON query_performance(hit_rate DESC);
CREATE INDEX IF NOT EXISTS idx_query_perf_cooldown ON query_performance(cooldown_until);
