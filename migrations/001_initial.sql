-- SecretExposer — Initial Schema
-- Tracks discovered secrets, chats, notifications, and scan state.

CREATE TABLE IF NOT EXISTS secrets (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_type     TEXT    NOT NULL,  -- telegram, aws, github_pat, slack, discord, unknown
    secret_hash     TEXT    NOT NULL,  -- SHA-256 hex digest (for dedup)
    secret_value    TEXT,              -- stored only for telegram tokens (needed for API calls)
    source_url      TEXT,              -- full URL to the file on GitHub
    source_repo     TEXT,              -- owner/repo
    source_file     TEXT,              -- file path within the repo
    source_line     INTEGER,           -- line number
    source_context  TEXT,              -- surrounding text snippet
    first_seen_at   TEXT    NOT NULL DEFAULT (datetime('now')),
    last_seen_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    status          TEXT    NOT NULL DEFAULT 'active',  -- active, revoked, notified
    UNIQUE(secret_hash)
);

CREATE TABLE IF NOT EXISTS chats (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_id       INTEGER NOT NULL REFERENCES secrets(id),
    chat_id         INTEGER NOT NULL,
    title           TEXT    NOT NULL DEFAULT '',
    chat_type       TEXT    NOT NULL DEFAULT 'unknown',
    username        TEXT    NOT NULL DEFAULT '',
    member_count    INTEGER NOT NULL DEFAULT 0,
    description     TEXT    NOT NULL DEFAULT '',
    discovered_at   TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE(secret_id, chat_id)
);

CREATE TABLE IF NOT EXISTS notifications (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    secret_id       INTEGER NOT NULL REFERENCES secrets(id),
    channel         TEXT    NOT NULL,  -- telegram, github_issue
    target          TEXT    NOT NULL,  -- chat_id or issue URL
    sent_at         TEXT    NOT NULL DEFAULT (datetime('now')),
    success         INTEGER NOT NULL DEFAULT 0,
    error           TEXT    NOT NULL DEFAULT '',
    message_id      TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scan_state (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    query                   TEXT    NOT NULL UNIQUE,
    last_page               INTEGER NOT NULL DEFAULT 0,
    last_result_indexed_at  TEXT,
    last_run_at             TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Indexes for common queries
CREATE INDEX IF NOT EXISTS idx_secrets_hash ON secrets(secret_hash);
CREATE INDEX IF NOT EXISTS idx_secrets_status ON secrets(status);
CREATE INDEX IF NOT EXISTS idx_secrets_type ON secrets(secret_type);
CREATE INDEX IF NOT EXISTS idx_notifications_secret ON notifications(secret_id);
CREATE INDEX IF NOT EXISTS idx_chats_secret ON chats(secret_id);
CREATE INDEX IF NOT EXISTS idx_scan_state_query ON scan_state(query);
