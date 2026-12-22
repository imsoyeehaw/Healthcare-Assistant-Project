CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_summary TEXT NOT NULL DEFAULT '',
    event_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS user_keys (
    user_id TEXT PRIMARY KEY,
    wrapped_dek_b64 TEXT NOT NULL,
    dek_nonce_b64 TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);