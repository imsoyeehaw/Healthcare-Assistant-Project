CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id TEXT NOT NULL,
    action TEXT NOT NULL,
    payload_summary TEXT NOT NULL DEFAULT '',
    event_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);