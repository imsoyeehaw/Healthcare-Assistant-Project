CREATE EXTENSION IF NOT EXISTS vector;

-- Stores per-user sanitized & encrypted health chunks alongside embeddings
CREATE TABLE IF NOT EXISTS health_records (
    id SERIAL PRIMARY KEY,
    user_id TEXT NOT NULL,
    nonce_b64 TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    embedding vector(768),          -- matches nomic-embed-text output dimensions
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Tenant isolation index
CREATE INDEX IF NOT EXISTS idx_health_records_user_id ON health_records(user_id);

-- Append-only, hash-chained audit log
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id TEXT NOT NULL,
    action TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    prev_hash TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);