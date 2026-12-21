import hashlib
import os
import psycopg

DB_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://health_admin:change_me_in_env@127.0.0.1:5432/health_advisor",
)


def verify_chain():
    with psycopg.connect(DB_URL) as conn:
        rows = conn.execute(
            """
            SELECT id, user_id, action, payload_summary, event_hash, prev_hash
            FROM audit_logs
            ORDER BY id ASC
            """
        ).fetchall()

    expected_prev = "GENESIS"
    for row_id, user_id, action, payload_summary, event_hash, prev_hash in rows:
        if prev_hash != expected_prev:
            print(
                f"TAMPER DETECTED at row id={row_id}: prev_hash mismatch "
                f"(expected {expected_prev[:12]}..., got {prev_hash[:12]}...)"
            )
            return False

        raw_entry = f"{prev_hash}|{user_id}|{action}|{payload_summary}"
        recomputed = hashlib.sha256(raw_entry.encode("utf-8")).hexdigest()
        if recomputed != event_hash:
            print(
                f"TAMPER DETECTED at row id={row_id}: event_hash mismatch "
                f"(expected {recomputed[:12]}..., got {event_hash[:12]}...)"
            )
            return False

        expected_prev = event_hash

    print(f"AUDIT CHAIN INTACT: {len(rows)} rows verified.")
    return True


if __name__ == "__main__":
    verify_chain()