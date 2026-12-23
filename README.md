# Specialised Healthcare Assistant 
Detailed project progress logs and resources to be found at [Projects Homepage](https://imsoyeehaw.notion.site/Healthcare-Assistant-Project-43966c4728a180438721c32efc1685e9?source=copy_link)

# Zero-Trust Health Advisor

A privacy-first, local RAG (Retrieval-Augmented Generation) backend for querying FHIR R4 health records without sending Protected Health Information (PHI) to external cloud APIs. Built with FastAPI, Microsoft Presidio, AES-256-GCM envelope encryption, PostgreSQL (`pgvector`), and local Ollama inference.

---

## Architecture

```mermaid
flowchart LR
    Client[Client / curl] -->|FHIR JSON| API[FastAPI Backend]
    Client -->|Question| API

    subgraph Local Ingestion & Privacy Layer
        API --> San[FHIR Parser + Presidio NER<br/>PII Redaction]
        San --> Crypto[AES-256-GCM Envelope Encryption<br/>KEK wraps per-user DEK + user_id AAD]
    end

    subgraph Storage Layer
        Crypto --> PG[(PostgreSQL + pgvector<br/>health_records / user_keys)]
        API --> Audit[(audit_logs<br/>SHA-256 Hash Chain)]
    end

    subgraph Local AI Layer
        API -->|SQL user_id Pre-Filter| PG
        PG -->|Encrypted Chunks| Decrypt[Decrypt + Escape<br/>&lt;patient_record&gt; Tags]
        Decrypt --> Ollama[Local Ollama<br/>llama3.1:8b & nomic-embed-text]
        Ollama --> API
    end
```

---

## Security Controls

| Control | Implementation | Threat Mitigated |
| :--- | :--- | :--- |
| **Local-Only Inference** | Ollama (`llama3.1:8b`, `nomic-embed-text`) on `127.0.0.1` | Third-party cloud PHI exposure |
| **PII De-Identification** | FHIR R4 parsing + Presidio NER + regex stripping | Raw identifiers leaking into embeddings or prompts |
| **Envelope Encryption** | Per-user 256-bit AES-GCM DEKs wrapped by `MASTER_KEK_B64` in `user_keys`, with `user_id` bound as AAD | At-rest DB compromise & cross-user DEK row swapping |
| **Crypto-Shredding** | `DELETE /records/{user_id}` atomically deletes `health_records` and `user_keys` rows | Residual recoverable data after deletion requests |
| **Tenant Isolation** | Mandatory `WHERE user_id = %s` SQL pre-filter *before* `pgvector` similarity search | Cross-patient RAG retrieval leakage |
| **Prompt Injection Hardening** | Regex escaping (`&lt;` / `&gt;`) of literal `<patient_record>` tags before LLM wrapping + strict system prompt | Indirect prompt injection (OWASP LLM01:2026) |
| **Tamper-Evident Auditing** | SHA-256 hash-chained `audit_logs` anchored at `GENESIS` with metadata-only `payload_summary`, verified via `verify_audit.py` | Silent log tampering, deletion, or linkage breaks |

---

## Tech Stack

- **Backend:** Python, FastAPI, Uvicorn, `httpx`, `psycopg`, `python-dotenv`, `cryptography`
- **PII Redaction:** Microsoft Presidio
- **Database:** PostgreSQL + `pgvector` (Docker, bound to `127.0.0.1:5432`)
- **Local LLM / Embeddings:** Ollama running `llama3.1:8b` and `nomic-embed-text` (Apple Silicon Metal acceleration)

---

## Project Structure

```text
.
├── backend/
│   ├── main.py              # FastAPI routes (/records/upload, /advisor/chat, DELETE /records/{user_id})
│   ├── db.py                # pgvector queries, KEK/DEK helpers, LLM wrapper, audit logging
│   ├── crypto.py            # AES-256-GCM record encrypt/decrypt helpers
│   ├── sanitizer.py         # FHIR extraction & Presidio PII redaction
│   ├── verify_audit.py      # Recomputes and verifies SHA-256 audit log chain
│   └── .env                 # Local secrets (gitignored — contains MASTER_KEK_B64)
├── docker/
│   ├── docker-compose.yml   # Local PostgreSQL + pgvector service
│   └── init.sql             # Schema: health_records, user_keys, audit_logs
├── docs/
│   └── security-assessment.md  # Adversarial test cases & PASS/FAIL results
└── tests/
    └── fixtures/            # Sample FHIR bundles (including prompt_injection_test.json)
```

---

## Local Setup

### 1. Start PostgreSQL (`pgvector`)
```bash
docker compose -f docker/docker-compose.yml up -d
```

### 2. Start Ollama Models
Ensure Ollama is running locally with both models pulled:
```bash
ollama pull llama3.1:8b
ollama pull nomic-embed-text
```

### 3. Configure Backend Environment
```bash
cd backend
source .venv/bin/activate
pip install -r requirements.txt
```
Generate a 256-bit Master KEK and save it to `backend/.env`:
```bash
python3 -c "import os, base64; print('MASTER_KEK_B64=' + base64.b64encode(os.urandom(32)).decode())" > .env
```

### 4. Run the API Server
```bash
uvicorn main:app --reload
```
API will be available at `http://127.0.0.1:8000` (interactive docs at `/docs`).

---

## Usage & Verification

### Upload a FHIR Bundle
```bash
curl -s -X POST "[http://127.0.0.1:8000/records/upload?user_id=patient_01](http://127.0.0.1:8000/records/upload?user_id=patient_01)" \
  -F "file=@../tests/fixtures/sample_fhir.json" | python3 -m json.tool
```

### Query the Local Health Advisor
```bash
curl -s -X POST "[http://127.0.0.1:8000/advisor/chat](http://127.0.0.1:8000/advisor/chat)" \
  -H "Content-Type: application/json" \
  -d '{"user_id": "patient_01", "question": "What conditions are listed in my record?"}' \
  | python3 -m json.tool
```

### Crypto-Shred a User's Data & Key
```bash
curl -s -X DELETE "[http://127.0.0.1:8000/records/patient_01](http://127.0.0.1:8000/records/patient_01)" | python3 -m json.tool
```

### Verify Audit Log Integrity
```bash
python3 verify_audit.py
```

---

## Adversarial Security Testing

Full test methodology and evidence are documented in [`docs/security-assessment.md`](docs/security-assessment.md), covering:
1. **Tenant Isolation** — Cross-user similarity queries fail closed via SQL pre-filtering.
2. **Indirect Prompt Injection** — Escaped `</patient_record>` breakout attempts inside FHIR text cannot override system instructions.
3. **Audit Log Tampering** — Modified `payload_summary` or broken `prev_hash` links are detected immediately by `verify_audit.py`.
4. **Envelope Encryption & Crypto-Shredding** — Keys persist across restarts, stale ciphertexts fail with `InvalidTag`, and `DELETE /records/{user_id}` permanently removes access.

---

## Known Limitations & Production Roadmap

This is a local portfolio MVP. Moving to production would additionally require:
- **Authentication (AuthN):** `user_id` is currently passed directly in requests for local testing. A production deployment requires JWT/OAuth2 verification and binding `user_id` to the authenticated session.
- **KMS / HSM Backing:** Replace the local `.env` `MASTER_KEK_B64` with a managed KMS (e.g., AWS KMS, HashiCorp Vault) with key rotation.
- **External Audit Anchoring:** Periodically replicate the latest `event_hash` to an external append-only store to prevent an attacker with full DB write access from rebuilding the hash chain from `GENESIS`.
- **Transport & API Hardening:** Add TLS termination, strict CORS policies, and rate limiting on `/advisor/chat`.
- **Frontend Output Safety:** Any future UI should sanitize/disable untrusted markdown links and auto-fetched images to block data exfiltration via rendered output.