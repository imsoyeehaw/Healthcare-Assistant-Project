# Specialised Healthcare Assistant 
Detailed project progress logs and resources to be found at [Projects Homepage](https://imsoyeehaw.notion.site/Healthcare-Assistant-Project-43966c4728a180438721c32efc1685e9?source=copy_link)
## Backend info

The backend is a **privacy-first ingestion pipeline** built with **FastAPI**. Rather than sending raw medical records directly to storage or an LLM, every uploaded file passes through strict validation, layered PII redaction, and per-user encryption before it is stored.

### Ingestion Pipeline

```text
FHIR R4 JSON Upload (max 10 MB)

1. Input Validation (main.py)
   - Accepts .json files only
   - Enforces 10 MB size cap (413) & FHIR Bundle schema check (422)

2. Deterministic FHIR Redaction + Parsing (sanitizer.py)
   - Extracts Conditions, Observations, and MedicationRequests
   - Deterministically strips structured Patient fields (name, DOB)
   
3. Hybrid PII Scrubbing (sanitizer.py)
   - Microsoft Presidio + spaCy NER (`en_core_web_lg`) for unstructured text
   - Custom regex recognizer (`\b[A-Z][a-z]+\d+\b`) for synthetic/alphanumeric names
   - Replaces detected entities (score ≥ 0.6) with bracketed tags (e.g., [PERSON])
   - Why both Presidio + determinsitic stripping? During testing with Synthea fixtures, 
   the pre-trained en_core_web_lg NER model missed synthetic alphanumeric names 
   (such as Andrea7 Fritsch593). Combining deterministic stripping of known FHIR Patient 
   fields with Presidio's ML recognizer and a custom regex rule closes that gap 
   (inside messy doctors notes etc.).

4. Per-User Envelope Encryption (crypto.py)
   - Generates a unique 256-bit Data Encryption Key (DEK) per `user_id`
   - Encrypts sanitized text with AES-256-GCM and a random 12-byte nonce

5. Auditable API Response
   - Returns redaction summary (entity types & confidence scores),
     sanitized preview, nonce, and base64 ciphertext preview

```




