from fastapi import FastAPI, UploadFile, File, HTTPException
from sanitizer import extract_clinical_summary, redact_pii
from crypto import generate_user_dek, encrypt_record

app = FastAPI(title="Healthcare Assistant Project API")

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB limit
DEMO_USER_DEKS: dict[str, bytes] = {}


@app.post("/records/upload")
async def upload_health_record(user_id: str, file: UploadFile = File(...)):
    if not file.filename or not file.filename.endswith(".json"):
        raise HTTPException(status_code=400, detail="Only FHIR .json files are supported.")

    contents = await file.read()
    if len(contents) > MAX_FILE_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 10 MB limit.")

    try:
        raw_summary = extract_clinical_summary(contents)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Failed to parse FHIR bundle: {exc}")

    redaction_result = redact_pii(raw_summary)

    if user_id not in DEMO_USER_DEKS:
        DEMO_USER_DEKS[user_id] = generate_user_dek()

    encrypted_payload = encrypt_record(
        redaction_result["sanitized_text"],
        DEMO_USER_DEKS[user_id],
    )

    return {
        "user_id": user_id,
        "redaction_summary": redaction_result["entities_redacted"],
        "sanitized_preview": redaction_result["sanitized_text"][:500],
        "encrypted_storage_blob": {
            "nonce_b64": encrypted_payload["nonce_b64"],
            "ciphertext_preview": encrypted_payload["ciphertext_b64"][:80] + "...",
        },
    }