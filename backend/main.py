from fastapi import FastAPI, UploadFile, File, HTTPException
from pydantic import BaseModel
from sanitizer import extract_clinical_summary, redact_pii
from crypto import encrypt_record, decrypt_record
from db import (
    get_embedding,
    save_encrypted_record,
    search_user_records,
    log_audit_event,
    ask_local_llm,
    get_or_create_user_dek,
    get_user_dek,
    crypto_shred_user)

app = FastAPI(title="Zero-Trust Health Advisor API")

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB limit

RED_FLAG_KEYWORDS = [
    "chest pain",
    "shortness of breath",
    "difficulty breathing",
    "severe bleeding",
    "suicidal",
    "stroke",
    "unconscious",
]


class ChatRequest(BaseModel):
    user_id: str
    question: str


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
    sanitized_text = redaction_result["sanitized_text"]

    dek = get_or_create_user_dek(user_id)
    encrypted_payload = encrypt_record(sanitized_text, dek)
    embedding = get_embedding(sanitized_text[:4000])

    save_encrypted_record(
        user_id=user_id,
        nonce_b64=encrypted_payload["nonce_b64"],
        ciphertext_b64=encrypted_payload["ciphertext_b64"],
        embedding=embedding,
    )
    audit_hash = log_audit_event(user_id, "UPLOAD_RECORD", f"entities={len(redaction_result['entities_redacted'])}")

    return {
        "user_id": user_id,
        "audit_hash": audit_hash,
        "redaction_summary": redaction_result["entities_redacted"],
        "sanitized_preview": sanitized_text[:500],
        "encrypted_storage_blob": {
            "nonce_b64": encrypted_payload["nonce_b64"],
            "ciphertext_preview": encrypted_payload["ciphertext_b64"][:80] + "...",
        },
    }


@app.post("/advisor/chat")
async def advisor_chat(req: ChatRequest):
    q_lower = req.question.lower()
    if any(flag in q_lower for flag in RED_FLAG_KEYWORDS):
        log_audit_event(req.user_id, "RED_FLAG_TRIGGERED", "urgent_care_advised")
        return {
            "urgency": "URGENT",
            "answer": "Your message mentions symptoms that may require immediate medical attention. Please seek urgent medical care or contact emergency services right away.",
        }

    dek = get_user_dek(req.user_id)
    if dek is None:
        raise HTTPException(status_code=404, detail="No records or encryption key found for this user.")

    query_embedding = get_embedding(req.question)
    rows = search_user_records(req.user_id, query_embedding, limit=3)
    if not rows:
        raise HTTPException(status_code=404, detail="No health records found for this user.")

    decrypted_chunks = [
        decrypt_record(nonce_b64, ciphertext_b64, dek)
        for nonce_b64, ciphertext_b64 in rows
    ]

    answer = ask_local_llm(req.question, decrypted_chunks)
    audit_hash = log_audit_event(req.user_id, "RAG_QUERY", f"chunks={len(decrypted_chunks)}")

    return {
        "user_id": req.user_id,
        "urgency": "ROUTINE",
        "audit_hash": audit_hash,
        "answer": answer,
    }

@app.delete("/records/{user_id}")
def delete_user_records(user_id: str):
    records_deleted, keys_deleted = crypto_shred_user(user_id)
    if records_deleted == 0 and keys_deleted == 0:
        raise HTTPException(status_code=404, detail="No data or key found for this user.")

    audit_hash = log_audit_event(
        user_id=user_id,
        action="CRYPTO_SHRED",
        payload_summary=f"records_deleted={records_deleted},keys_deleted={keys_deleted}",
    )
    return {
        "status": "shredded",
        "user_id": user_id,
        "records_deleted": records_deleted,
        "keys_deleted": keys_deleted,
        "audit_hash": audit_hash,
    }