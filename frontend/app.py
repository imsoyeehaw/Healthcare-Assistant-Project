import httpx
import streamlit as st

API_BASE = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="🛡️ Specialised Healthcare Assistant",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Specialised Healthcare Assistant")
st.caption("Local-only RAG • Presidio PII Redaction • AES-256-GCM Envelope Encryption • Hash-Chained Audit Logs")

# --- Sidebar: Tenant Selector & Crypto-Shredding ---
with st.sidebar:
    st.header("Patient Session (Mock Auth)")
    user_id = st.text_input("User ID", value="patient_01").strip()

    st.divider()
    st.subheader("Cryptographic Erasure")
    st.caption("Atomically deletes `health_records` and the wrapped DEK in `user_keys`.")
    if st.button("🗑️ Crypto-Shred User", type="primary", use_container_width=True, disabled=not user_id):
        try:
            resp = httpx.delete(f"{API_BASE}/records/{user_id}", timeout=30.0)
            if resp.status_code == 200:
                data = resp.json()
                st.success(
                    f"Shredded `{user_id}`: {data['records_deleted']} record(s), "
                    f"{data['keys_deleted']} key(s) deleted."
                )
                st.code(f"audit_hash: {data['audit_hash']}", language="text")
                # Clear local chat history for this user
                st.session_state.pop(f"chat_{user_id}", None)
            elif resp.status_code == 404:
                st.warning("No records or encryption key found for this user.")
            else:
                st.error(f"Error {resp.status_code}: {resp.text}")
        except httpx.RequestError as exc:
            st.error(f"Cannot reach FastAPI backend at {API_BASE}: {exc}")

# --- Main Layout: Upload / Redaction View | Advisor Chat ---
left_col, right_col = st.columns([1, 1.2], gap="large")

with left_col:
    st.subheader("1. Upload & Inspect FHIR Record")
    uploaded_file = st.file_uploader("Upload FHIR R4 Bundle (.json)", type=["json"])

    if st.button("Encrypt & Ingest Record", disabled=(uploaded_file is None or not user_id)):
        with st.spinner("Redacting PII, encrypting with AES-256-GCM, and indexing..."):
            try:
                files = {"file": (uploaded_file.name, uploaded_file.getvalue(), "application/json")}
                resp = httpx.post(
                    f"{API_BASE}/records/upload",
                    params={"user_id": user_id},
                    files=files,
                    timeout=120.0,
                )
                if resp.status_code == 200:
                    st.session_state[f"upload_{user_id}"] = resp.json()
                    st.success("Record sanitized, encrypted, and stored.")
                else:
                    st.error(f"Upload failed ({resp.status_code}): {resp.text}")
            except httpx.RequestError as exc:
                st.error(f"Connection error: {exc}")

    # Display last upload proof-of-security artifacts
    upload_data = st.session_state.get(f"upload_{user_id}")
    if upload_data:
        st.markdown("**Audit Hash (SHA-256 Chain)**")
        st.code(upload_data["audit_hash"], language="text")

        with st.expander("Redacted PII Entities", expanded=True):
            entities = upload_data.get("redaction_summary", [])
            if entities:
                st.json(entities)
            else:
                st.info("No PII entities detected.")

        with st.expander("Sanitized Text Preview (Sent to Embedder)"):
            st.text(upload_data.get("sanitized_preview", ""))

        with st.expander("Encrypted Storage Blob (What Postgres Sees)"):
            st.json(upload_data.get("encrypted_storage_blob", {}))

with right_col:
    st.subheader("2. Local Health Advisor Chat")
    st.caption("Responses are rendered as plain text (markdown images/links disabled).")

    chat_key = f"chat_{user_id}"
    if chat_key not in st.session_state:
        st.session_state[chat_key] = []

    for msg in st.session_state[chat_key]:
        with st.chat_message(msg["role"]):
            st.text(msg["content"])
            if msg.get("urgency") == "URGENT":
                st.warning("⚠️ Red-flag symptom detected — urgent care advised.")
            if msg.get("audit_hash"):
                st.caption(f"audit_hash: `{msg['audit_hash'][:16]}...`")

    prompt = st.chat_input(f"Ask about {user_id}'s record...")
    if prompt and user_id:
        st.session_state[chat_key].append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.text(prompt)

        with st.chat_message("assistant"):
            with st.spinner("Running local RAG query via Ollama..."):
                try:
                    resp = httpx.post(
                        f"{API_BASE}/advisor/chat",
                        json={"user_id": user_id, "question": prompt},
                        timeout=120.0,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        answer = data["answer"]
                        urgency = data.get("urgency", "ROUTINE")
                        audit_hash = data.get("audit_hash")

                        st.text(answer)
                        if urgency == "URGENT":
                            st.warning("⚠️ Red-flag symptom detected — urgent care advised.")
                        if audit_hash:
                            st.caption(f"audit_hash: `{audit_hash[:16]}...`")

                        st.session_state[chat_key].append(
                            {
                                "role": "assistant",
                                "content": answer,
                                "urgency": urgency,
                                "audit_hash": audit_hash,
                            }
                        )
                    else:
                        detail = resp.json().get("detail", resp.text) if resp.headers.get("content-type", "").startswith("application/json") else resp.text
                        st.error(f"Error {resp.status_code}: {detail}")
                except httpx.RequestError as exc:
                    st.error(f"Cannot reach FastAPI backend at {API_BASE}: {exc}")