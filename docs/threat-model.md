# Threat Model: Zero-Trust Personalised Healthcare Advisor

## 1. System Architecture & Trust Boundaries

```mermaid
flowchart LR
    subgraph TB1["Trust Boundary 1: Untrusted Client"]
        U[User Browser / UI]
    end

    subgraph TB2["Trust Boundary 2: Application Gateway"]
        API[FastAPI Backend + JWT Auth]
        PII[Microsoft Presidio Sanitizer]
    end

    subgraph TB3["Trust Boundary 3: Isolated Data & Inference (Internal Docker Network)"]
        DB[(PostgreSQL + pgvector\nAES-256-GCM Encrypted)]
        LLM[Local Ollama LLM\nNo Outbound Internet]
        LOG[(Append-Only Audit Log)]
    end

    U -- "TLS 1.3 + JWT" --> API
    API -- "Raw FHIR/PDF" --> PII
    PII -- "Redacted Chunks + DEK" --> DB
    API -- "Tenant-Filtered Query" --> DB
    DB -- "XML-Wrapped Context" --> LLM
    API -- "SHA-256 Event Hash" --> LOG