# Threat Model: Healthcare Assistant project

## 1. System Architecture & Trust Boundaries
need to mitigate the following:  
- spoofing -- short lived JWT authenticaiton with strict user id enforcement at api layer    
- tampering of storage/audit files -- strict pydantic schema validation on upload, append only, hash chained audit logs  
- repudiation (denial of senstive record access) -- immutable audit trail with timestamps, user_id, action trtpes and SHA-256 hashing  
- infomation leaks (pll etc.) -- use microsoft presidio? to strip identifiers pre storage per user, AES-256 encryption, mandatory WHERE user_id filtering before retrival  
- denial of service through large files -- upload file size cap at 10mb?  
- prompt injeciton through files -- uploaded chunks wrapped in patient_record XML delimtiers + LLM has no execution or outbound network acesss  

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