# chainshield-fim-phase1
Real-time File Integrity Monitoring (FIM) &amp; cloud security auditing (Phase 1) using SHA-256 hashing, watch-loop inventory diffing, Cloud Run, Firestore, and live dashboard.

## Architecture

```mermaid
flowchart LR
    A[FIM Agent<br/>agent/fim_agent.py] -->|SHA-256 Events| B[Ingest API<br/>FastAPI on Cloud Run]
    B -->|Validate via schemas.py| C[(Firestore)]
    C --> D[Monitoring Dashboard]
```
