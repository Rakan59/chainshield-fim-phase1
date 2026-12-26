# chainshield-fim-phase1
Real-time File Integrity Monitoring (FIM) &amp; cloud security auditing (Phase 1) using SHA-256 hashing, watch-loop inventory diffing, Cloud Run, Firestore, and live dashboard.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Monitored Host (Kali / Linux)"]
        CFG["config.py<br/>Watch Paths & Rules"] -.-> A
        A["FIM Agent<br/>agent/fim_agent.py<br/>SHA-256 & Diff"]
    end

    subgraph Cloud["Google Cloud Platform"]
        subgraph Run["Cloud Run (Docker)"]
            B["FastAPI Ingest<br/>api/main.py"]
            S["Validation<br/>api/schemas.py"]
            B --> S
        end
        DB[("Firestore<br/>Events & Baselines")]
        DASH["Monitoring Dashboard"]
    end

    A -->|"HTTPS JSON Events"| B
    S -->|"Persist Audit Log"| DB
    DB -->|"Query / Stream"| DASH

    style Host fill:#111827,stroke:#38bdf8,stroke-width:1.5px,color:#f9fafb
    style Run fill:#0f172a,stroke:#22c55e,stroke-width:1.5px,color:#f9fafb
    style Cloud fill:#090d16,stroke:#64748b,stroke-dasharray: 4 4,color:#e2e8f0
```

