# chainshield-fim-phase1

Real-time File Integrity Monitoring (FIM) & cloud security auditing (Phase 1) using SHA-256 hashing, watch-loop inventory diffing, Cloud Run, Firestore, and live dashboard.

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

## Project Structure

```text
chainshield-fim-phase1/
├── agent/
│   ├── config.py          # Watch paths, polling interval, and agent settings
│   └── fim_agent.py       # Inventory scanner, SHA-256 hashing, and diff loop
├── api/
│   ├── Dockerfile         # Container build definition for Cloud Run
│   ├── main.py            # FastAPI ingestion endpoints
│   ├── requirements.txt   # Python dependencies
│   └── schemas.py         # Pydantic request/event validation models
└── README.md
```

## Quick Start

### 1. Run API Locally
```bash
cd api
pip install -r requirements.txt
uvicorn main:app --reload --port 8080
```

### 2. Run with Docker
```bash
docker build -t chainshield-api ./api
docker run -p 8080:8080 chainshield-api
```

### 3. Deploy to Cloud Run
```bash
gcloud run deploy chainshield-api \
  --source ./api \
  --region me-central1 \
  --allow-unauthenticated
```

## Phase 1 Scope & Next Steps

- **Implemented:** SHA-256 file inventory diffing in `agent/`, FastAPI ingestion contract and containerization in `api/`, and architecture documentation.
- **Planned (Phase 2):** Firestore persistence wiring, IAM/service-account auth on ingestion endpoints, severity rule engine, and live dashboard integration.
