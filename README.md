# chainshield-fim-phase1

Real-time File Integrity Monitoring (FIM) & cloud security auditing (Phase 1) on Kali Linux using SHA-256 baselines, a companion watch loop (`live_watch.sh`), deduplication, HTTPS (`X-API-Key`) ingestion on Cloud Run (`europe-west1`), Firestore audit storage, and a live dashboard.

## Architecture

```mermaid
flowchart LR
    subgraph Host["Monitored Host (Kali Linux)"]
        A["Core Agent<br/>agent/fim_agent.py<br/>CREATED & MODIFIED"]
        W["Companion Watcher<br/>live_watch.sh (5s)<br/>DELETED & Dedup"]
        T[("/tmp State<br/>inventory.json &<br/>sent_state.json")]
        A --> W
        W <--> T
    end

    subgraph Cloud["Google Cloud Platform (europe-west1)"]
        subgraph Run["Cloud Run (Docker)"]
            B["FastAPI Ingest<br/>api/main.py"]
            S["Validation<br/>api/schemas.py"]
            B --> S
        end
        DB[("Firestore<br/>Audit Logs &<br/>Prior Hash Ref")]
        DASH["Live Dashboard"]
    end

    W -->|"HTTPS JSON (X-API-Key)"| B
    S -->|"HTTP 201 / Audit Log"| DB
    DB -->|"Query / Stream"| DASH

    style Host fill:#111827,stroke:#38bdf8,stroke-width:1.5px,color:#f9fafb
    style Run fill:#0f172a,stroke:#22c55e,stroke-width:1.5px,color:#f9fafb
    style Cloud fill:#090d16,stroke:#64748b,stroke-dasharray: 4 4,color:#e2e8f0
```

## Project Structure

```text
chainshield-fim-phase1/
├── agent/
│   ├── config.py                  # Watch paths, polling interval, and agent settings
│   └── fim_agent.py               # Core agent for CREATED/MODIFIED & SHA-256 checks
├── api/
│   ├── Dockerfile                 # Container build definition for Cloud Run
│   ├── main.py                    # FastAPI ingestion endpoints
│   ├── requirements.txt           # Python dependencies
│   └── schemas.py                 # Pydantic request/event validation models
├── live_watch.sh                  # 5s watch loop, inventory diffing, dedup & HTTPS sender
└── README.md
```

Local runtime snapshots used during execution (ephemeral, never commit): `/tmp/chainshield_inventory.json` (last-known hashes for `old_hash` on deletions) and `/tmp/chainshield_sent_state.json` (dedup state keyed by path, event, and hash).

## Quick Start

### 1. Run Agent & Watch Loop (Kali Linux)
```bash
chmod +x live_watch.sh
./live_watch.sh
```

### 2. Run API Locally
```bash
cd api
pip install -r requirements.txt
uvicorn main:app --reload --port 8080
```

### 3. Run with Docker
```bash
docker build -t chainshield-api ./api
docker run -p 8080:8080 chainshield-api
```

### 4. Deploy to Cloud Run
```bash
gcloud run deploy chainshield-api \
  --source ./api \
  --region europe-west1 \
  --set-env-vars="API_KEY_REQUIRED=true"
```

## Phase 1 Scope & Next Steps

- **Implemented:** SHA-256 baseline monitoring (`CREATED`, `MODIFIED` via `fim_agent.py`; `DELETED` via `live_watch.sh` + `/tmp` inventory snapshot), deduplication keyed by path/event/hash, FastAPI ingestion/containerization, and HTTPS (`X-API-Key`, `HTTP 201`) streaming to Cloud Run (`https://chainshield-api-17027120834.europe-west1.run.app/`) with Firestore persistence (retaining prior hash references) and live dashboard visibility.
- **Planned (Phase 2):** Native delete, rename, and move detection inside the core agent; smarter deduplication for delete-and-recreate flows with identical names; side-by-side hash diff in the dashboard; stricter IAM and secret-rotation controls.
