import os
from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse
from schemas import SecurityEvent

API_KEY = os.getenv("CHAINSHIELD_API_KEY", "dev-local-key-change-in-cloud")
USE_FIRESTORE = os.getenv("USE_FIRESTORE", "false").lower() == "true"
GCP_PROJECT = os.getenv("GOOGLE_CLOUD_PROJECT") or os.getenv("GCP_PROJECT")

app = FastAPI(title="ChainShield Core API", version="0.1.0")

# تخزين مؤقت للاختبار المحلي قبل تفعيل Firestore
_local_events: dict[str, dict] = {}
_firestore_client = None


def get_firestore():
    global _firestore_client
    if not USE_FIRESTORE:
        return None
    if _firestore_client is None:
        from google.cloud import firestore  # type: ignore
        _firestore_client = firestore.Client(project=GCP_PROJECT)
    return _firestore_client


def verify_api_key(x_api_key: str | None) -> None:
    if not x_api_key or x_api_key != API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key",
        )


@app.get("/health")
def health():
    return {
        "status": "ok",
        "firestore_enabled": USE_FIRESTORE,
        "stored_local_events": len(_local_events),
    }


@app.post("/api/v1/events", status_code=status.HTTP_201_CREATED)
def ingest_event(event: SecurityEvent, x_api_key: str | None = Header(default=None)):
    verify_api_key(x_api_key)
    payload = event.model_dump()

    db = get_firestore()
    if db is not None:
        doc_ref = db.collection("chainshield_events").document(event.event_id)
        if doc_ref.get().exists:
            return JSONResponse(
                status_code=status.HTTP_200_OK,
                content={"status": "duplicate_ignored", "event_id": event.event_id},
            )
        doc_ref.set(payload)
        return {"status": "stored_firestore", "event_id": event.event_id}

    if event.event_id in _local_events:
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "duplicate_ignored", "event_id": event.event_id},
        )
    _local_events[event.event_id] = payload
    return {"status": "stored_local", "event_id": event.event_id}


@app.get("/api/v1/events")
def list_events(limit: int = 50):
    db = get_firestore()
    if db is not None:
        docs = (
            db.collection("chainshield_events")
            .order_by("timestamp", direction="DESCENDING")
            .limit(limit)
            .stream()
        )
        items = [d.to_dict() for d in docs]
        return {"count": len(items), "events": items}

    items = list(_local_events.values())[-limit:]
    items.reverse()
    return {"count": len(items), "events": items}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    return """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ChainShield — Security Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }
    h1 { margin-bottom: 4px; }
    .meta { color: #94a3b8; margin-bottom: 18px; }
    table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }
    th, td { padding: 10px 12px; border-bottom: 1px solid #334155; text-align: left; font-size: 13px; }
    th { background: #0b1220; color: #38bdf8; }
    .CRITICAL { color: #f87171; font-weight: 700; }
    .HIGH { color: #fb923c; font-weight: 700; }
    .MEDIUM { color: #facc15; font-weight: 700; }
    .LOW { color: #4ade80; font-weight: 700; }
    code { color: #cbd5e1; }
  </style>
</head>
<body>
  <h1>ChainShield Core Dashboard</h1>
  <div class="meta">Phase 1 — File Integrity Monitoring Incidents</div>
  <table>
    <thead>
      <tr>
        <th>Timestamp</th><th>Agent</th><th>Severity</th><th>Type</th><th>File</th><th>New SHA-256</th>
      </tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
  <script>
    async function loadEvents() {
      const res = await fetch('/api/v1/events');
      const data = await res.json();
      const tbody = document.getElementById('rows');
      tbody.innerHTML = '';
      for (const ev of data.events || []) {
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>${ev.timestamp}</td>
          <td>${ev.agent_id}</td>
          <td class="${ev.severity}">${ev.severity}</td>
          <td>${ev.event_type}</td>
          <td><code>${ev.file_path}</code></td>
          <td><code>${(ev.new_hash || '').slice(0, 16)}...</code></td>
        `;
        tbody.appendChild(tr);
      }
    }
    loadEvents();
    setInterval(loadEvents, 5000);
  </script>
</body>
</html>
"""
