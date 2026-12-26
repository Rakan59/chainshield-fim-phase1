#!/usr/bin/env bash
set -u
cd ~/projects/chainshield || exit 1

API_URL="${CHAINSHIELD_URL:-https://chainshield-api-17027120834.europe-west1.run.app}"
API_KEY="${CHAINSHIELD_API_KEY:-CHANGE_THIS_STRONG_KEY}"
STATE_FILE="/tmp/chainshield_sent_state.json"
INV_FILE="/tmp/chainshield_inventory.json"
WATCH_DIR="/home/ralharbi/projects/chainshield/tests/monitored_dir"

python3 - <<'PY' "$WATCH_DIR" "$STATE_FILE" "$INV_FILE"
import hashlib, json, os, subprocess, sys
watch_dir, state_path, inv_path = sys.argv[1:]

def scan_dir(base):
    snap = {}
    for root, _, files in os.walk(base):
        for fn in files:
            if fn.startswith(".") or fn.endswith((".swp", ".tmp")):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base)
            try:
                snap[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
            except Exception:
                pass
    return snap

inv = scan_dir(watch_dir)
state = {}
try:
    out = subprocess.check_output(["python3", "agent/fim_agent.py", "--verify"], text=True, stderr=subprocess.DEVNULL)
    for ev in json.loads(out).get("events", []):
        fp = os.path.basename(ev.get("file_path", ""))
        etype = (ev.get("event_type") or "MODIFIED").upper()
        nh = (ev.get("new_hash") or ev.get("sha256") or "").strip()
        if fp:
            state[f"{fp}|{etype}"] = nh
except Exception:
    pass

json.dump(inv, open(inv_path, "w", encoding="utf-8"))
json.dump(state, open(state_path, "w", encoding="utf-8"))
PY

echo "Baseline synced on '$WATCH_DIR' -> $API_URL"

while true; do
  OUT=$(python3 agent/fim_agent.py --verify 2>/dev/null || true)
  python3 - <<'PY' "$WATCH_DIR" "$OUT" "$API_URL" "$API_KEY" "$STATE_FILE" "$INV_FILE"
import datetime, hashlib, json, os, sys, urllib.request, uuid
watch_dir, raw, url, key, state_path, inv_path = sys.argv[1:]

def scan_dir(base):
    snap = {}
    for root, _, files in os.walk(base):
        for fn in files:
            if fn.startswith(".") or fn.endswith((".swp", ".tmp")):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base)
            try:
                snap[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
            except Exception:
                pass
    return snap

inv = json.load(open(inv_path, "r", encoding="utf-8")) if os.path.exists(inv_path) else {}
state = json.load(open(state_path, "r", encoding="utf-8")) if os.path.exists(state_path) else {}
current = scan_dir(watch_dir)
changed = False

def post_event(payload, label):
    global changed
    req = urllib.request.Request(
        f"{url.rstrip('/')}/api/v1/events",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"[LIVE SENT] {label} -> HTTP {resp.status}", flush=True)
            changed = True
    except Exception as e:
        print(f"[ERR] {label} -> {e}", flush=True)

for rel, old_sha in list(inv.items()):
    if rel not in current:
        fname = os.path.basename(rel)
        del_key = f"{fname}|DELETED|{old_sha}"
        if state.get(del_key):
            continue
        post_event({
            "event_id": str(uuid.uuid4()),
            "agent_id": "kali-kali",
            "hostname": "kali",
            "file_path": rel,
            "event_type": "DELETED",
            "severity": "HIGH",
            "reason": "Monitored file deleted from directory",
            "old_hash": old_sha,
            "new_hash": "",
            "sha256": "",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }, f"{fname} (DELETED/HIGH)")
        state[del_key] = True
        inv.pop(rel, None)

try:
    data = json.loads(raw) if raw.strip() else {}
except Exception:
    data = {}

for ev in data.get("events", []):
    fpath = ev.get("file_path", "")
    if not fpath:
        continue
    fname = os.path.basename(fpath)
    etype = (ev.get("event_type") or "MODIFIED").upper()
    new_sha = (ev.get("new_hash") or ev.get("sha256") or "").strip()
    old_sha = (ev.get("old_hash") or inv.get(fname) or "").strip()
    key_id = f"{fname}|{etype}"
    if state.get(key_id) == new_sha:
        continue
    severity = ev.get("severity") or ("CRITICAL" if fname.endswith((".conf", ".sh", ".py")) else "LOW")
    post_event({
        "event_id": ev.get("event_id") or str(uuid.uuid4()),
        "agent_id": ev.get("agent_id", "kali-kali"),
        "hostname": ev.get("hostname", "kali"),
        "file_path": fpath,
        "event_type": etype,
        "severity": severity,
        "reason": "Unauthorized/non-compliant file creation detected" if etype == "CREATED" else (ev.get("reason") or "Hash change detected"),
        "old_hash": "" if etype == "CREATED" else old_sha,
        "new_hash": new_sha,
        "sha256": new_sha,
        "timestamp": ev.get("timestamp") or datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }, f"{fname} ({etype}/{severity})")
    state[key_id] = new_sha
    if new_sha:
        inv[fname] = new_sha

for rel, sha in current.items():
    inv[rel] = sha

if changed:
    json.dump(state, open(state_path, "w", encoding="utf-8"))
json.dump(inv, open(inv_path, "w", encoding="utf-8"))
PY
  sleep 5
done
