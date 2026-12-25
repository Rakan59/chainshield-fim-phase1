import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import stat
import uuid
import requests

from config import AgentConfig


AUTHORIZED_PREFIXES = ("authorized_", "update_")
HIGH_RISK_EXTENSIONS = (".sh", ".py", ".service", ".conf", ".exe", ".bin")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def file_metadata(path: Path, root: Path) -> dict:
    st = path.stat()
    rel_path = str(path.relative_to(root))
    mode_octal = oct(stat.S_IMODE(st.st_mode))
    return {
        "path": rel_path,
        "sha256": sha256_file(path),
        "size": st.st_size,
        "permissions": mode_octal,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
    }


def scan_directory(watch_dir: Path) -> dict[str, dict]:
    snapshot: dict[str, dict] = {}
    if not watch_dir.exists():
        return snapshot
    for item in sorted(watch_dir.rglob("*")):
        if item.is_file() and not item.is_symlink():
            meta = file_metadata(item, watch_dir)
            snapshot[meta["path"]] = meta
    return snapshot


def classify_severity(event_type: str, rel_path: str, old_meta: dict | None, new_meta: dict | None) -> tuple[str, str]:
    name = Path(rel_path).name
    if name.startswith(AUTHORIZED_PREFIXES):
        return "LOW", "Matches authorized/update naming policy"

    if event_type == "DELETED":
        if name.endswith(HIGH_RISK_EXTENSIONS):
            return "CRITICAL", "Deletion of high-risk executable/config file"
        return "HIGH", "Monitored file deleted"

    if event_type == "MODIFIED" and old_meta and new_meta:
        if old_meta["sha256"] != new_meta["sha256"] and name.endswith(HIGH_RISK_EXTENSIONS):
            return "CRITICAL", "Hash change on executable/script/config file"
        if old_meta["sha256"] != new_meta["sha256"]:
            return "HIGH", "File content hash changed"
        if old_meta["permissions"] != new_meta["permissions"]:
            return "MEDIUM", "File permissions modified"

    if event_type == "PERMISSION_CHANGED":
        if new_meta and new_meta["permissions"].endswith(("7", "6")):
            return "HIGH", "Broad/world-accessible permission change detected"
        return "MEDIUM", "File permissions modified"

    if event_type == "CREATED":
        if name.endswith(HIGH_RISK_EXTENSIONS):
            return "HIGH", "New executable/script/config file created"
        return "LOW", "New file created in monitored directory"

    return "MEDIUM", "File integrity change detected"


def build_event(
    cfg: AgentConfig,
    event_type: str,
    rel_path: str,
    old_meta: dict | None,
    new_meta: dict | None,
) -> dict:
    severity, reason = classify_severity(event_type, rel_path, old_meta, new_meta)
    return {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": cfg.agent_id,
        "hostname": cfg.hostname,
        "event_type": event_type,
        "severity": severity,
        "reason": reason,
        "file_path": rel_path,
        "old_hash": old_meta["sha256"] if old_meta else None,
        "new_hash": new_meta["sha256"] if new_meta else None,
        "old_permissions": old_meta["permissions"] if old_meta else None,
        "new_permissions": new_meta["permissions"] if new_meta else None,
        "size": new_meta["size"] if new_meta else (old_meta["size"] if old_meta else 0),
    }


def save_baseline(baseline_path: Path, watch_dir: Path, snapshot: dict[str, dict]) -> None:
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "watch_dir": str(watch_dir),
        "files": snapshot,
    }
    baseline_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_baseline(baseline_path: Path) -> dict[str, dict]:
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline not found at {baseline_path}. Run --init-baseline first.")
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    return data.get("files", {})


def append_event_log(log_path: Path, event: dict) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")


def send_event_if_configured(cfg: AgentConfig, event: dict) -> None:
    if not cfg.api_url:
        return
    headers = {"Content-Type": "application/json"}
    if cfg.api_key:
        headers["X-API-Key"] = cfg.api_key
    resp = requests.post(
        f"{cfg.api_url.rstrip('/')}/api/v1/events",
        json=event,
        headers=headers,
        timeout=cfg.request_timeout,
    )
    resp.raise_for_status()


def run_verify(cfg: AgentConfig, update_baseline: bool = False) -> list[dict]:
    baseline = load_baseline(cfg.baseline_path)
    current = scan_directory(cfg.watch_dir)
    events: list[dict] = []

    for rel_path, new_meta in current.items():
        if rel_path not in baseline:
            events.append(build_event(cfg, "CREATED", rel_path, None, new_meta))
        else:
            old_meta = baseline[rel_path]
            hash_changed = old_meta["sha256"] != new_meta["sha256"]
            perm_changed = old_meta["permissions"] != new_meta["permissions"]
            if hash_changed:
                events.append(build_event(cfg, "MODIFIED", rel_path, old_meta, new_meta))
            elif perm_changed:
                events.append(build_event(cfg, "PERMISSION_CHANGED", rel_path, old_meta, new_meta))

    for rel_path, old_meta in baseline.items():
        if rel_path not in current:
            events.append(build_event(cfg, "DELETED", rel_path, old_meta, None))

    for ev in events:
        append_event_log(cfg.events_log_path, ev)
        send_event_if_configured(cfg, ev)

    if update_baseline and events:
        save_baseline(cfg.baseline_path, cfg.watch_dir, current)

    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="ChainShield FIM Agent (Phase 1)")
    parser.add_argument("--init-baseline", action="store_true", help="Create initial trusted baseline")
    parser.add_argument("--verify", action="store_true", help="Verify files against baseline")
    parser.add_argument("--update-baseline", action="store_true", help="Update baseline after detecting changes")
    args = parser.parse_args()

    project_root = Path(__file__).resolve().parent.parent
    cfg = AgentConfig.from_env(project_root)
    cfg.watch_dir.mkdir(parents=True, exist_ok=True)

    if args.init_baseline:
        snapshot = scan_directory(cfg.watch_dir)
        save_baseline(cfg.baseline_path, cfg.watch_dir, snapshot)
        print(f"Baseline created with {len(snapshot)} file(s) -> {cfg.baseline_path}")
        return

    if args.verify:
        events = run_verify(cfg, update_baseline=args.update_baseline)
        print(json.dumps({"events_detected": len(events), "events": events}, indent=2))
        return

    parser.print_help()

if __name__ == "__main__":
    main()
