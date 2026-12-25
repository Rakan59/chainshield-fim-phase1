from dataclasses import dataclass
from pathlib import Path
import os
import socket


@dataclass
class AgentConfig:
    agent_id: str
    hostname: str
    watch_dir: Path
    baseline_path: Path
    events_log_path: Path
    api_url: str | None = None
    api_key: str | None = None
    request_timeout: int = 10

    @classmethod
    def from_env(cls, project_root: Path) -> "AgentConfig":
        hostname = socket.gethostname()
        agent_id = os.getenv("CHAINSHIELD_AGENT_ID", f"kali-{hostname}")
        watch_dir = Path(
            os.getenv("CHAINSHIELD_WATCH_DIR", project_root / "tests" / "monitored_dir")
        ).resolve()
        baseline_path = Path(
            os.getenv("CHAINSHIELD_BASELINE_PATH", project_root / "data" / "baseline.json")
        ).resolve()
        events_log_path = Path(
            os.getenv("CHAINSHIELD_EVENTS_LOG", project_root / "data" / "events.jsonl")
        ).resolve()
        api_url = os.getenv("CHAINSHIELD_API_URL") or None
        api_key = os.getenv("CHAINSHIELD_API_KEY") or None
        return cls(
            agent_id=agent_id,
            hostname=hostname,
            watch_dir=watch_dir,
            baseline_path=baseline_path,
            events_log_path=events_log_path,
            api_url=api_url,
            api_key=api_key,
        )
