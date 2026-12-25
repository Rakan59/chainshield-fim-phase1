from pydantic import BaseModel, Field
from typing import Literal


SeverityType = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
EventType = Literal["CREATED", "MODIFIED", "DELETED", "PERMISSION_CHANGED"]


class SecurityEvent(BaseModel):
    event_id: str = Field(..., min_length=8)
    timestamp: str
    agent_id: str = Field(..., min_length=2)
    hostname: str = Field(..., min_length=1)
    event_type: EventType
    severity: SeverityType
    reason: str
    file_path: str
    old_hash: str | None = None
    new_hash: str | None = None
    old_permissions: str | None = None
    new_permissions: str | None = None
    size: int = 0
