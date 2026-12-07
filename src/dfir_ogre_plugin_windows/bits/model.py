"""Records shared by BITS queue readers."""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class BitsFile:
    file_id: str | None = None
    remote_name: str | None = None
    local_name: str | None = None
    temp_name: str | None = None
    bytes_total: int | None = None
    bytes_transferred: int | None = None


@dataclass
class BitsJob:
    job_id: str
    direction: str | None = None
    status: str | None = None
    owner_sid: str | None = None
    name: str | None = None
    description: str | None = None
    notify_program: str | None = None
    notify_arguments: str | None = None
    created_at: datetime | None = None
    modified_at: datetime | None = None
    transfer_completed_at: datetime | None = None
    evidence_state: str = "active"
    files: list[BitsFile] = field(default_factory=list)
