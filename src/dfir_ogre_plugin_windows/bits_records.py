"""Binary fields shared by the standalone and ESE BITS queues."""

import struct
from datetime import datetime
from uuid import UUID

from .bits_model import BitsFile, BitsJob
from .common import filetime_to_utc

TRANSFER_MARKER = UUID("7756da36-516f-435a-acac-44a248fff34d").bytes_le
_DIRECTION = {0: "download", 1: "upload", 2: "upload_reply"}
_STATUS = {
    0: "queued",
    1: "connecting",
    2: "transferring",
    3: "suspended",
    4: "error",
    5: "transient_error",
    6: "transferred",
    7: "acknowledged",
    8: "cancelled",
}


class QueueRecord:
    def __init__(self, data: bytes, offset: int = 0):
        self.data = data
        self.offset = offset

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def skip(self, size: int) -> None:
        if size < 0 or self.offset < 0 or size > self.remaining:
            raise ValueError(f"truncated BITS record at offset {self.offset}")
        self.offset += size

    def read(self, size: int) -> bytes:
        start = self.offset
        self.skip(size)
        return self.data[start : self.offset]

    def unpack(self, fmt: str) -> tuple:
        start = self.offset
        self.skip(struct.calcsize(fmt))
        return struct.unpack_from(fmt, self.data, start)

    def utf16(self) -> str | None:
        (length,) = self.unpack("<I")
        text = self.read(length * 2).decode("utf-16-le", errors="replace")
        return text.rstrip("\0") or None

    def guid(self) -> str:
        return str(UUID(bytes_le=self.read(16)))


def decode_job_control(reader: QueueRecord) -> BitsJob:
    direction, status = reader.unpack("<I4xI4x")
    job = BitsJob(
        job_id=reader.guid(),
        direction=_DIRECTION.get(direction, str(direction)),
        status=_STATUS.get(status, str(status)),
        name=reader.utf16(),
        description=reader.utf16(),
        notify_program=reader.utf16(),
        notify_arguments=reader.utf16(),
        owner_sid=reader.utf16(),
    )
    reader.skip(4)  # Notification flags
    return job


def decode_file_fields(reader: QueueRecord) -> BitsFile:
    local_name, remote_name, temp_name = (reader.utf16() for _ in range(3))
    transferred, total = reader.unpack("<QQx")
    return BitsFile(
        remote_name=remote_name,
        local_name=local_name,
        temp_name=temp_name,
        bytes_total=None if total == 2**64 - 1 else total,
        bytes_transferred=transferred,
    )


def _filetime(raw: int) -> datetime | None:
    if raw:
        try:
            return filetime_to_utc(raw)
        except (OverflowError, OSError, ValueError):
            pass
    return None


def decode_job_times(
    reader: QueueRecord, job: BitsJob, *, error_size: int = 25
) -> None:
    (error_count,) = reader.unpack("<I")
    reader.skip(error_count * error_size + 12)
    # The third FILETIME also changes in queued jobs. The fourth is the
    # transfer completion time and is zero for pending transfers.
    created, modified, completed = reader.unpack("<QQ8xQ")
    job.created_at = _filetime(created)
    job.modified_at = _filetime(modified)
    job.transfer_completed_at = _filetime(completed)
