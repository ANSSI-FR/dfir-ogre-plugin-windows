"""Decode the active Jobs and Files values in a BITS ESE store."""

from collections.abc import Callable
from uuid import UUID

from .model import BitsFile, BitsJob
from .records import (
    TRANSFER_MARKER,
    QueueRecord,
    decode_file_fields,
    decode_job_control,
    decode_job_times,
)

_FILE_MARKER = UUID("519ecfe4-d946-4397-b73e-268513051ab2").bytes_le


def decode_ese_job(
    payload: bytes, job_id: str, on_error: Callable[[str], None] | None = None
) -> tuple[BitsJob, list[str]]:
    # The row starts with a format GUID followed by the queue job control.
    reader = QueueRecord(payload, 16)
    job = decode_job_control(reader)
    if job.job_id != job_id:
        raise ValueError("BITS job ID differs between the control data and ESE row")

    marker = payload.find(TRANSFER_MARKER, reader.offset)
    if marker < 0:
        raise ValueError("missing BITS file reference list")
    reader.offset = marker + len(TRANSFER_MARKER)
    (count,) = reader.unpack("<I")
    end = reader.offset + 16 * count
    if not payload.startswith(TRANSFER_MARKER, end):
        raise ValueError("invalid BITS file reference list length")
    references = [reader.guid() for _ in range(count)]
    reader.skip(len(TRANSFER_MARKER))
    # The ESE queue stores 21 bytes for each entry in the job's error list.
    try:
        decode_job_times(reader, job, error_size=21)
    except ValueError as error:
        if on_error is None:
            raise
        on_error(f"BITS ESE Jobs row {job_id} has invalid timestamps: {error}")
    return job, references


def decode_ese_file(payload: bytes, file_id: str) -> BitsFile:
    if not payload.startswith(_FILE_MARKER):
        raise ValueError("invalid BITS ESE file record marker")
    file = decode_file_fields(QueueRecord(payload, len(_FILE_MARKER)))
    file.file_id = file_id
    return file
