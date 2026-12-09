"""Read the allocated job section of legacy BITS queue files."""

import mmap
import os
import struct
from collections.abc import Callable, Iterator
from uuid import UUID

from .model import BitsJob
from .records import (
    TRANSFER_MARKER,
    QueueRecord,
    decode_file_fields,
    decode_job_control,
    decode_job_times,
)

# Queue framing documented by https://github.com/ANSSI-FR/bits_parser.
_FILE_MARKER = UUID("c82bf713-9940-4a12-9f1a-3aaebd894eea").bytes_le
_QUEUE_MARKER = UUID("005f4447-bda9-44ba-9851-c47bb6c07ace").bytes_le
_XP_JOB_MARKER = UUID("4c7863dd-d8cd-4af7-82ef-8553c0b640c4").bytes_le
_JOB_MARKERS = {
    _XP_JOB_MARKER,
    UUID("04985a89-deae-4fdb-859f-6d4fcca29fba").bytes_le,
    UUID("35203693-0ca0-4a10-84f3-b17e7b499cd7").bytes_le,
    UUID("c8701310-5336-41b3-83e5-81557f361b87").bytes_le,
    UUID("64ea938c-0f03-4068-b46f-f97fe51d4dcd").bytes_le,
    UUID("3ded46b3-103b-44f9-bc2f-e8378bd31986").bytes_le,
    UUID("810ce774-bbd2-48cc-9e47-862e8d58f3c6").bytes_le,
}
_SIGNATURE = _FILE_MARKER + _QUEUE_MARKER
_MARKER_SIZE = len(_FILE_MARKER)


def _read_files(reader: QueueRecord, job: BitsJob, marker: bytes) -> None:
    (count,) = reader.unpack("<I")
    for index in range(count):
        file = decode_file_fields(reader)
        if not file.local_name or not file.remote_name:
            raise ValueError(f"missing name in file {index + 1}")
        job.files.append(file)
        if index + 1 == count:
            break

        reader.utf16()  # Drive name
        reader.utf16()  # Volume GUID
        if marker == _XP_JOB_MARKER:
            reader.skip(38)
        else:
            # The fixed transfer fields surround a count-prefixed array of ranges.
            reader.skip(25)
            (ranges,) = reader.unpack("<I")
            reader.skip(16 * ranges + 44)


def _read_job(
    record: bytes, marker: bytes, number: int, on_error: Callable[[str], None]
) -> BitsJob:
    reader = QueueRecord(record)
    job = decode_job_control(reader)
    files_start = record.find(TRANSFER_MARKER, reader.offset)
    if files_start >= 0:
        files_start += len(TRANSFER_MARKER)
        files_end = record.find(TRANSFER_MARKER, files_start)
    else:
        files_end = -1
    if files_end < 0:
        on_error(f"legacy BITS job {number} is missing transfer delimiters")
        return job

    try:
        _read_files(QueueRecord(record[files_start:files_end]), job, marker)
    except ValueError as exc:
        on_error(f"legacy BITS job {number} has invalid transfer data: {exc}")
    try:
        decode_job_times(QueueRecord(record, files_end + len(TRANSFER_MARKER)), job)
    except ValueError as exc:
        on_error(f"legacy BITS job {number} has invalid metadata: {exc}")
    return job


def iter_legacy_jobs(path: str, on_error: Callable[[str], None]) -> Iterator[BitsJob]:
    """Yield jobs inside the framed queue section of one read-only store."""
    with open(path, "rb") as stream:
        if not os.fstat(stream.fileno()).st_size:
            on_error("empty legacy BITS file (missing signature)")
            return
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            yield from _read_queue(data, on_error)


def _read_queue(data: mmap.mmap, on_error: Callable[[str], None]) -> Iterator[BitsJob]:
    # Some later files have an eight-byte field before the file marker.
    prefix = data[: 24 + len(_SIGNATURE)]
    header = prefix.find(_SIGNATURE, 16)
    if header not in (16, 24):
        detail = (
            "zero-filled header"
            if not any(prefix)
            else "expected file and queue markers at offset 16 or 24"
        )
        on_error(f"invalid legacy BITS file signature ({detail})")
        return
    count_offset = header + len(_SIGNATURE)
    if len(data) < count_offset + 4:
        on_error("missing legacy BITS job count")
        return
    (count,) = struct.unpack_from("<I", data, count_offset)
    offset = count_offset + 4
    queue_end = data.find(_QUEUE_MARKER, offset)
    if queue_end < 0:
        on_error("missing legacy BITS queue end")
        return
    marker = data[offset : offset + _MARKER_SIZE]
    if count and marker not in _JOB_MARKERS:
        on_error("unrecognized legacy BITS job delimiter")
        return

    for index in range(count):
        start = offset + _MARKER_SIZE
        number = index + 1
        if start > queue_end or data[offset:start] != marker:
            on_error(f"missing legacy BITS job {number} delimiter")
            return
        end = data.find(marker, start, queue_end)
        if end < 0:
            on_error(f"missing closing delimiter for legacy BITS job {number}")
            return
        try:
            job = _read_job(data[start:end], marker, number, on_error)
        except ValueError as exc:
            on_error(f"invalid legacy BITS job {number}: {exc}")
        else:
            yield job
        offset = end + _MARKER_SIZE

    if offset != queue_end:
        on_error("legacy BITS queue has data beyond its declared job count")
