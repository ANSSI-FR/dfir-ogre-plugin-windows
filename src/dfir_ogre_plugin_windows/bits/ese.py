"""Read the active Jobs and Files tables of an offline BITS queue database."""

from collections.abc import Callable, Iterator
from uuid import UUID

import pyesedb

from .ese_blobs import decode_ese_file, decode_ese_job
from .model import BitsFile, BitsJob


ESE_SIGNATURE = b"\xef\xcd\xab\x89"
_DATABASE_STATES = {
    1: "just_created",
    2: "dirty_shutdown",
    3: "clean_shutdown",
    4: "being_converted",
    5: "force_detach",
}
_ESE_READ_ERRORS = (OSError, RuntimeError, ValueError)


def read_ese_state(path: str) -> str:
    with open(path, "rb") as source:
        header = source.read(56)
    if len(header) < 56:
        raise ValueError("Truncated BITS ESE database header")
    if header[4:8] != ESE_SIGNATURE or header[12:16] != b"\0" * 4:
        raise ValueError("Invalid BITS ESE database header")
    state = int.from_bytes(header[52:56], "little")
    return _DATABASE_STATES.get(state, f"unknown_state_{state}")


def _read_id(record: pyesedb.record, column: int) -> str:
    if record.get_column_type(column) in (
        pyesedb.column_types.TEXT,
        pyesedb.column_types.LARGE_TEXT,
    ):
        value = record.get_value_data_as_string(column)
        if value is not None:
            return str(UUID(value))
    else:
        data = record.get_value_data(column)
        if data is not None:
            return str(UUID(bytes_le=data))
    raise ValueError("Missing Id")


def _read_blob(record: pyesedb.record, column: int) -> bytes:
    if record.is_long_value(column):
        value = record.get_value_data_as_long_value(column)
        if value is None:
            raise ValueError("referenced long value is unavailable")
        data = value.get_data()
    else:
        data = record.get_value_data(column)
    if not data:
        raise ValueError("Missing Blob")
    return data


def _table_rows(
    database: pyesedb.file, table_name: str, on_read_error: Callable[[str], None]
) -> Iterator[tuple[str, bytes | None]]:
    try:
        table = database.get_table_by_name(table_name)
        if table is None:
            raise ValueError("Missing table")
        columns = {column.name.casefold(): i for i, column in enumerate(table.columns)}
        if "id" not in columns or "blob" not in columns:
            raise ValueError("Missing Id or Blob column")
        id_column, blob_column = columns["id"], columns["blob"]
        count = table.get_number_of_records()
    except _ESE_READ_ERRORS as error:
        on_read_error(f"{table_name} table: {error}")
        return

    for index in range(count):
        try:
            record = table.get_record(index)
            row_id = _read_id(record, id_column)
        except _ESE_READ_ERRORS as error:
            on_read_error(f"{table_name} row {index + 1}: {error}")
            continue
        try:
            blob = _read_blob(record, blob_column)
        except _ESE_READ_ERRORS as error:
            on_read_error(f"{table_name} row {row_id} cannot read Blob: {error}")
            blob = None
        yield row_id, blob


def iter_ese_jobs(
    path: str,
    state: str,
    on_error: Callable[[str], None],
    *,
    on_orphan_file: Callable[[BitsFile], None] | None = None,
) -> Iterator[BitsJob]:
    def on_read_error(detail: str) -> None:
        on_error(f"BITS ESE {detail} (database state: {state})")

    database = pyesedb.file()
    try:
        database.open(path, "r")
    except _ESE_READ_ERRORS as error:
        diagnostic = "recovery_required: " if state == "dirty_shutdown" else ""
        on_error(f"{diagnostic}BITS ESE open failed (database state: {state}): {error}")
        return

    try:
        files = {}
        for file_id, blob in _table_rows(database, "Files", on_read_error):
            entry = BitsFile(file_id=file_id)
            if blob is not None:
                try:
                    entry = decode_ese_file(blob, file_id)
                except ValueError as error:
                    on_error(f"BITS ESE Files row {file_id}: {error}")
            files[file_id] = entry

        linked_ids = set()
        for job_id, blob in _table_rows(database, "Jobs", on_read_error):
            job = BitsJob(job_id=job_id)
            references = []
            if blob is not None:
                try:
                    job, references = decode_ese_job(blob, job_id, on_error)
                except ValueError as error:
                    on_error(f"BITS ESE Jobs row {job_id}: {error}")
            for file_id in references:
                entry = files.get(file_id)
                if entry is None:
                    on_error(f"BITS ESE job {job_id} references missing file {file_id}")
                    entry = BitsFile(file_id=file_id)
                else:
                    linked_ids.add(file_id)
                job.files.append(entry)
            yield job

        if on_orphan_file is not None:
            for file_id, entry in files.items():
                if file_id not in linked_ids:
                    on_orphan_file(entry)
    finally:
        try:
            database.close()
        except _ESE_READ_ERRORS as error:
            on_error(f"BITS ESE close failed: {error}")
