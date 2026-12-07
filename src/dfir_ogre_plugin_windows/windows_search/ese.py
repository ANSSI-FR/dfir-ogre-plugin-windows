"""Read indexed item and gather records from Windows Search ESE databases."""

import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pyesedb

logger = logging.getLogger(__name__)

_PROPERTY_STORE = "SystemIndex_PropertyStore"
_LEGACY_PROPERTY_STORE = "SystemIndex_0A"
_GATHER = "SystemIndex_Gthr"
_GATHER_PATH = "SystemIndex_GthrPth"
_READ_ERRORS = (OSError, RuntimeError, TypeError, ValueError, OverflowError)
_INTEGER_TYPES = {
    pyesedb.column_types.INTEGER_8BIT_UNSIGNED,
    pyesedb.column_types.INTEGER_16BIT_SIGNED,
    pyesedb.column_types.INTEGER_16BIT_UNSIGNED,
    pyesedb.column_types.INTEGER_32BIT_SIGNED,
    pyesedb.column_types.INTEGER_32BIT_UNSIGNED,
    pyesedb.column_types.INTEGER_64BIT_SIGNED,
}


def _read_value(
    row: pyesedb.record, column: int, kind: str, byte_order: str
) -> str | int | None:
    if row.is_multi_value(column):
        return None
    if kind == "id":
        return row.get_value_data_as_integer(column)
    if kind == "text":
        if row.is_long_value(column):
            long_value = row.get_value_data_as_long_value(column)
            text = long_value.get_data_as_string() if long_value is not None else None
        else:
            text = row.get_value_data_as_string(column)
        return (text or "").rstrip("\0") or None
    column_type = row.get_column_type(column)
    if kind == "uint" and column_type in _INTEGER_TYPES:
        integer = row.get_value_data_as_integer(column)
        return integer if integer is not None and integer >= 0 else None
    if kind == "filetime" and column_type == pyesedb.column_types.DATE_TIME:
        # A Jet DATE_TIME is an OLE Automation date.
        return None
    raw = row.get_value_data(column)
    if raw is None or raw == b"********":
        return None
    if kind == "filetime" and len(raw) != 8:
        return None
    if len(raw) not in (1, 2, 4, 8):
        return None
    return int.from_bytes(raw, byte_order)


def _rows(
    table: pyesedb.table,
    columns: dict[int, tuple[str, str]],
    table_name: str,
    byte_order: str,
) -> Iterator[dict[str, Any]]:
    for index in range(table.get_number_of_records()):
        try:
            row = table.get_record(index)
        except _READ_ERRORS as error:
            logger.warning(
                "Windows Search ESE %s row %d: %s", table_name, index + 1, error
            )
            continue
        result = {}
        for position, (field, kind) in columns.items():
            try:
                value = _read_value(row, position, kind, byte_order)
            except _READ_ERRORS as error:
                logger.warning(
                    "Windows Search ESE %s row %d field %s: %s",
                    table_name,
                    index + 1,
                    field,
                    error,
                )
                continue
            if value is not None:
                result[field] = value
        yield result


def _items(
    table: pyesedb.table,
    table_name: str,
    properties: dict[str, tuple[str, str]],
) -> Iterator[dict[str, Any]]:
    by_name = {
        name.replace(".", "_").casefold(): value for name, value in properties.items()
    }
    legacy = table_name == _LEGACY_PROPERTY_STORE
    identifier = "docid" if legacy else "workid"
    by_name[identifier] = ("work_id", "id")
    columns = {}
    for index, column in enumerate(table.columns):
        name = column.name.split("-", 1)[-1].casefold()
        if name in by_name:
            columns[index] = by_name[name]
    if ("work_id", "id") not in columns.values():
        raise ValueError(f"Windows Search {table_name} lacks {identifier}")
    # The legacy property table stores its binary sizes and FILETIMEs big-endian.
    for row in _rows(table, columns, table_name, "big" if legacy else "little"):
        if row.get("work_id", 0) > 0:
            yield row


def _columns(
    table: pyesedb.table,
    fields: dict[str, tuple[str, str]],
) -> dict[int, tuple[str, str]]:
    return {
        index: fields[column.name.casefold()]
        for index, column in enumerate(table.columns)
        if column.name.casefold() in fields
    }


def _gather_paths(paths: pyesedb.table | None) -> dict[int, dict[str, Any]]:
    if paths is None:
        return {}
    columns = _columns(
        paths,
        {
            "scope": ("scope_id", "id"),
            "parent": ("parent_scope_id", "id"),
            "name": ("parent_name", "text"),
        },
    )
    if ("scope_id", "id") not in columns.values():
        return {}
    by_scope = {}
    for row in _rows(paths, columns, _GATHER_PATH, "little"):
        scope = row.pop("scope_id", None)
        if scope is not None:
            if scope in by_scope and by_scope[scope] != row:
                by_scope[scope] = {}
            else:
                by_scope[scope] = row
    return by_scope


def _gather(
    table: pyesedb.table, paths: pyesedb.table | None
) -> Iterator[dict[str, Any]]:
    columns = _columns(
        table,
        {
            "documentid": ("work_id", "id"),
            "scopeid": ("scope_id", "id"),
            "filename": ("file_name", "text"),
            "lastmodified": ("file_modified", "filetime"),
        },
    )
    if ("work_id", "id") not in columns.values():
        raise ValueError(f"Windows Search {_GATHER} lacks DocumentID")
    by_scope = _gather_paths(paths)
    # ESE uses big-endian FILETIME in Gather.LastModified, even when the
    # property store's System.DateModified uses little-endian FILETIME.
    for row in _rows(table, columns, _GATHER, "big"):
        if row.get("work_id", 0) > 0:
            row.update(by_scope.get(row.get("scope_id"), {}))
            yield row


def iter_ese_search(
    path: Path,
    properties: dict[str, tuple[str, str]],
    on_error: Callable[[str], None] | None = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Yield records from readable ESE tables without modifying the database."""
    database = pyesedb.file()
    database.open(str(path), "r")
    try:
        try:
            table_name = _PROPERTY_STORE
            table = database.get_table_by_name(table_name)
            if table is None:
                table_name = _LEGACY_PROPERTY_STORE
                table = database.get_table_by_name(table_name)
            if table is not None:
                for row in _items(table, table_name, properties):
                    yield "windows_search_item", row
            found_items = table is not None
        except _READ_ERRORS as error:
            if on_error is None:
                raise
            on_error(f"Windows Search {path} property store: {error}")
            found_items = True
        gather = database.get_table_by_name(_GATHER)
        if not found_items and gather is None:
            raise ValueError("No supported Windows Search ESE tables")
        if gather is not None:
            for row in _gather(gather, database.get_table_by_name(_GATHER_PATH)):
                yield "windows_search_gather", row
    finally:
        database.close()
