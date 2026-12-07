"""Read Windows Search property and gather tables from collected SQLite files."""

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing
from itertools import groupby
from pathlib import Path
from typing import Any

_METADATA = "SystemIndex_1_PropertyStore_Metadata"
_PROPERTIES = "SystemIndex_1_PropertyStore"
_GATHER = "SystemIndex_Gthr"
_GATHER_PATH = "SystemIndex_GthrPth"
_STORAGE_TYPES = {"text": 11, "uint": 12, "filetime": 12}


def _decode(value: object, kind: str) -> str | int | None:
    if kind == "text":
        if isinstance(value, str):
            return value
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return None

    if isinstance(value, int) and value >= 0:
        return value
    sizes = (8,) if kind == "filetime" else (1, 2, 4, 8)
    if isinstance(value, bytes) and len(value) in sizes:
        return int.from_bytes(value, "little")
    return None


def _read_items(
    connection: sqlite3.Connection, properties: dict[str, tuple[str, str]]
) -> Iterator[tuple[str, dict[str, Any]]]:
    if not properties:
        return
    parameters = ", ".join(["?"] * len(properties))
    selected = {}
    for column, name, storage_type in connection.execute(
        f"SELECT Id, Name, StorageType FROM {_METADATA} WHERE Name IN ({parameters})",
        tuple(properties),
    ):
        property_type = properties.get(name)
        if (
            property_type is not None
            and storage_type == _STORAGE_TYPES[property_type[1]]
        ):
            selected[column] = property_type
    if not selected:
        return

    parameters = ", ".join(["?"] * len(selected))
    rows = connection.execute(
        f"SELECT WorkId, ColumnId, Value FROM {_PROPERTIES} "
        f"WHERE ColumnId IN ({parameters}) ORDER BY WorkId, ColumnId",
        tuple(selected),
    )
    for work_id, records in groupby(rows, key=lambda row: row[0]):
        if not isinstance(work_id, int) or work_id < 0:
            continue
        values: dict[str, Any] = {"work_id": work_id}
        for _, column, raw in records:
            field, kind = selected[column]
            value = _decode(raw, kind)
            if value is not None:
                values.setdefault(field, value)
        yield "windows_search_item", values


def _columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {
        row[1].casefold() for row in connection.execute(f"PRAGMA table_info({table})")
    }


def _read_gather(
    connection: sqlite3.Connection,
) -> Iterator[tuple[str, dict[str, Any]]]:
    columns = _columns(connection, _GATHER)
    if "documentid" not in columns:
        raise ValueError("Windows Search gather table has no DocumentID column")
    selected = ["g.DocumentID"]
    fields = []
    for column, name, kind in (
        ("ScopeID", "scope_id", "uint"),
        ("FileName", "file_name", "text"),
        ("LastModified", "file_modified", "filetime"),
    ):
        if column.casefold() in columns:
            selected.append(f"g.{column}")
            fields.append((name, kind))

    parent = _columns(connection, _GATHER_PATH)
    join = ""
    if "scopeid" in columns and "scope" in parent:
        parent_fields = []
        for column, name, kind in (
            ("Parent", "parent_scope_id", "uint"),
            ("Name", "parent_name", "text"),
        ):
            if column.casefold() in parent:
                parent_fields.append(f"{column} COLLATE BINARY AS {name}")
                selected.append(f"p.{name}")
                fields.append((name, kind))
        if parent_fields:
            join = (
                f" LEFT JOIN (SELECT * FROM (SELECT DISTINCT Scope, {', '.join(parent_fields)} "
                f"FROM {_GATHER_PATH}) GROUP BY Scope HAVING COUNT(*) = 1) p "
                "ON g.ScopeID = p.Scope"
            )

    for work_id, *raw_fields in connection.execute(
        f"SELECT {', '.join(selected)} FROM {_GATHER} g{join}"
    ):
        work_id = _decode(work_id, "uint")
        if work_id is None:
            continue
        values: dict[str, Any] = {"work_id": work_id}
        for (field, kind), raw in zip(fields, raw_fields):
            value = _decode(raw, kind)
            if value is not None:
                values[field] = value
        yield "windows_search_gather", values


def iter_sqlite_search(
    path: Path,
    properties: dict[str, tuple[str, str]],
    on_error: Callable[[str], None] | None = None,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Read a standalone SQLite database prepared by Ogre."""
    uri = path.resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.execute("PRAGMA query_only=ON")
        connection.text_factory = lambda raw: raw.decode("utf-8", errors="replace")
        tables = {
            name.casefold()
            for (name,) in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        items = {_METADATA.casefold(), _PROPERTIES.casefold()} <= tables
        gather = _GATHER.casefold() in tables
        if not items and not gather:
            raise ValueError("Unrecognized Windows Search SQLite schema")
        if items:
            try:
                yield from _read_items(connection, properties)
            except sqlite3.Error as error:
                if on_error is None:
                    raise
                on_error(f"Windows Search {path} property store: {error}")
        if gather:
            yield from _read_gather(connection)
