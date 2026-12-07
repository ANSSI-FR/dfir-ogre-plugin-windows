"""Read the Windows Search property index and gatherer records offline."""

import sqlite3
from contextlib import ExitStack, closing
from pathlib import Path

from dfir_ogre_common import (
    BatchEntry,
    OgreBatchedPlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    RunReport,
    Value,
)

from ..common import filetime_to_utc
from .ese import iter_ese_search
from .sqlite import iter_sqlite_search
from ..windows_store import store_entry_basename

_PROPERTIES = {
    "System.ItemPathDisplay": ("item_path", "text"),
    "System.ItemUrl": ("item_url", "text"),
    "System.Link.TargetUrl": ("target_url", "text"),
    "System.ItemType": ("item_type", "text"),
    "System.ItemNameDisplay": ("item_name", "text"),
    "System.Title": ("title", "text"),
    "System.FileOwner": ("file_owner", "text"),
    "System.ComputerName": ("indexed_computer_name", "text"),
    "System.Size": ("file_size", "uint"),
    "System.DateCreated": ("file_created", "filetime"),
    "System.DateModified": ("file_modified", "filetime"),
    "System.DateAccessed": ("file_accessed", "filetime"),
    "System.Search.GatherTime": ("indexed_at", "filetime"),
    "System.ItemDate": ("item_date", "filetime"),
    "System.Link.DateVisited": ("link_visited_at", "filetime"),
}
_DATE_FIELDS = {field for field, kind in _PROPERTIES.values() if kind == "filetime"}


def _format(path: Path, name: str) -> str:
    if name == "windows.edb":
        return "ese"
    with path.open("rb") as stream:
        header = stream.read(16)
    if header == b"SQLite format 3\0":
        return "sqlite"
    if header[4:8] == b"\xef\xcd\xab\x89":
        return "ese"
    raise ValueError("unrecognized Windows Search database header")


def _make_record(fields: dict[str, object], name: str, file_format: str) -> Record:
    record = Record()
    record.add("database_name", Value.String(name))
    record.add("database_format", Value.String(file_format))
    for field, cell in fields.items():
        if isinstance(cell, str):
            record.add(field, Value.String(cell))
        elif isinstance(cell, int) and field in _DATE_FIELDS:
            if cell <= 0:
                continue
            try:
                timestamp = filetime_to_utc(cell)
            except (OSError, OverflowError, ValueError):
                continue
            record.add(field, Value.Date(timestamp))
        elif isinstance(cell, int) and 0 <= cell < 2**64:
            record.add(field, Value.UInt(cell))
    return record


def _parse_database(
    entry: BatchEntry,
    name: str,
    config: PluginConfiguration,
    report: RunReport,
) -> None:
    path = Path(entry.file)
    with ExitStack() as stack:
        outputs: dict[str, Output] = {}
        try:
            file_format = _format(path, name)
            rows = (
                iter_ese_search(path, _PROPERTIES, report.add_error)
                if file_format == "ese"
                else iter_sqlite_search(path, _PROPERTIES, report.add_error)
            )
            for data_type, fields in stack.enter_context(closing(rows)):
                output = outputs.get(data_type)
                if output is None:
                    output = stack.enter_context(
                        Output(entry.run_config, config, entry.metadata, data_type)
                    )
                    outputs[data_type] = output
                output.write(_make_record(fields, name, file_format))
        except (OSError, RuntimeError, sqlite3.Error, ValueError) as error:
            report.add_error(f"Windows Search {path}: {error}")
        for output in outputs.values():
            report.add_output_report(output.get_report())


class WindowsSearchIndex(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "WindowsSearchIndex",
            "Read the Windows Search property index and gatherer records",
            accepts_sqlite_wal=True,
        )

    def parse(self, input_files: list[BatchEntry], plugin_file: str) -> RunReport:
        config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        has_database = False
        for entry in input_files:
            name = store_entry_basename(entry)
            if name.endswith(("-wal", "-shm")):
                continue
            has_database = True
            _parse_database(entry, name, config, report)

        if input_files and not has_database:
            report.add_error("Windows Search input contains only SQLite companions")
        return report
