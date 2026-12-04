"""Read daily Windows Server User Access Logging counters from offline ESE stores."""

import re
from calendar import isleap
from collections import defaultdict
from contextlib import contextmanager
from datetime import date, timedelta
from ipaddress import ip_address
from uuid import UUID

import pyesedb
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

from .common import filetime_to_utc, value
from .windows_store import group_windows_stores, store_entry_basename

_DATA_TYPE = "ual_daily_access"
_IDENTITY = "systemidentity.mdb"
_CLIENT_DATABASE = re.compile(
    r"(?:current|\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\})\.mdb"
)
_READ_ERRORS = (OSError, RuntimeError, ValueError)
_ROW_READ_ERRORS = (*_READ_ERRORS, KeyError)


@contextmanager
def _open_database(path: str, report: RunReport):
    database = pyesedb.file()
    try:
        database.open(path, "r")
    except _READ_ERRORS as error:
        report.add_error(f"UAL {path}: {error}")
        yield None
        return
    try:
        yield database
    finally:
        try:
            database.close()
        except _READ_ERRORS as error:
            report.add_error(f"UAL {path}: {error}")


def _table(
    database: pyesedb.file, name: str
) -> tuple[pyesedb.table | None, dict[str, int]]:
    table = database.get_table_by_name(name)
    columns = (
        {}
        if table is None
        else {column.name: index for index, column in enumerate(table.columns)}
    )
    return table, columns


def _text(row: pyesedb.record, column: int) -> str | None:
    if row.is_long_value(column):
        long_value = row.get_value_data_as_long_value(column)
        text = long_value.get_data_as_string() if long_value is not None else None
    else:
        text = row.get_value_data_as_string(column)
    return (text or "").rstrip("\0") or None


def _identity(
    entry: BatchEntry, report: RunReport
) -> tuple[dict[str, str], dict[str, int]]:
    roles = defaultdict(set)
    years = defaultdict(set)
    with _open_database(entry.file, report) as database:
        if database is None:
            return {}, {}
        for name in ("ROLE_IDS", "CHAINED_DATABASES"):
            try:
                table, columns = _table(database, name)
                count = table.get_number_of_records() if table is not None else 0
            except _READ_ERRORS as error:
                report.add_error(f"UAL {entry.file} {name}: {error}")
                continue
            for index in range(count):
                try:
                    row = table.get_record(index)
                    if name == "ROLE_IDS":
                        guid = row.get_value_data(columns["RoleGuid"])
                        role = _text(row, columns["RoleName"])
                        if guid is not None and role is not None:
                            roles[str(UUID(bytes_le=guid))].add(role)
                    else:
                        filename = _text(row, columns["FileName"])
                        year = row.get_value_data_as_integer(columns["Year"])
                        if filename and year is not None and 1601 < year <= 9999:
                            years[filename.casefold()].add(year)
                except _ROW_READ_ERRORS as error:
                    report.add_error(
                        f"UAL {entry.file} {name} row {index + 1}: {error}"
                    )
    return (
        {guid: next(iter(names)) for guid, names in roles.items() if len(names) == 1},
        {
            filename: next(iter(values))
            for filename, values in years.items()
            if len(values) == 1
        },
    )


def _row_year(row: pyesedb.record, columns: dict[str, int]) -> int | None:
    # Current.mdb and unlisted archives have no declared year. Use the row's
    # FILETIMEs only when they identify a single year for the daily buckets.
    years = set()
    for name in ("InsertDate", "LastAccess"):
        if name not in columns:
            continue
        raw = row.get_value_data(columns[name])
        if not raw or len(raw) != 8:
            continue
        try:
            year = filetime_to_utc(int.from_bytes(raw, "little")).year
        except (OverflowError, OSError, ValueError):
            continue
        if year > 1601:
            years.add(year)
    return next(iter(years)) if len(years) == 1 else None


def _read_clients(
    entry: BatchEntry,
    output: Output,
    report: RunReport,
    roles: dict[str, str],
    store_year: int | None,
) -> None:
    with _open_database(entry.file, report) as database:
        if database is None:
            return
        try:
            table, columns = _table(database, "CLIENTS")
            if table is None:
                raise ValueError("Missing CLIENTS table")
            count = table.get_number_of_records()
        except _READ_ERRORS as error:
            report.add_error(f"UAL {entry.file}: {error}")
            return
        days = [
            (day, columns[f"Day{day}"])
            for day in range(1, 367)
            if f"Day{day}" in columns
        ]
        for index in range(count):
            try:
                row = table.get_record(index)
                guid = row.get_value_data(columns["RoleGuid"])
                role_guid = str(UUID(bytes_le=guid)) if guid is not None else None
                address = row.get_value_data(columns["Address"])
                fields = {
                    "role_guid": role_guid,
                    "role_description": roles.get(role_guid)
                    if role_guid is not None
                    else None,
                    "client_ip": str(ip_address(address)) if address else None,
                    "username": _text(row, columns["AuthenticatedUserName"]),
                }
                year = store_year if store_year is not None else _row_year(row, columns)
                year_start = date(year, 1, 1) if year is not None else None
                for day, column in days:
                    access_count = row.get_value_data_as_integer(column)
                    if access_count is None or access_count <= 0:
                        continue
                    record = Record()
                    for field, data in fields.items():
                        if data is not None:
                            record.add(field, value(data))
                    record.add("day_of_year", Value.Int(day))
                    record.add("access_count", Value.Int(access_count))
                    if year_start is not None and (
                        day < 366 or isleap(year_start.year)
                    ):
                        access_date = year_start + timedelta(days=day - 1)
                        record.add("access_date", Value.String(access_date.isoformat()))
                    output.write(record)
            except _ROW_READ_ERRORS as error:
                report.add_error(f"UAL {entry.file} CLIENTS row {index + 1}: {error}")


class UserAccessLogging(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "UserAccessLogging",
            "Read Windows Server UAL daily access counts",
            ese_log_base="Svc",
        )

    def parse(self, input_files: list[BatchEntry], plugin_file: str) -> RunReport:
        config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        for group in group_windows_stores(input_files).values():
            identities = []
            clients = []
            for entry in group:
                name = store_entry_basename(entry)
                if name == _IDENTITY:
                    identities.append(entry)
                elif _CLIENT_DATABASE.fullmatch(name):
                    clients.append((name, entry))
            if not clients:
                continue
            roles, years = (
                _identity(identities[0], report) if len(identities) == 1 else ({}, {})
            )
            for name, entry in clients:
                with Output(
                    entry.run_config, config, entry.metadata, _DATA_TYPE
                ) as output:
                    year = None if name == "current.mdb" else years.get(name)
                    _read_clients(entry, output, report, roles, year)
                    report.add_output_report(output.get_report())
        return report
