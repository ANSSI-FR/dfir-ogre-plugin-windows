import json
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import UUID

from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.ual import UserAccessLogging

from . import CONF_FOLDER


ROLE = UUID("10a9226f-50ee-49d8-a393-9a501d47ce04")
OTHER_ROLE = UUID("24eb53a0-dd38-4e31-b6bb-c31d85e8d90e")
YEARLY = "{03A01CC5-91BB-4936-B685-63697785D39E}.mdb"
SUM = r"C:\Windows\System32\LogFiles\SUM"


def filetime(year, month, day):
    days = (datetime(year, month, day) - datetime(1601, 1, 1)).days
    return (days * 864_000_000_000).to_bytes(8, "little")


class EseRow:
    def __init__(self, names, values):
        self.values = [values.get(name) for name in names]

    def get_value_data(self, index):
        return self.values[index]

    def get_value_data_as_string(self, index):
        data = self.get_value_data(index)
        return data.decode("utf-16-le") if data is not None else None

    def get_value_data_as_integer(self, index):
        data = self.get_value_data(index)
        return int.from_bytes(data, "little") if data is not None else None

    def is_long_value(self, index):
        return False


class EseTable:
    def __init__(self, *rows):
        names = list(dict.fromkeys(name for row in rows for name in row))
        self.columns = [SimpleNamespace(name=name) for name in names]
        self.records = [EseRow(names, row) for row in rows]

    def get_number_of_records(self):
        return len(self.records)

    def get_record(self, index):
        return self.records[index]


class EseFile:
    def __init__(self, databases):
        self.databases = databases

    def open(self, path, mode):
        if mode != "r":
            raise ValueError(f"Unsupported mode: {mode}")
        self.tables = self.databases[path]

    def get_table_by_name(self, name):
        return self.tables.get(name)

    def close(self):
        self.tables = None


def client(role=ROLE, **values):
    row = {
        "RoleGuid": role.bytes_le,
        "Address": b"\x0a\x0a\x0c\xc8",
        "AuthenticatedUserName": "LAB\\user\0".encode("utf-16-le"),
        "InsertDate": filetime(2024, 2, 29),
        "LastAccess": filetime(2024, 2, 29),
        "Day60": b"\x03\0",
    }
    row.update(values)
    return row


def role_entry(name):
    return EseTable(
        {"RoleGuid": ROLE.bytes_le, "RoleName": (name + "\0").encode("utf-16-le")}
    )


class TestUserAccessLogging(TestCase):
    def parse(self, *sources, recovered_indexes=()):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            config = RunConfiguration(
                [
                    OutputConfiguration("raw", temporary, include_empty=False),
                    OutputConfiguration("timeline", temporary, with_timeline=True),
                ]
            )
            entries = []
            databases = {}
            for index, (original, archive, vss, tables) in enumerate(sources):
                path = folder / f"extracted_{index}.data"
                entry_config = config
                if index in recovered_indexes:
                    path = folder / f"recovered_{index}" / path.name
                    path.parent.mkdir()
                    entry_config = RunConfiguration(
                        config.output,
                        False,
                        {"ese_source_directory": str(folder)},
                    )
                path.touch()
                metadata = Metadata("server")
                metadata.original_filename = original
                metadata.archive = archive
                metadata.vss = vss
                entries.append(BatchEntry(str(path), entry_config, metadata))
                databases[str(path)] = tables

            with patch("pyesedb.file", side_effect=lambda: EseFile(databases)):
                report = UserAccessLogging().parse(
                    entries, str(Path(CONF_FOLDER) / "ual.xml")
                )
            self.assertEqual(report.num_errors, 0, report.last_error)
            timeline_file = folder / "timeline.ual_daily_access.jsonl"
            if timeline_file.exists():
                self.assertEqual(timeline_file.read_text(encoding="utf-8"), "")
            raw_file = folder / "raw.ual_daily_access.jsonl"
            return [
                json.loads(row)
                for row in raw_file.read_text(encoding="utf-8").splitlines()
            ]

    def test_ual_daily_count_is_not_split_into_sessions(self):
        original = SUM + r"\Current.mdb"
        rows = self.parse(
            (
                original,
                "first.7z",
                None,
                {
                    "CLIENTS": EseTable(
                        client(Day61=b"\0\0"),
                        client(
                            OTHER_ROLE,
                            Address=bytes.fromhex("20010db8000000000000000000000001"),
                            Day60=b"\x00\x80",
                        ),
                    )
                },
            ),
            (
                SUM + r"\SystemIdentity.mdb",
                "first.7z",
                None,
                {"ROLE_IDS": role_entry("File Server")},
            ),
        )
        self.assertEqual(
            [
                (
                    r["role_guid"],
                    r["username"],
                    r["client_ip"],
                    r["access_date"],
                    r["access_count"],
                )
                for r in rows
            ],
            [
                (str(ROLE), r"LAB\user", "10.10.12.200", "2024-02-29", 3),
                (str(OTHER_ROLE), r"LAB\user", "2001:db8::1", "2024-02-29", 32768),
            ],
        )
        self.assertEqual(rows[0]["role_description"], "File Server")
        self.assertNotIn("role_description", rows[1])
        self.assertEqual(rows[0]["ogre_md"]["original_filename"], original)

    def test_yearly_calendar_comes_from_its_identity_database(self):
        rows = self.parse(
            (
                SUM + "\\" + YEARLY,
                "first.7z",
                None,
                {
                    "CLIENTS": EseTable(
                        client(
                            InsertDate=None,
                            LastAccess=None,
                            Day60=None,
                            Day366=b"\x05\0",
                        ),
                    )
                },
            ),
            (
                SUM + r"\SystemIdentity.mdb",
                "first.7z",
                None,
                {
                    "CHAINED_DATABASES": EseTable(
                        {
                            "Year": b"\xe8\x07",
                            "FileName": (YEARLY.lower() + "\0").encode("utf-16-le"),
                        },
                    )
                },
            ),
        )
        self.assertEqual(
            [(r["access_date"], r["day_of_year"], r["access_count"]) for r in rows],
            [("2024-12-31", 366, 5)],
        )

    def test_unrelated_or_ambiguous_identity_does_not_enrich_clients(self):
        original = SUM + r"\Current.mdb"
        identity = SUM + r"\SystemIdentity.mdb"
        roles = {"ROLE_IDS": role_entry("Wrong role description")}
        for companions in (
            [(identity, "second.7z", None, roles)],
            [(identity, "first.7z", "snapshot", roles)],
            [("D" + identity[1:], "first.7z", None, roles)],
            [(SUM + r"\other\SystemIdentity.mdb", "first.7z", None, roles)],
            [(identity, "first.7z", None, roles), (identity, "first.7z", None, roles)],
        ):
            with self.subTest(companions=companions):
                rows = self.parse(
                    (original, "first.7z", None, {"CLIENTS": EseTable(client())}),
                    *companions,
                )
                self.assertEqual(
                    [(r["access_date"], r["access_count"]) for r in rows],
                    [("2024-02-29", 3)],
                )
                self.assertNotIn("role_description", rows[0])

    def test_recovered_copy_uses_the_collected_identity_database(self):
        rows = self.parse(
            (SUM + r"\Current.mdb", "first.7z", None, {"CLIENTS": EseTable(client())}),
            (
                SUM + r"\SystemIdentity.mdb",
                "first.7z",
                None,
                {"ROLE_IDS": role_entry("Collected role")},
            ),
            recovered_indexes=(0,),
        )
        self.assertEqual([row["role_description"] for row in rows], ["Collected role"])

    def test_unresolved_calendar_keeps_the_access_bucket(self):
        rows = self.parse(
            (
                SUM + "\\" + YEARLY,
                "first.7z",
                None,
                {
                    "CLIENTS": EseTable(
                        client(InsertDate=None, LastAccess=None),
                        client(
                            InsertDate=filetime(2025, 12, 31),
                            LastAccess=filetime(2025, 12, 31),
                            Day60=None,
                            Day366=b"\x02\0",
                        ),
                    )
                },
            ),
        )
        self.assertEqual(
            [(r["day_of_year"], r["access_count"]) for r in rows], [(60, 3), (366, 2)]
        )
        self.assertTrue(all("access_date" not in r for r in rows))
