import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import dfir_ogre_plugin_windows
from dfir_ogre_common import BatchEntry, Metadata, OutputConfiguration, RunConfiguration

from . import CONF_FOLDER


_SOURCE = r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows" + "\\"
_LIVE = "00000000-0000-0000-0000-000000000000"
_TIME = datetime(2026, 4, 3, 10, 0, tzinfo=timezone.utc)
_FILETIME = 116_444_736_000_000_000 + int(_TIME.timestamp()) * 10_000_000


def create_property_store(connection):
    connection.executescript("""
        CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, Name TEXT, StorageType INTEGER);
        CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER, ColumnId INTEGER, Value, PRIMARY KEY (WorkId, ColumnId));
        INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES
            (1, 'System.ItemPathDisplay', 11), (2, 'System.DateModified', 12), (3, 'System.Search.GatherTime', 12);
    """)


class TestWindowsSearchIndex(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "output"

    def entry(
        self,
        path,
        source_name="Windows.db",
        *,
        snapshot=_LIVE,
        output_name="index",
    ):
        metadata = Metadata("test-host")
        metadata.original_filename = _SOURCE + source_name
        metadata.archive = "capture.7z"
        metadata.subarchive = "GetThis_Additional.7z"
        metadata.archive_filename = f"ABCD_1_2_3_{source_name}_{{{snapshot}}}.data"
        metadata.vss = snapshot
        config = RunConfiguration(
            [
                OutputConfiguration(
                    output_name,
                    str(self.output),
                    format="normalized_jsonl",
                    with_timeline=True,
                ),
            ]
        )
        return BatchEntry(str(path), config, metadata)

    def parse(self, *entries):
        parser = getattr(dfir_ogre_plugin_windows, "WindowsSearchIndex", None)
        self.assertIsNotNone(parser, "WindowsSearchIndex must be registered")
        return parser().parse(
            list(entries), str(Path(CONF_FOLDER) / "windows_search.xml")
        )

    def rows(self, name):
        return [
            json.loads(line)
            for line in (self.output / name).read_text(encoding="utf-8").splitlines()
        ]

    def test_windows_search_preserves_file_and_index_dates_separately(self):
        path = self.root / "index.data"
        with closing(sqlite3.connect(path)) as db:
            create_property_store(db)
            db.executemany(
                "INSERT INTO SystemIndex_1_PropertyStore VALUES (1, ?, ?)",
                [
                    (1, r"C:\Users\example\report.docx"),
                    (2, _FILETIME.to_bytes(8, "little")),
                    (3, (_FILETIME + 36_000_000_000).to_bytes(8, "little")),
                ],
            )
            db.commit()

        original = path.read_bytes()
        report = self.parse(self.entry(path))

        self.assertEqual(report.num_errors, 0, report.last_error)
        (row,) = self.rows("index.windows_search_item.jsonl")
        self.assertEqual(row["work_id"], 1)
        self.assertEqual(row["item_path"], r"C:\Users\example\report.docx")
        self.assertEqual(datetime.fromisoformat(row["file_modified"]), _TIME)
        self.assertEqual(
            datetime.fromisoformat(row["indexed_at"]), _TIME.replace(hour=11)
        )
        self.assertEqual(row["database_name"], "windows.db")
        self.assertEqual(len(self.rows("index.windows_search_item.tl.jsonl")), 2)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse((self.root / "index.data-shm").exists())

    def test_bad_property_schema_preserves_gather_in_same_database(self):
        path = self.root / "Windows.db"
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id, Name);
                CREATE TABLE SystemIndex_1_PropertyStore (WorkId, ColumnId, Value);
                CREATE TABLE SystemIndex_Gthr (DocumentID INTEGER);
                INSERT INTO SystemIndex_Gthr VALUES (123);
            """)
        report = self.parse(self.entry(path))
        self.assertEqual(report.num_errors, 1)
        self.assertIn("StorageType", report.last_error)
        (row,) = self.rows("index.windows_search_gather.jsonl")
        self.assertEqual(row["work_id"], 123)

    def test_bad_index_keeps_other_gather_records(self):
        broken = self.root / "broken.data"
        broken.write_bytes(b"damaged index")
        gather = self.root / "gather.data"
        with closing(sqlite3.connect(gather)) as db:
            db.executescript("""
                CREATE TABLE SystemIndex_Gthr (DocumentID INTEGER, FileName TEXT);
                INSERT INTO SystemIndex_Gthr VALUES (5, 'example.txt');
            """)

        report = self.parse(
            self.entry(broken, output_name="broken"),
            self.entry(gather, "Windows-gather.db", output_name="gather"),
        )

        self.assertEqual(report.num_errors, 1)
        self.assertIn("unrecognized Windows Search database header", report.last_error)
        (row,) = self.rows("gather.windows_search_gather.jsonl")
        self.assertEqual((row["work_id"], row["file_name"]), (5, "example.txt"))
