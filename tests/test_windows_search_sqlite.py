import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from unittest import TestCase

from dfir_ogre_plugin_windows.windows_search.sqlite import iter_sqlite_search


_METADATA = "SystemIndex_1_PropertyStore_Metadata"
_PROPERTIES = "SystemIndex_1_PropertyStore"
_FIELDS = {
    "System.ItemPathDisplay": ("path", "text"),
    "System.DateModified": ("file_modified", "filetime"),
    "System.Search.GatherTime": ("indexed_at", "filetime"),
    "System.Size": ("size", "uint"),
}
_FILE_MODIFIED = 132930624000000000
_INDEXED_AT = 133031424000000000


def _create_property_store(connection: sqlite3.Connection) -> None:
    connection.executescript(
        f"""
        CREATE TABLE {_METADATA}(Id INTEGER, Name TEXT, StorageType INTEGER);
        CREATE TABLE {_PROPERTIES}(WorkId INTEGER, ColumnId INTEGER, Value BLOB);
        """
    )
    connection.executemany(
        f"INSERT INTO {_METADATA} VALUES (?, ?, ?)",
        [
            (1, "System.ItemPathDisplay", 11),
            (2, "System.DateModified", 12),
            (3, "System.Search.GatherTime", 12),
            (4, "System.Size", 12),
            (5, "System.Unselected", 11),
        ],
    )


class WindowsSearchSqliteTest(TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def read(self, path: Path):
        return list(iter_sqlite_search(path, _FIELDS))

    def test_properties_group_out_of_order_rows_and_keep_both_dates(self):
        path = self.root / "Windows.db"
        with closing(sqlite3.connect(path)) as writer:
            _create_property_store(writer)
            writer.executemany(
                f"INSERT INTO {_PROPERTIES} VALUES (?, ?, ?)",
                [
                    (42, 3, _INDEXED_AT),
                    (12, 1, "first"),
                    (42, 2, _FILE_MODIFIED.to_bytes(8, "little")),
                    (12, 2, b"wrong"),
                    (42, 1, b"C:\\Users\\test.txt"),
                    (42, 4, (2**64 - 1).to_bytes(8, "little")),
                    (42, 5, "not selected"),
                ],
            )
            writer.commit()

        self.assertEqual(
            self.read(path),
            [
                ("windows_search_item", {"work_id": 12, "path": "first"}),
                (
                    "windows_search_item",
                    {
                        "work_id": 42,
                        "path": "C:\\Users\\test.txt",
                        "size": 2**64 - 1,
                        "file_modified": _FILE_MODIFIED,
                        "indexed_at": _INDEXED_AT,
                    },
                ),
            ],
        )

    def test_gather_keeps_rows_with_missing_or_ambiguous_path_metadata(self):
        path = self.root / "Windows-gather.db"
        with closing(sqlite3.connect(path)) as writer:
            writer.executescript(
                """
                CREATE TABLE SystemIndex_Gthr(
                    DocumentID INTEGER, ScopeID INTEGER, FileName TEXT, LastModified BLOB
                );
                CREATE TABLE SystemIndex_GthrPth(Scope INTEGER, Parent INTEGER, Name TEXT);
                INSERT INTO SystemIndex_GthrPth VALUES (1, 3, 'folder');
                INSERT INTO SystemIndex_GthrPth VALUES (2, 4, 'one'), (2, 5, 'two');
                """
            )
            writer.executemany(
                "INSERT INTO SystemIndex_Gthr VALUES (?, ?, ?, ?)",
                [
                    (11, 1, "matched.txt", _FILE_MODIFIED.to_bytes(8, "little")),
                    (12, 2, "ambiguous.txt", _INDEXED_AT),
                    (13, 7, "missing.txt", b"broken"),
                ],
            )
            writer.commit()

        result = {
            row["work_id"]: row
            for kind, row in self.read(path)
            if kind == "windows_search_gather"
        }
        self.assertEqual(
            result,
            {
                11: {
                    "work_id": 11,
                    "scope_id": 1,
                    "parent_scope_id": 3,
                    "parent_name": "folder",
                    "file_name": "matched.txt",
                    "file_modified": _FILE_MODIFIED,
                },
                12: {
                    "work_id": 12,
                    "scope_id": 2,
                    "file_name": "ambiguous.txt",
                    "file_modified": _INDEXED_AT,
                },
                13: {"work_id": 13, "scope_id": 7, "file_name": "missing.txt"},
            },
        )
        self.assertEqual(len(self.read(path)), 3)

    def test_gather_reads_a_document_id_without_optional_columns(self):
        path = self.root / "Windows-gather.db"
        with closing(sqlite3.connect(path)) as writer:
            writer.executescript(
                """
                CREATE TABLE SystemIndex_Gthr(DocumentID INTEGER);
                INSERT INTO SystemIndex_Gthr VALUES (5);
                """
            )
        self.assertEqual(self.read(path), [("windows_search_gather", {"work_id": 5})])

    def test_reports_unrecognized_schema(self):
        path = self.root / "unrelated.db"
        with closing(sqlite3.connect(path)) as writer:
            writer.execute("CREATE TABLE unrelated (Id INTEGER)")
        with self.assertRaisesRegex(ValueError, "Windows Search"):
            self.read(path)
