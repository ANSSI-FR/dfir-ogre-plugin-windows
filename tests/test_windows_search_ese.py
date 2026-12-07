"""ESE Windows Search table and column decoding."""

import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

import pyesedb

from dfir_ogre_plugin_windows.windows_search.ese import iter_ese_search
from dfir_ogre_plugin_windows.windows_search.sqlite import iter_sqlite_search

_PROPERTIES = {
    "System.ItemPathDisplay": ("path", "text"),
    "System.DateModified": ("file_modified", "filetime"),
    "System.Search.GatherTime": ("indexed_at", "filetime"),
    "System.Size": ("file_size", "uint"),
}
_FILE_MODIFIED = 133202864380000001
_INDEXED_AT = 133202864380000079


def _record(*values, text=None):
    row = Mock(spec=pyesedb.record)
    row.get_value_data.side_effect = lambda position: values[position]
    row.get_value_data_as_integer.side_effect = lambda position: values[position]
    row.get_value_data_as_string.side_effect = ({} if text is None else text).get
    row.is_long_value.return_value = False
    row.is_multi_value.return_value = False
    return row


def _table(names, rows):
    table = Mock(spec=pyesedb.table)
    table.columns = [SimpleNamespace(name=name) for name in names]
    table.get_number_of_records.return_value = len(rows)
    table.get_record.side_effect = rows
    return table


class WindowsSearchEseTest(TestCase):
    def _parse(self, tables):
        db = Mock(spec=pyesedb.file)
        db.get_table_by_name.side_effect = tables.get
        path = Path("Windows.edb")
        with patch.object(pyesedb, "file", return_value=db):
            output = list(iter_ese_search(path, _PROPERTIES))
        db.open.assert_called_once_with(str(path), "r")
        db.close.assert_called_once_with()
        return output

    def test_reads_named_property_fields_and_keeps_distinct_filetimes(self):
        names = [
            "WorkID",
            "4447-System_ItemPathDisplay",
            "15F-System_DateModified",
            "4631F-System_Search_GatherTime",
            "13F-System_Size",
        ]
        rows = [
            _record(
                11,
                b"compressed",
                _FILE_MODIFIED.to_bytes(8, "little"),
                _INDEXED_AT.to_bytes(8, "little"),
                b"********",
                text={1: r"C:\notes.txt"},
            ),
            OSError("Unreadable record"),
            _record(12, None, None, None, (28).to_bytes(8, "little")),
        ]
        self.assertEqual(
            self._parse({"SystemIndex_PropertyStore": _table(names, rows)}),
            [
                (
                    "windows_search_item",
                    {
                        "work_id": 11,
                        "path": r"C:\notes.txt",
                        "file_modified": _FILE_MODIFIED,
                        "indexed_at": _INDEXED_AT,
                    },
                ),
                ("windows_search_item", {"work_id": 12, "file_size": 28}),
            ],
        )

    def test_reads_gather_path_and_big_endian_last_modified(self):
        names = ["DocumentID", "ScopeID", "FileName", "LastModified"]
        rows = [
            _record(
                11, 5, None, _FILE_MODIFIED.to_bytes(8, "big"), text={2: "notes.txt"}
            )
        ]
        paths = _table(
            ["Scope", "Parent", "Name"], [_record(5, 2, None, text={2: "Users"})]
        )
        self.assertEqual(
            self._parse(
                {
                    "SystemIndex_Gthr": _table(names, rows),
                    "SystemIndex_GthrPth": paths,
                }
            ),
            [
                (
                    "windows_search_gather",
                    {
                        "work_id": 11,
                        "scope_id": 5,
                        "file_name": "notes.txt",
                        "file_modified": _FILE_MODIFIED,
                        "parent_scope_id": 2,
                        "parent_name": "Users",
                    },
                ),
            ],
        )

    def test_both_formats_enrich_only_scopes_with_one_distinct_parent(self):
        documents = [(11, 1), (12, 2), (13, 3), (14, 4)]
        paths = [
            (1, None, "Users"),
            (1, None, "Users"),
            (2, 4, "One"),
            (2, 4, "one"),
            (2, 4, "One"),
            (3, 5, None),
            (3, 5, None),
            (3, 5, "Three"),
            (4, None, "Four"),
            (4, 6, "Four"),
        ]
        ese = self._parse(
            {
                "SystemIndex_Gthr": _table(
                    ["DocumentID", "ScopeID"], [_record(*row) for row in documents]
                ),
                "SystemIndex_GthrPth": _table(
                    ["Scope", "Parent", "Name"],
                    [
                        _record(scope, parent, text={2: name})
                        for scope, parent, name in paths
                    ],
                ),
            }
        )
        with TemporaryDirectory() as temp:
            path = Path(temp) / "Windows-gather.db"
            with closing(sqlite3.connect(path)) as writer:
                writer.executescript("""
                    CREATE TABLE SystemIndex_Gthr(DocumentID INTEGER, ScopeID INTEGER);
                    CREATE TABLE SystemIndex_GthrPth(Scope INTEGER, Parent INTEGER, Name TEXT COLLATE NOCASE);
                """)
                writer.executemany(
                    "INSERT INTO SystemIndex_Gthr VALUES (?, ?)", documents
                )
                writer.executemany(
                    "INSERT INTO SystemIndex_GthrPth VALUES (?, ?, ?)", paths
                )
                writer.commit()
            sqlite = list(iter_sqlite_search(path, {}))

        self.assertCountEqual(
            ese,
            [
                (
                    "windows_search_gather",
                    {"work_id": 11, "scope_id": 1, "parent_name": "Users"},
                ),
                ("windows_search_gather", {"work_id": 12, "scope_id": 2}),
                ("windows_search_gather", {"work_id": 13, "scope_id": 3}),
                ("windows_search_gather", {"work_id": 14, "scope_id": 4}),
            ],
        )
        self.assertCountEqual(sqlite, ese)

    def test_reads_legacy_property_table_with_big_endian_binary_values(self):
        names = ["DocID", "System_DateModified", "System_Size"]
        row = _record(11, _FILE_MODIFIED.to_bytes(8, "big"), (28).to_bytes(8, "big"))
        self.assertEqual(
            self._parse({"SystemIndex_0A": _table(names, [row])}),
            [
                (
                    "windows_search_item",
                    {"work_id": 11, "file_modified": _FILE_MODIFIED, "file_size": 28},
                ),
            ],
        )

    def test_bad_property_schema_preserves_gather(self):
        db = Mock(spec=pyesedb.file)
        db.get_table_by_name.side_effect = {
            "SystemIndex_PropertyStore": _table(["Unknown"], []),
            "SystemIndex_Gthr": _table(["DocumentID"], [_record(123)]),
        }.get
        errors = []
        with patch.object(pyesedb, "file", return_value=db):
            rows = list(
                iter_ese_search(Path("Windows.edb"), _PROPERTIES, errors.append)
            )
        self.assertEqual(rows, [("windows_search_gather", {"work_id": 123})])
        self.assertEqual(len(errors), 1)
        self.assertIn("workid", errors[0])

    def test_rejects_an_unrelated_ese_database(self):
        with self.assertRaisesRegex(ValueError, "Windows Search"):
            self._parse({})
