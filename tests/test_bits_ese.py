from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID
from zipfile import ZipFile

import pyesedb

from dfir_ogre_plugin_windows.bits import ese

from .test_bits import _FILE_ID, _JOB_ID, _file_blob, _job_blob


class TestBitsEse(TestCase):
    def _dirty_database(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        sample = Path(__file__).parent / "data" / "esedb" / "qmgr-win11-24h2.zip"
        with ZipFile(sample) as archive:
            return Path(archive.extract("qmgr.db", temporary.name))

    def test_readable_dirty_database_is_read_only(self):
        database = self._dirty_database()
        path = str(database)
        original_hash = sha256(database.read_bytes()).digest()
        errors = []

        state = ese.read_ese_state(path)

        self.assertEqual(state, "dirty_shutdown")
        self.assertEqual(list(ese.iter_ese_jobs(path, state, errors.append)), [])
        self.assertEqual(errors, [])
        self.assertEqual(sha256(database.read_bytes()).digest(), original_hash)

    def test_unreadable_dirty_database_reports_recovery_required(self):
        database = self._dirty_database()
        database.write_bytes(database.read_bytes()[:56])
        path = str(database)
        errors = []

        state = ese.read_ese_state(path)

        self.assertEqual(state, "dirty_shutdown")
        self.assertEqual(list(ese.iter_ese_jobs(path, state, errors.append)), [])
        self.assertTrue(any("recovery_required" in error for error in errors))

    def test_clean_state_and_truncated_header(self):
        database = self._dirty_database()
        data = database.read_bytes()[:52]
        database.write_bytes(data + b"\x03\x00\x00\x00")
        self.assertEqual(ese.read_ese_state(str(database)), "clean_shutdown")

        database.write_bytes(data)
        with self.assertRaisesRegex(ValueError, "[Tt]runcated.*header"):
            ese.read_ese_state(str(database))

    def test_unreadable_long_value_preserves_the_job_id_and_subsequent_rows(self):
        unreadable_id = UUID("0506aac8-253d-4114-a5da-b76d3459727d")
        for error, detail in [
            (None, "referenced long value is unavailable"),
            (OSError("invalid data definition"), "invalid data definition"),
        ]:
            with self.subTest(error=error):
                database = _synthetic_database(_FILE_ID)
                table = database.get_table_by_name("Jobs")
                unreadable = Mock(spec=pyesedb.record)
                unreadable.get_column_type.return_value = pyesedb.column_types.GUID
                unreadable.get_value_data.return_value = unreadable_id.bytes_le
                unreadable.is_long_value.return_value = True
                unreadable.get_value_data_as_long_value.return_value = None
                unreadable.get_value_data_as_long_value.side_effect = error
                table.get_number_of_records.return_value = 2
                table.get_record.side_effect = (
                    unreadable,
                    table.get_record.return_value,
                )
                errors = []

                with patch.object(pyesedb, "file", return_value=database):
                    partial, job = ese.iter_ese_jobs(
                        "qmgr.db", "dirty_shutdown", errors.append
                    )

                self.assertEqual(partial.job_id, str(unreadable_id))
                self.assertIsNone(partial.name)
                self.assertEqual(job.job_id, _JOB_ID)
                self.assertEqual([file.file_id for file in job.files], [_FILE_ID])
                self.assertEqual(len(errors), 1)
                self.assertIn(f"Jobs row {unreadable_id}", errors[0])
                self.assertIn("dirty_shutdown", errors[0])
                self.assertIn("Blob", errors[0])
                self.assertIn(detail, errors[0])
                self.assertNotIn("recovery_required", errors[0])

    def test_truncated_job_timestamps_preserve_file_reference(self):
        database = _synthetic_database(_FILE_ID, lambda: _job_blob()[:-1])
        errors, orphans = [], []
        with patch.object(pyesedb, "file", return_value=database):
            (job,) = ese.iter_ese_jobs(
                "qmgr.db",
                "clean_shutdown",
                errors.append,
                on_orphan_file=orphans.append,
            )
        self.assertEqual((job.name, job.owner_sid), ("Sample transfer", "S-1-5-20"))
        self.assertEqual([file.file_id for file in job.files], [_FILE_ID])
        self.assertEqual(orphans, [])
        self.assertEqual(len(errors), 1)
        self.assertIn(_JOB_ID, errors[0])

    def test_ese_links_only_the_file_named_in_the_job(self):
        other_file_id = "b75b73b6-d174-4f66-9726-47e0d51c8791"
        for file_id in (_FILE_ID, other_file_id):
            with self.subTest(file_id=file_id):
                database = _synthetic_database(file_id)
                errors = []
                orphans = []
                with patch.object(pyesedb, "file", return_value=database):
                    (job,) = ese.iter_ese_jobs(
                        "qmgr.db",
                        "dirty_shutdown",
                        errors.append,
                        on_orphan_file=orphans.append,
                    )

                (linked_file,) = job.files
                self.assertEqual(job.job_id, _JOB_ID)
                self.assertEqual(linked_file.file_id, _FILE_ID)
                if file_id == _FILE_ID:
                    self.assertEqual(
                        linked_file.remote_name, "https://example.test/transfer.txt"
                    )
                    self.assertEqual(orphans, [])
                    self.assertEqual(errors, [])
                else:
                    self.assertIsNone(linked_file.remote_name)
                    self.assertEqual(
                        [(entry.file_id, entry.remote_name) for entry in orphans],
                        [(other_file_id, "https://example.test/transfer.txt")],
                    )
                    self.assertTrue(
                        any(
                            "missing file" in error and _FILE_ID in error
                            for error in errors
                        )
                    )


def _synthetic_database(file_id, job_blob=_job_blob):
    # The committed database has no active rows. Supply BITS payloads at the
    # pyesedb record interface so the real Blob decoders and linkage run.
    types = pyesedb.column_types
    job_record = Mock(spec=pyesedb.record)
    job_record.get_column_type.side_effect = (
        types.LARGE_BINARY_DATA,
        types.GUID,
    ).__getitem__
    job_record.is_long_value.return_value = True
    job_record.get_value_data.side_effect = (
        b"\0" * 8,
        UUID(_JOB_ID).bytes_le,
    ).__getitem__
    job_record.get_value_data_as_long_value.return_value = SimpleNamespace(
        get_data=job_blob,
    )

    file_record = Mock(spec=pyesedb.record)
    file_record.get_column_type.side_effect = (
        types.TEXT,
        types.LARGE_BINARY_DATA,
    ).__getitem__
    file_record.get_value_data_as_string.return_value = f"{{{file_id.upper()}}}"
    file_record.is_long_value.return_value = False
    file_record.get_value_data.side_effect = (None, _file_blob()).__getitem__

    tables = {}
    for name, columns, record in (
        ("Jobs", ("Blob", "Id"), job_record),
        ("Files", ("Id", "Blob"), file_record),
    ):
        table = Mock(spec=pyesedb.table)
        table.columns = [SimpleNamespace(name=column) for column in columns]
        table.get_number_of_records.return_value = 1
        table.get_record.return_value = record
        tables[name] = table
    database = Mock(spec=pyesedb.file)
    database.get_table_by_name.side_effect = tables.get
    return database
