import json
import struct
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import UUID
from zipfile import ZipFile

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration

from . import CONF_FOLDER, DATA_FOLDER


_JOB_ID = "13f8a09d-426c-41b8-8ba8-c6f24cf9aee1"
_FILE_ID = "51eaf41a-2db1-44ed-82fb-084dbddc82a7"
_JOB_PREFIX = "e10956a1-af43-42c9-92e6-6f9856eba7f6"
_FILE_PREFIX = "519ecfe4-d946-4397-b73e-268513051ab2"
_FILE_LIST = "7756da36-516f-435a-acac-44a248fff34d"


def _stored_text(text):
    encoded = (text + "\0").encode("utf-16-le")
    return struct.pack("<I", len(encoded) // 2) + encoded


def _job_blob():
    files = UUID(_FILE_LIST).bytes_le
    fields = ("Sample transfer", "Queue test", "", "", "S-1-5-20")
    return b"".join(
        (
            UUID(_JOB_PREFIX).bytes_le,
            struct.pack("<IIII", 1, 2, 6, 0),
            UUID(_JOB_ID).bytes_le,
            *map(_stored_text, fields),
            struct.pack("<I", 3),
            b"opaque security descriptor",
            files,
            struct.pack("<I", 1),
            UUID(_FILE_ID).bytes_le,
            files,
            struct.pack("<I", 1),
            b"\0" * 21,
            struct.pack("<III", 0, 60, 120),
            struct.pack(
                "<QQQQ",
                133444736001234560,
                133444736100000000,
                133444736100000000,
                133444736050000000,
            ),
        )
    )


def _file_blob(transferred=50, total=100):
    return b"".join(
        (
            UUID(_FILE_PREFIX).bytes_le,
            _stored_text(r"C:\Transfer\sample.txt"),
            _stored_text("https://example.test/transfer.txt"),
            _stored_text(r"C:\Transfer\BIT0001.tmp"),
            struct.pack("<QQB", transferred, total, 0),
        )
    )


class TestBitsRecords(TestCase):
    def test_reads_ese_job_file_reference_and_dates_after_an_error_record(self):
        from dfir_ogre_plugin_windows.bits.ese_blobs import decode_ese_job

        job, references = decode_ese_job(_job_blob(), _JOB_ID)
        self.assertEqual(references, [_FILE_ID])
        self.assertEqual(
            (job.job_id, job.direction, job.status), (_JOB_ID, "upload", "transferred")
        )
        self.assertEqual((job.name, job.owner_sid), ("Sample transfer", "S-1-5-20"))
        self.assertEqual(
            job.created_at,
            datetime(2023, 11, 14, 22, 13, 20, 123456, tzinfo=timezone.utc),
        )
        self.assertEqual(
            job.modified_at, datetime(2023, 11, 14, 22, 13, 30, tzinfo=timezone.utc)
        )
        self.assertEqual(
            job.transfer_completed_at,
            datetime(2023, 11, 14, 22, 13, 25, tzinfo=timezone.utc),
        )

    def test_preserves_unsigned_file_sizes_and_unknown_total(self):
        from dfir_ogre_plugin_windows.bits.ese_blobs import decode_ese_file

        file = decode_ese_file(_file_blob(5, 2**64 - 1), _FILE_ID)
        self.assertEqual(file.file_id, _FILE_ID)
        self.assertEqual(file.local_name, r"C:\Transfer\sample.txt")
        self.assertEqual(file.remote_name, "https://example.test/transfer.txt")
        self.assertEqual(file.bytes_transferred, 5)
        self.assertIsNone(file.bytes_total)
        file = decode_ese_file(_file_blob(2**63 + 1, 2**63 + 5), _FILE_ID)
        self.assertEqual(
            (file.bytes_transferred, file.bytes_total), (2**63 + 1, 2**63 + 5)
        )

    def test_rejects_mismatched_guids_and_truncated_lengths(self):
        from dfir_ogre_plugin_windows.bits.ese_blobs import (
            decode_ese_file,
            decode_ese_job,
        )

        with self.assertRaisesRegex(ValueError, "job ID"):
            decode_ese_job(_job_blob(), _FILE_ID)
        with self.assertRaisesRegex(ValueError, "truncated"):
            decode_ese_file(_file_blob()[:22], _FILE_ID)
        job = _job_blob()
        refs_offset = job.index(UUID(_FILE_LIST).bytes_le) + 16
        job = job[:refs_offset] + struct.pack("<I", 0xFFFFFFFF) + job[refs_offset + 4 :]
        with self.assertRaisesRegex(ValueError, "file reference"):
            decode_ese_job(job, _JOB_ID)


class TestBitsQueue(TestCase):
    def test_zeroed_legacy_header_identifies_the_archive_member(self):
        from dfir_ogre_plugin_windows import BitsQueue

        with TemporaryDirectory() as temporary:
            source = Path(temporary, "sample.data")
            source.write_bytes(bytes(56) + b"unidentified data")
            metadata = Metadata("test")
            metadata.archive_filename = "BITS_QMGR/qmgr0.dat_{snapshot}.data"
            report = BitsQueue().parse(
                str(source),
                str(Path(CONF_FOLDER, "bits.xml")),
                RunConfiguration([OutputConfiguration("raw", temporary)]),
                metadata,
            )

        self.assertEqual(report.num_errors, 1)
        self.assertIn(metadata.archive_filename, report.last_error)
        self.assertIn("zero-filled header", report.last_error)

    def test_legacy_job_and_file_outputs_share_id_and_keep_unsigned_counts(self):
        from dfir_ogre_plugin_windows import BitsQueue

        from .test_bits_legacy import _file, _job, _queue

        entry = _file(
            r"C:\update.txt",
            "https://example.test/update",
            r"C:\BIT1.tmp",
            2**63 + 1,
            2**63 + 5,
            b"",
        )
        with TemporaryDirectory() as temporary:
            path = Path(temporary)
            source = path / "sample.data"
            source.write_bytes(_queue((_job(files=(entry,)),)))
            report = BitsQueue().parse(
                str(source),
                str(Path(CONF_FOLDER, "bits.xml")),
                RunConfiguration(
                    [
                        OutputConfiguration("raw", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                Metadata("test"),
            )
            self.assertEqual(report.num_errors, 0, report.last_error)
            job = json.loads((path / "raw.bits_job.jsonl").read_text())
            file = json.loads((path / "raw.bits_file.jsonl").read_text())
            timeline = [
                json.loads(line)
                for line in (path / "timeline.bits_job.jsonl").read_text().splitlines()
            ]

        self.assertEqual(job["store_format"], "legacy")
        self.assertEqual(file["job_id"], job["job_id"])
        self.assertEqual(file["file_index"], 0)
        self.assertEqual(file["bytes_total"], 2**63 + 5)
        self.assertEqual(file["bytes_transferred"], 2**63 + 1)
        self.assertEqual(
            {event["timestamp"] for event in timeline},
            {
                "2020-01-01T00:00:00.000000+00:00",
                "2020-01-01T00:00:01.000000+00:00",
                "2020-01-01T00:00:02.000000+00:00",
            },
        )

    def test_dirty_unreadable_store_reports_recovery_required(self):
        from dfir_ogre_plugin_windows import BitsQueue

        with ZipFile(Path(DATA_FOLDER, "esedb", "qmgr-win11-24h2.zip")) as archive:
            header = archive.read("qmgr.db")[:56]
        with TemporaryDirectory() as temporary:
            source = Path(temporary, "sample.data")
            source.write_bytes(header)
            metadata = Metadata("test")
            metadata.original_filename = (
                r"C:\ProgramData\Microsoft\Network\Downloader\qmgr.db"
            )
            report = BitsQueue().parse(
                str(source),
                str(Path(CONF_FOLDER, "bits.xml")),
                RunConfiguration([OutputConfiguration("raw", temporary)]),
                metadata,
            )
            self.assertEqual(source.read_bytes(), header)
        self.assertIn("recovery_required", report.last_error)
