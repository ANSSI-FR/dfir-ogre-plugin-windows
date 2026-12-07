import hashlib
import struct
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import UUID

from dfir_ogre_plugin_windows.bits.legacy import iter_legacy_jobs


_FILE = UUID("c82bf713-9940-4a12-9f1a-3aaebd894eea").bytes_le
_QUEUE = UUID("005f4447-bda9-44ba-9851-c47bb6c07ace").bytes_le
_TRANSFER = UUID("7756da36-516f-435a-acac-44a248fff34d").bytes_le
_XP_JOB = UUID("4c7863dd-d8cd-4af7-82ef-8553c0b640c4").bytes_le
_WINDOWS_7_JOB = UUID("35203693-0ca0-4a10-84f3-b17e7b499cd7").bytes_le
_WINDOWS_81_JOB = UUID("64ea938c-0f03-4068-b46f-f97fe51d4dcd").bytes_le
_CREATED = 132223104000000000  # 2020-01-01 00:00:00 UTC
_COMPLETED = _CREATED + 10_000_000
_MODIFIED = _CREATED + 20_000_000
_JOB_ID = "40af506f-ccc2-4c65-a7a8-19b31638a27d"


def _text(value):
    if not value:
        return struct.pack("<I", 0)
    data = (value + "\0").encode("utf-16-le")
    return struct.pack("<I", len(data) // 2) + data


def _file(local, remote, temporary, transferred, total, tail):
    return (
        _text(local)
        + _text(remote)
        + _text(temporary)
        + struct.pack("<QQB", transferred, total, 0)
        + _text("C:\\")
        + _text(r"\\?\Volume{2655188a-320b-4109-a7cf-ec63fa28a593}" + "\\")
        + tail
    )


def _job(job_id=_JOB_ID, files=(), status=6):
    return (
        struct.pack("<IIII", 0, 1, status, 0)
        + UUID(job_id).bytes_le
        + _text("Update 🗂")
        + _text("Fixture description")
        + _text(r"C:\Windows\notepad.exe")
        + _text("status.txt")
        + _text("S-1-5-18")
        + struct.pack("<I", 3)
        + bytes(8)
        + _TRANSFER
        + struct.pack("<I", len(files))
        + b"".join(files)
        + _TRANSFER
        + struct.pack(
            "<IIIIQQQQ",
            0,
            0,
            600,
            1209600,
            _CREATED,
            _MODIFIED,
            _MODIFIED,
            _COMPLETED if status == 6 else 0,
        )
        + bytes(35)
    )


def _queue(jobs, *, marker=_WINDOWS_7_JOB, extended=False, slack=b""):
    prefix_size = 24 if extended else 16
    return (
        bytes(prefix_size)
        + _FILE
        + _QUEUE
        + struct.pack("<I", len(jobs))
        + b"".join(marker + job + marker for job in jobs)
        + _QUEUE
        + _QUEUE
        + bytes(4)
        + _QUEUE
        + _FILE
        + slack
    )


class TestLegacyBitsQueue(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def test_legacy_queue_reads_multiple_job_files_and_ignores_slack(self):
        # This size contains the same four-byte sequence as the file tail.
        first_size = 3 * 65536
        file_tail = struct.pack("<I", 3) + bytes(21)
        first_tail = file_tail + struct.pack("<IQQ", 1, 0, first_size) + bytes(44)
        second_tail = file_tail + bytes(48)
        files = (
            _file(
                r"C:\one",
                "https://example.test/one",
                r"C:\BIT1.tmp",
                first_size,
                first_size,
                first_tail,
            ),
            _file(
                r"\\host\share\two", "https://example.test/two", "", 1, 20, second_tail
            ),
        )
        path = self.directory / "qmgr0.dat"
        trailing = _queue((_job(job_id="1af75c79-4b77-40df-a29e-493511132900"),))
        path.write_bytes(_queue((_job(files=files),), slack=trailing))
        before = hashlib.sha256(path.read_bytes()).digest()

        errors = []
        (job,) = iter_legacy_jobs(str(path), errors.append)

        assert errors == []
        assert job.job_id == _JOB_ID
        assert job.evidence_state == "active"
        assert job.direction == "download"
        assert job.status == "transferred"
        assert job.name == "Update 🗂"
        assert job.description == "Fixture description"
        assert job.notify_program == r"C:\Windows\notepad.exe"
        assert job.notify_arguments == "status.txt"
        assert job.owner_sid == "S-1-5-18"
        assert job.created_at == datetime(2020, 1, 1, tzinfo=timezone.utc)
        assert job.modified_at == datetime(2020, 1, 1, 0, 0, 2, tzinfo=timezone.utc)
        assert job.transfer_completed_at == datetime(
            2020, 1, 1, 0, 0, 1, tzinfo=timezone.utc
        )
        first, second = job.files
        assert first.file_id is None
        assert first.remote_name == "https://example.test/one"
        assert first.local_name == r"C:\one"
        assert first.temp_name == r"C:\BIT1.tmp"
        assert first.bytes_transferred == first.bytes_total == first_size
        assert second.remote_name == "https://example.test/two"
        assert second.local_name == r"\\host\share\two"
        assert second.temp_name is None
        assert second.bytes_transferred == 1
        assert second.bytes_total == 20
        assert hashlib.sha256(path.read_bytes()).digest() == before

    def test_legacy_queue_reads_alternate_header_and_job_markers(self):
        for marker, extended in [(_XP_JOB, False), (_WINDOWS_81_JOB, True)]:
            with self.subTest(marker=marker, extended=extended):
                tail = struct.pack("<I", 3) + bytes(69 if extended else 34)
                file = _file(
                    r"C:\update",
                    "https://example.test/update",
                    "",
                    0,
                    2**64 - 1,
                    tail,
                )
                path = self.directory / "qmgr1.dat"
                path.write_bytes(
                    _queue(
                        (_job(files=(file,), status=3),),
                        marker=marker,
                        extended=extended,
                    )
                )

                errors = []
                (job,) = iter_legacy_jobs(str(path), errors.append)

                assert errors == []
                assert job.status == "suspended"
                assert job.transfer_completed_at is None
                assert job.files[0].bytes_total is None
                assert job.files[0].bytes_transferred == 0

    def test_legacy_queue_skips_invalid_job_and_continues(self):
        path = self.directory / "qmgr0.dat"
        path.write_bytes(_queue((b"\xff" * 36, _job())))

        errors = []
        (job,) = iter_legacy_jobs(str(path), errors.append)

        assert job.job_id == _JOB_ID
        assert job.files == []
        assert len(errors) == 1
        assert "job 1" in errors[0]

    def test_legacy_queue_with_no_jobs_ignores_trailing_records(self):
        path = self.directory / "qmgr0.dat"
        path.write_bytes(_queue((), slack=_queue((_job(),))))

        errors = []
        assert list(iter_legacy_jobs(str(path), errors.append)) == []
        assert errors == []

    def test_legacy_queue_reports_invalid_signature_and_truncated_queue(self):
        path = self.directory / "qmgr0.dat"
        valid = _queue((_job(),))
        for data, reason in [(b"invalid", "signature"), (valid[:-70], "queue end")]:
            path.write_bytes(data)
            errors = []
            assert list(iter_legacy_jobs(str(path), errors.append)) == []
            assert len(errors) == 1
            assert reason in errors[0]
