import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.scheduled_task_job import parse_legacy_task

from . import CONF_FOLDER


def _job(product_version=0x0501):
    # Synthetic Task Scheduler 1.0 file built from MS-TSCH sections 2.4.1 and 2.4.2.
    def job_string(value):
        encoded = (value + "\0").encode("utf-16-le")
        return pack("<H", len(encoded) // 2) + encoded

    definition = (
        job_string(r"C:\Tools\My Program.exe")
        + job_string('  --input "café😀.txt"  ')
        + job_string(r"C:\Tools")
        + job_string("Example Author")
        + pack("<H", 0)  # Comment is absent.
        + pack("<H", 3)
        + b"abc"  # User data sizes are bytes.
        + pack("<H", 8)
        + bytes(8)
    )
    header = bytearray(70)
    pack_into("<HH", header, 0, product_version, 1)
    pack_into("<HH", header, 20, 70, 70 + len(definition))
    pack_into("<I", header, 48, 0x204)

    daily = pack("<10H", 48, 0, 2020, 3, 16, 2020, 4, 17, 8, 30)
    daily += pack("<4I", 60, 10, 0x7, 1) + pack("<6H", 2, 0, 0, 0, 0, 0)
    unknown = (
        pack("<HH", 48, 0)
        + bytes(28)
        + pack("<I", 12)
        + bytes.fromhex("010002000300000000000000")
    )
    return bytes(header) + definition + pack("<H", 2) + daily + unknown


class TestScheduledTaskJob(TestCase):
    def test_legacy_job_parses_independently(self):
        for original_filename in (r"\Windows\Tasks\Example.JOB", None):
            with self.subTest(original_filename=original_filename):
                self._assert_job_output(original_filename)

    def _assert_job_output(self, original_filename):
        from dfir_ogre_plugin_windows.scheduled_task_file import ScheduledTaskFile

        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(_job())
            metadata = Metadata("task-host")
            metadata.original_filename = original_filename
            report = ScheduledTaskFile().parse(
                str(source),
                str(Path(CONF_FOLDER) / "scheduled_task_file.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("records", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                metadata,
            )

            self.assertIsNone(report.last_error)
            output = folder / "records.scheduled_task_file.jsonl"
            (line,) = output.read_text(encoding="utf-8").splitlines()
            task = json.loads(line)
            self.assertEqual(task["format"], "job")
            (action,) = task["actions"]
            self.assertEqual(action["command"], r"C:\Tools\My Program.exe")
            self.assertEqual(action["arguments"], '  --input "café😀.txt"  ')
            self.assertEqual(
                [trigger["type"] for trigger in task["triggers"]],
                ["CalendarTrigger", "Unknown"],
            )
            self.assertNotIn("registration_date", task)
            timeline = folder / "timeline.scheduled_task_file.jsonl"
            if timeline.exists():
                self.assertEqual(timeline.read_bytes(), b"")

    def test_decodes_job_action_and_flags_for_xp_and_windows_10(self):
        for product_version in (0x0501, 0x0A00):
            with self.subTest(product_version=product_version):
                task = parse_legacy_task(_job(product_version))

                self.assertEqual(task["format"], "job")
                self.assertIs(task["enabled"], False)
                self.assertIs(task["hidden"], True)
                self.assertEqual(
                    task["actions"],
                    [
                        {
                            "type": "Exec",
                            "command": r"C:\Tools\My Program.exe",
                            "arguments": '  --input "café😀.txt"  ',
                            "working_directory": r"C:\Tools",
                        }
                    ],
                )
                self.assertNotIn("task_uri", task)
                self.assertNotIn("principal", task)
                self.assertNotIn("registration_date", task)

    def test_preserves_calendar_trigger_and_unknown_trigger_in_source_order(self):
        task = parse_legacy_task(_job())

        daily, unknown = task["triggers"]
        self.assertEqual(daily["type"], "CalendarTrigger")
        daily_fields = {field["name"]: field["text"] for field in daily["fields"]}
        self.assertEqual(daily_fields["StartBoundary"], "2020-03-16T08:30")
        self.assertEqual(daily_fields["EndBoundary"], "2020-04-17")
        self.assertEqual(daily_fields["Enabled"], "false")
        self.assertEqual(daily_fields["DaysInterval"], "2")
        self.assertEqual(daily_fields["MinutesInterval"], "10")
        self.assertEqual(daily_fields["MinutesDuration"], "60")
        self.assertEqual(daily_fields["StopAtDurationEnd"], "true")

        self.assertEqual(unknown["type"], "Unknown")
        unknown_fields = {field["name"]: field["text"] for field in unknown["fields"]}
        self.assertEqual(unknown_fields["TriggerType"], "0x0000000c")
        self.assertEqual(unknown_fields["TriggerData"], "0100020003000000")

    def test_accepts_optional_job_signature(self):
        job = _job()

        self.assertEqual(
            parse_legacy_task(job + pack("<HH", 1, 1) + bytes(64)),
            parse_legacy_task(job),
        )

    def test_rejects_bad_versions_offsets_and_sizes(self):
        def replace_word(data, offset, value):
            return data[:offset] + pack("<H", value) + data[offset + 2 :]

        job = _job()
        (trigger_offset,) = unpack_from("<H", job, 22)
        cases = (
            (job[:40], "truncated.+header"),
            (replace_word(job, 0, 0xFFFF), "unsupported.+product version"),
            (replace_word(job, 2, 2), "unsupported.+file version"),
            (replace_word(job, 20, 68), "invalid.+offset"),
            (replace_word(job, 22, trigger_offset + 1), "invalid.+trigger offset"),
            (replace_word(job, 70, 0xFFFF), "truncated.+application name"),
            (replace_word(job, 70, 1), "unterminated.+application name"),
            (job[:-1], "truncated.+trigger array"),
            (replace_word(job, trigger_offset, 0xFFFF), "truncated.+trigger array"),
            (replace_word(job, trigger_offset + 2, 0), "invalid.+trigger size"),
            (job + b"junk", "invalid.+signature length"),
        )
        for payload, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                with self.assertRaisesRegex(ValueError, diagnostic):
                    parse_legacy_task(payload)
