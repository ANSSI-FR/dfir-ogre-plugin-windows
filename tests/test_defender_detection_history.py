import json
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from unittest import TestCase
from uuid import UUID

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.defender_detection_history import DefenderDetectionHistory

from . import CONF_FOLDER


def _value(kind, value):
    return pack("<II", len(value), kind) + value + bytes(-len(value) % 8)


def _flag(value):
    return _value(0x06, pack("<I", value))


def _text(value):
    return _value(0x15, (value + "\0").encode("utf-16-le"))


def _fixture(initial_detection_time=133828952912431590, resource_count=2):
    # Synthetic values in the layout verified against CERT Orange's two-resource
    # Museum samples and its WMI-verified original/94BBE9CF record.
    version = _text("Magic.Version:1.2")
    resource_blob = b"\x04\x00\x00\x00"

    def resource(kind, location):
        return (
            version
            + _text(kind)
            + _text(location)
            + _flag(1)
            + _flag(len(resource_blob))
            + _value(0x28, resource_blob)
        )

    status_change_time = _value(0x0A, pack("<Q", 133828953062208880))
    return b"".join(
        [
            _value(0x08, pack("<Q", 123)),
            _value(0x1E, UUID("11223344-5566-7788-99aa-bbccddeeff00").bytes_le),
            version,
            _text("Test:Win32/Example"),
            *map(_flag, [0, 4, 34, 87, 4, 3, 3, 2, 3, 6, resource_count]),
            resource("file", r"C:\Evidence\échantillon.txt"),
            resource("regkey", r"HKLM\Software\Example"),
            # LastThreatStatusChangeTime and RemediationTime are distinct from detection.
            status_change_time,
            _value(0x05, bytes(4)),
            _flag(0),
            _value(0x1E, bytes(16)),
            _flag(1),
            _flag(2),
            _text(r"EXAMPLE\analyst"),
            _flag(3),
            _text(r"C:\Windows\explorer.exe"),
            *map(_flag, [3, 1, 0]),
            _value(0x0A, pack("<Q", initial_detection_time)),
            _flag(0),
            status_change_time,
            _flag(0),
            _value(0x00, bytes(4)),
            _flag(0),
            _text(r"NT AUTHORITY\SYSTEM"),
            _flag(0),
            _flag(0),
            _value(0x00, bytes(4)),
            *map(_flag, [0, 0, 0, 1]),
        ]
    )


class TestDefenderDetectionHistory(TestCase):
    def _parse(self, payload):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(payload)
            metadata = Metadata("test")
            parser = DefenderDetectionHistory()
            self.assertEqual(
                parser.description().get_command(), "DefenderDetectionHistory"
            )
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / "defender_detection_history.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("records", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                metadata,
            )

            def rows(name):
                output = folder / f"{name}.defender_detection_history.jsonl"
                if not output.exists():
                    return []
                return [
                    json.loads(line)
                    for line in output.read_text(encoding="utf-8").splitlines()
                ]

            return report, rows("records"), rows("timeline")

    def test_detection_history_reports_record_fields_and_rejects_truncation(self):
        payload = _fixture()
        report, records, timeline = self._parse(payload)
        self.assertIsNone(report.last_error)
        (detection,) = records
        self.assertEqual(
            detection["detection_id"], "11223344-5566-7788-99aa-bbccddeeff00"
        )
        self.assertEqual(detection["threat_name"], "Test:Win32/Example")
        self.assertEqual(
            detection["resources"],
            [
                {"type": "file", "location": r"C:\Evidence\échantillon.txt"},
                {"type": "regkey", "location": r"HKLM\Software\Example"},
            ],
        )
        self.assertEqual(detection["remediation_status"], 3)
        self.assertEqual(detection["format_version"], "1.2")
        self.assertEqual(
            detection["detection_time"], "2025-02-01T14:54:51.243159+00:00"
        )
        (event,) = timeline
        self.assertEqual(event["timestamp"], detection["detection_time"])
        self.assertEqual(event["timestamp_meaning"], "initial threat detection")

        for case, malformed in (
            ("truncated field header", payload[:7]),
            (
                "missing metadata section",
                payload.split(_value(0x0A, pack("<Q", 133828953062208880)), 1)[0],
            ),
            ("truncated footer field", payload[:-1]),
            ("impossible resource count", _fixture(resource_count=0xFFFFFFFF)),
        ):
            with self.subTest(case=case):
                report, records, timeline = self._parse(malformed)
                self.assertEqual(report.num_errors, 1)
                self.assertRegex(report.last_error, "bounds")
                self.assertEqual(records, [])
                self.assertEqual(timeline, [])

    def test_unset_initial_detection_time_has_no_timeline_event(self):
        report, records, timeline = self._parse(_fixture(initial_detection_time=0))
        self.assertIsNone(report.last_error)
        (detection,) = records
        self.assertNotIn("detection_time", detection)
        self.assertEqual(timeline, [])
