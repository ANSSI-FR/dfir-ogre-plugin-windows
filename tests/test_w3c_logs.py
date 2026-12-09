import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.w3c_logs import IisW3CLog, WindowsFirewallLog

from . import CONF_FOLDER


class TestW3CLogs(TestCase):
    def parse_log(
        self,
        parser,
        descriptor,
        data_type,
        payload,
        params=None,
        source_timezone=None,
        archive_filename=None,
    ):
        with TemporaryDirectory() as work:
            root = Path(work)
            source = root / "extracted.data"
            source.write_bytes(payload)
            configuration = RunConfiguration(
                [
                    OutputConfiguration("records", work, include_empty=False),
                    OutputConfiguration("timeline", work, with_timeline=True),
                ],
                params=params or {},
            )
            metadata = Metadata("test-host")
            if archive_filename is not None:
                metadata.archive_filename = archive_filename
            if source_timezone is not None:
                metadata.source_timezone = source_timezone
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / descriptor),
                configuration,
                metadata,
            )
            records, events = (
                [
                    json.loads(line)
                    for line in (root / f"{name}.{data_type}.jsonl")
                    .read_text(encoding="utf-8")
                    .splitlines()
                ]
                for name in ("records", "timeline")
            )
            return report, records, events

    def test_w3c_fields_can_change_mid_file(self):
        text = (
            "#Software: Microsoft Internet Information Services 10.0\r\n"
            "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status time-taken X.Trace-ID\r\n"
            '2026-03-01 12:00:01 192.0.2.12 GET /one key=1 200 17 "node ""A"""\r\n'
            "#Fields: time-taken sc-status cs-uri-stem X.Trace-ID cs-method date time c-ip cs-uri-query\r\n"
            "22 404 /two - HEAD 2026-03-01 12:00:02.1234 192.0.2.13 -"
        )
        report, records, events = self.parse_log(
            IisW3CLog(),
            "iis_w3c.xml",
            "iis_w3c_request",
            text.encode("utf-8-sig"),
            source_timezone="Europe/Paris",
        )
        self.assertIsNone(report.last_error)
        first, second = records
        self.assertEqual(
            [
                tuple(
                    record[key]
                    for key in (
                        "method",
                        "uri_stem",
                        "status_code",
                        "client_ip",
                        "time_taken_ms",
                    )
                )
                for record in records
            ],
            [
                ("GET", "/one", 200, "192.0.2.12", 17),
                ("HEAD", "/two", 404, "192.0.2.13", 22),
            ],
        )
        self.assertEqual(first["uri_query"], "key=1")
        self.assertEqual(
            first["additional_fields"], [{"name": "X.Trace-ID", "value": 'node "A"'}]
        )
        self.assertNotIn("uri_query", second)
        self.assertEqual([row["line_number"] for row in records], [3, 5])
        self.assertEqual(
            [event["timestamp"] for event in events],
            ["2026-03-01T12:00:01.000000+00:00", "2026-03-01T12:00:02.123400+00:00"],
        )
        self.assertEqual(events[0]["timestamp_meaning"], "IIS request")

    def test_firewall_naive_time_and_dash_fields(self):
        text = (
            "#Software: Microsoft Windows Firewall\r\n"
            "#Time Format: Local\r\n"
            "#Fields: date time action protocol src-ip dst-ip src-port dst-port path tcpflags\r\n"
            "2026-10-25 02:30:01 DROP UDP 2001:db8::1 2001:db8::2 - 53 RECEIVE -\r\n"
            "#Fields: dst-port action dst-ip src-ip src-port date time protocol path tcpflags\r\n"
            "443 ALLOW 192.0.2.7 192.0.2.8 49152 2026-12-01 08:15:05 TCP SEND S\r\n"
        ).encode("utf-16")
        report, records, events = self.parse_log(
            WindowsFirewallLog(),
            "windows_firewall_log.xml",
            "windows_firewall_event",
            text,
        )
        self.assertIsNone(report.last_error)
        first, second = records
        self.assertEqual(first["event_time_raw"], "2026-10-25 02:30:01")
        self.assertEqual(first["action"], "DROP")
        self.assertEqual(first["protocol"], "UDP")
        self.assertEqual(first["source_ip"], "2001:db8::1")
        self.assertEqual(first["destination_ip"], "2001:db8::2")
        self.assertNotIn("source_port", first)
        self.assertEqual(first["destination_port"], 53)
        self.assertEqual(second["direction"], "SEND")
        self.assertEqual(second["source_port"], 49152)
        self.assertEqual(second["destination_port"], 443)
        self.assertEqual(
            second["additional_fields"], [{"name": "tcpflags", "value": "S"}]
        )
        self.assertNotIn("event_time", first)
        self.assertEqual(events, [])

        report, records, events = self.parse_log(
            WindowsFirewallLog(),
            "windows_firewall_log.xml",
            "windows_firewall_event",
            text,
            {"firewall_timezone": "Europe/Paris"},
        )
        self.assertIsNone(report.last_error)
        self.assertNotIn("event_time", records[0])
        self.assertEqual(records[1]["event_time"], "2026-12-01T07:15:05.000000+00:00")
        (event,) = events
        self.assertEqual(event["timestamp"], records[1]["event_time"])
        self.assertEqual(event["timestamp_meaning"], "Windows Firewall event")

    def test_firewall_utc_header_and_explicit_offset(self):
        text = (
            "#Fields: date time action\n"
            "2026-01-03 02:03:04+02:00 DROP\n"
            "#Time Format: UTC\n"
            "2026-01-03 02:03:04 ALLOW\n"
            "#Time Format: Local\n"
            "2026-01-03 02:03:04 DROP\n"
        ).encode()
        report, records, events = self.parse_log(
            WindowsFirewallLog(),
            "windows_firewall_log.xml",
            "windows_firewall_event",
            text,
        )
        self.assertIsNone(report.last_error)
        self.assertEqual(
            [event["timestamp"] for event in events],
            ["2026-01-03T00:03:04.000000+00:00", "2026-01-03T02:03:04.000000+00:00"],
        )
        self.assertNotIn("event_time", records[2])

        report, records, events = self.parse_log(
            WindowsFirewallLog(),
            "windows_firewall_log.xml",
            "windows_firewall_event",
            text,
            source_timezone="Europe/Paris",
        )
        self.assertIsNone(report.last_error)
        self.assertEqual(
            [event["timestamp"] for event in events],
            [
                "2026-01-03T00:03:04.000000+00:00",
                "2026-01-03T02:03:04.000000+00:00",
                "2026-01-03T01:03:04.000000+00:00",
            ],
        )
        self.assertEqual(records[2]["event_time_raw"], "2026-01-03 02:03:04")

    def test_firewall_requires_a_fields_schema(self):
        archive_filename = "network/pfirewall.log_{snapshot}.data"
        for payload in (
            b"\x00\xff\x8d\n\x00\x18\x00\x9d\n",
            b"#Software: Microsoft Windows Firewall\n",
            b"#Fields: date time Date\n",
        ):
            with self.subTest(payload=payload):
                report, records, events = self.parse_log(
                    WindowsFirewallLog(),
                    "windows_firewall_log.xml",
                    "windows_firewall_event",
                    payload,
                    archive_filename=archive_filename,
                )
                self.assertEqual(report.num_errors, 1)
                self.assertIn("no valid #Fields", report.last_error)
                self.assertIn(archive_filename, report.last_error)
                self.assertEqual(records, [])
                self.assertEqual(events, [])

    def test_firewall_keeps_rows_from_valid_sections(self):
        report, records, _ = self.parse_log(
            WindowsFirewallLog(),
            "windows_firewall_log.xml",
            "windows_firewall_event",
            b"\x00\xff\n"
            b"#Fields: date time action\n"
            b"2026-01-03 12:00:01 ALLOW\n"
            b"2026-01-03 12:00:02\n"
            b"#Fields: action date time\n"
            b"DROP 2026-01-03 12:00:03\n"
            b"#Fields: date time Date\n",
        )
        self.assertEqual(report.num_errors, 1)
        self.assertIn("3 malformed W3C line(s), first at line 1", report.last_error)
        self.assertEqual(
            [(record["line_number"], record["action"]) for record in records],
            [(3, "ALLOW"), (6, "DROP")],
        )

    def test_malformed_rows_and_headers_do_not_shift_later_columns(self):
        text = (
            "#Fields: date time cs-method sc-status\n"
            "2026-01-03 12:00:01 GET\n"
            "#Fields: date time cs-method CS-METHOD\n"
            "2026-01-03 12:00:02 GET HEAD\n"
            "#Fields: date time sc-status cs-method\n"
            "2026-01-03 12:00:03 200 POST\n"
        ).encode()
        report, records, events = self.parse_log(
            IisW3CLog(), "iis_w3c.xml", "iis_w3c_request", text
        )
        self.assertIn("line 2", report.last_error)
        (request,) = records
        self.assertEqual(request["line_number"], 6)
        self.assertEqual(request["status_code"], 200)
        self.assertEqual(request["method"], "POST")
        self.assertEqual(len(events), 1)
