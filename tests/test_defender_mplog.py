import codecs
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.defender_mplog import DefenderMPLog

from . import CONF_FOLDER


class TestDefenderMPLog(TestCase):
    def parse_log(self, payload):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(payload)
            parser = DefenderMPLog()
            self.assertEqual(parser.description().get_command(), "DefenderMPLog")
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / "defender_mplog.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("raw", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                Metadata("test"),
            )
            self.assertEqual(report.num_errors, 0, report.last_error)

            def rows(name):
                with (folder / f"{name}.defender_mplog.jsonl").open(
                    encoding="utf-8"
                ) as output:
                    return [json.loads(line) for line in output]

            return rows("raw"), rows("timeline")

    def test_mplog_preserves_detection_and_action_as_separate_records(self):
        resource = r"C:\Sample\évidence.exe"
        detection = (
            "2024-07-14T12:33:07.698Z DETECTION_ADD#1 Trojan:Win32/Example "
            f"file:{resource} PropBag [length: 0, data: (null)]"
        )
        action = "\r\n".join(
            [
                "Beginning threat actions",
                "Start time:07-14-2024 12:33:09",
                "Threat Name:Trojan:Win32/Example",
                "Threat ID:002147500001",
                "Action:remove",
                f"Path:{resource}",
                "File cleaned/removed successfully",
                "Finished threat actions",
            ]
        )
        unknown = "  Unrecognized entry with trailing space "
        payload = codecs.BOM_UTF16_LE + "\r\n".join(
            (detection, action, unknown)
        ).encode("utf-16-le")

        rows, timeline = self.parse_log(payload)

        self.assertEqual(
            [row["event_type"] for row in rows], ["detection", "action", "unclassified"]
        )
        self.assertEqual([row["line_start"] for row in rows], [1, 2, 10])
        self.assertEqual([row["message"] for row in rows], [detection, action, unknown])
        self.assertEqual(rows[0]["resource_path"], resource)
        self.assertEqual(rows[0]["event_time_raw"], "2024-07-14T12:33:07.698Z")
        self.assertEqual(rows[1]["threat_id"], "002147500001")
        self.assertEqual(rows[1]["resource_path"], resource)
        self.assertEqual(rows[1]["action"], "remove")
        self.assertEqual(rows[1]["result"], "File cleaned/removed successfully")
        self.assertEqual(rows[1]["event_time_raw"], "07-14-2024 12:33:09")
        self.assertNotIn("event_time", rows[1])
        self.assertNotIn("event_time", rows[2])
        (event,) = timeline
        self.assertEqual(event["timestamp"], "2024-07-14T12:33:07.698000+00:00")
        self.assertEqual(event["timestamp_meaning"], "Defender log event")
        self.assertEqual(rows[0]["event_time"], event["timestamp"])

    def test_log_keeps_explicit_action_code_and_does_not_infer_a_process_path(self):
        resource = r"C:\Sample\file name.exe"
        payload = (
            "2024-07-14T12:33:08.001 DETECTIONEVENT MPSOURCE_REALTIME Trojan:Win32/Example "
            f"file:{resource};\n"
            "2024-07-14T12:33:09.1001257+02:30 DETECTION_CLEANEVENT MPSOURCE_REALTIME "
            f"MP_THREAT_ACTION_QUARANTINE 0x80508033 Trojan:Win32/Example file:{resource};\n"
            "2024-02-31T12:33:10.000Z DETECTION_ADD Trojan:Win32/Example "
            "process:pid:100128,ProcessStart:132696072639875080"
        ).encode("utf-8-sig")

        rows, timeline = self.parse_log(payload)

        self.assertEqual(
            [row["event_type"] for row in rows], ["detection", "action", "detection"]
        )
        self.assertEqual(rows[0]["resource_path"], resource)
        self.assertEqual(rows[0]["event_time_raw"], "2024-07-14T12:33:08.001")
        self.assertNotIn("event_time", rows[0])
        self.assertEqual(rows[1]["resource_path"], resource)
        self.assertEqual(rows[1]["action"], "MP_THREAT_ACTION_QUARANTINE")
        self.assertEqual(rows[1]["result"], "0x80508033")
        self.assertEqual(rows[2]["event_time_raw"], "2024-02-31T12:33:10.000Z")
        self.assertNotIn("event_time", rows[2])
        self.assertNotIn("process_path", rows[2])
        (event,) = timeline
        self.assertEqual(event["timestamp"], "2024-07-14T10:03:09.100125+00:00")

    def test_unterminated_block_preserves_lines_and_resumes_at_the_next_entry(self):
        payload = (
            "Beginning threat actions\n"
            "Action:remove\n"
            "2024-07-14T12:33:10.000Z diagnostic text saying DETECTION_ADD Trojan:Win32/Example file:sample\n"
            "2024-07-14T12:34:10.000Z DETECTION_ADD Trojan:Win32/Example file:sample"
        ).encode("utf-8")

        rows, _ = self.parse_log(payload)

        self.assertEqual(
            [(row["line_start"], row["event_type"]) for row in rows],
            [
                (1, "unclassified"),
                (2, "unclassified"),
                (3, "unclassified"),
                (4, "detection"),
            ],
        )
        self.assertEqual(rows[1]["message"], "Action:remove")
        self.assertNotIn("action", rows[1])
        self.assertEqual(rows[2]["event_time_raw"], "2024-07-14T12:33:10.000Z")
        self.assertNotIn("event_time", rows[2])

    def test_action_block_does_not_pair_different_threats(self):
        batch = "\n".join(
            [
                "Beginning threat actions",
                "Start time:07-14-2024 12:33:09",
                "Threat Name:Trojan:Win32/First",
                "Threat ID:002147500001",
                "Action:remove",
                "Threat Name:Trojan:Win32/Second",
                r"Path:C:\Sample\second.exe",
                "File cleaned/removed successfully",
                "Finished threat actions",
            ]
        )

        (row,), timeline = self.parse_log(batch.encode("utf-8"))

        self.assertEqual(row["event_type"], "action")
        self.assertEqual(row["message"], batch)
        for field in ("threat_id", "resource_path", "action", "result"):
            self.assertNotIn(field, row)
        self.assertEqual(timeline, [])

    def test_action_block_does_not_pair_different_resource_paths(self):
        batch = "\n".join(
            [
                "Beginning threat actions",
                "Start time:07-14-2024 12:33:09",
                "Threat Name:Trojan:Win32/Example",
                "Action:remove",
                r"Path:C:\Sample\first.exe",
                r"File Name:C:\Sample\second.exe",
                "File cleaned/removed successfully",
                "Finished threat actions",
            ]
        )

        (row,), _ = self.parse_log(batch.encode("utf-8"))

        self.assertEqual(row["event_type"], "action")
        self.assertEqual(row["message"], batch)
        for field in ("resource_path", "action", "result"):
            self.assertNotIn(field, row)

    def test_oversized_block_falls_back_to_unclassified_lines(self):
        status = "Unexpected continuation\n"
        rows, _ = self.parse_log(
            (
                "Beginning threat actions\n"
                + status * 4096
                + "Finished threat actions\n"
                + "2024-07-14T12:34:10Z DETECTION_ADD Trojan:Win32/Example file:sample"
            ).encode("utf-8")
        )

        self.assertEqual(len(rows), 4099)
        self.assertTrue(all(row["event_type"] == "unclassified" for row in rows[:-1]))
        self.assertEqual(rows[1]["message"], status.rstrip("\n"))
        self.assertEqual(rows[-2]["line_start"], 4098)
        self.assertEqual(rows[-1]["event_type"], "detection")

    def test_reports_distinct_operational_record_types(self):
        payload = "\n".join(
            [
                "2024-07-14T12:33:08.000Z ProcessImageName: app.exe, Pid: 2, "
                r"TotalTime: 50, Count: 3, MaxTime: 40, MaxTimeFile: C:\Sample\a, EstimatedImpact: 8%",
                "2024-07-14T12:33:09.000Z [RTP] [Mini-filter] Blocked file(#1): "
                r"C:\Sample\a. Process: C:\Sample\app.exe, Status: 0x05, State: 0",
                "2024-07-14T12:33:09.100Z [Mini-filter] Unsuccessful scan status(#2): "
                r"C:\Sample\b Process: (unknown), Status: 0x06, State: 0",
                r"2024-07-14T12:33:09.200Z [Exclusion] C:\Sample\cache -> \Device\Volume\Sample\cache",
                "Begin Resource Scan",
                "Scan ID:{00000000-0000-0000-0000-000000000001}",
                "Scan Source:6",
                "Start Time:07-14-2024 12:33:09",
                "End Time:07-14-2024 12:33:10",
                "Resource Schema:file",
                r"Resource Path:C:\Sample\a",
                "Result Count:1",
                "Threat Name:Trojan:Win32/Example",
                "ID:2147500001",
                r"Resource Path:C:\Sample\related",
                "End Scan",
                "BEGIN BM telemetry",
                "CreationTime:07-14-2024 12:33:10",
                r"ImagePath:C:\Sample\app.exe",
                "END BM telemetry",
                "****************************RTP Perf Log***************************",
                "RTP Start:07-14-2024 12:33:10",
                "**************************END RTP Perf Log*************************",
            ]
        ).encode("utf-8")

        rows, timeline = self.parse_log(payload)

        self.assertEqual(
            [row["event_type"] for row in rows],
            [
                "process_image",
                "blocked_file",
                "scan_failure",
                "exclusion",
                "resource_scan",
                "bm_telemetry",
                "rtp_performance",
            ],
        )
        self.assertEqual(rows[0]["process_path"], "app.exe")
        self.assertEqual(rows[1]["resource_path"], r"C:\Sample\a")
        self.assertEqual(rows[1]["process_path"], r"C:\Sample\app.exe")
        self.assertEqual(rows[1]["result"], "0x05")
        self.assertNotIn("process_path", rows[2])
        self.assertEqual(rows[3]["resource_path"], r"C:\Sample\cache")
        self.assertEqual(rows[4]["resource_path"], r"C:\Sample\a")
        self.assertEqual(rows[4]["threat_id"], "2147500001")
        self.assertEqual(rows[5]["process_path"], r"C:\Sample\app.exe")
        self.assertEqual(rows[6]["event_time_raw"], "07-14-2024 12:33:10")
        self.assertEqual(len(timeline), 4)
