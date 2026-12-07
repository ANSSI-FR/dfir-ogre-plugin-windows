import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.teamviewer import TeamViewerLog

from . import CONF_FOLDER


class TestTeamViewerLog(TestCase):
    def parse_log(
        self, original_name, content, encoding="utf-8-sig", source_timezone=None
    ):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(content.encode(encoding))
            metadata = Metadata("test")
            metadata.original_filename = original_name
            if source_timezone is not None:
                metadata.source_timezone = source_timezone
            parser = TeamViewerLog()
            self.assertEqual(parser.description().get_command(), "TeamViewerLog")
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / "teamviewer.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("raw", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                metadata,
            )
            self.assertIsNone(report.last_error)
            raw_file = folder / "raw.teamviewer_log.jsonl"
            timeline_file = folder / "timeline.teamviewer_log.jsonl"
            return (
                [json.loads(row) for row in raw_file.read_text().splitlines()],
                [json.loads(row) for row in timeline_file.read_text().splitlines()],
            )

    def test_teamviewer_incoming_session_keeps_peer_and_times(self):
        session_id = "00112233-4455-AABB-CCDD-010203040506"
        line = (
            "001234567890\tTicket 01-01-2020 01:23:45\t03-10-2026 23:59:54\t04-10-2026 00:01:18"
            f"\tUser Name\tFileTransfer\t({session_id})"
        )
        rows, timeline = self.parse_log(
            r"C:\Program Files\TeamViewer\Connections_incoming.txt",
            "\r\n" + line,
            "utf-16",
            source_timezone="Europe/Paris",
        )
        self.assertEqual(
            [r["event_type"] for r in rows], ["session_start", "session_end"]
        )
        self.assertEqual(
            [r["event_time_raw"] for r in rows],
            ["03-10-2026 23:59:54", "04-10-2026 00:01:18"],
        )
        self.assertEqual(
            [r["event_time"] for r in rows],
            ["2026-10-03T23:59:54.000000+00:00", "2026-10-04T00:01:18.000000+00:00"],
        )
        for row in rows:
            self.assertEqual(row["peer_id"], "001234567890")
            self.assertEqual(row["session_id"], session_id)
            self.assertEqual(row["direction"], "incoming")
            self.assertEqual(row["connection_type"], "FileTransfer")
            self.assertEqual(row["line_number"], 2)
            self.assertEqual(row["raw_line"], line)
            self.assertNotIn("file_path", row)
        self.assertEqual(len(timeline), 2)

    def test_tab_summary_keeps_times_when_session_id_is_absent(self):
        line = "001234567890\t03-10-2026  23:59:54\t\tUser Name\tRemoteControl"
        for original_name, direction in (
            (r"C:\TeamViewer\Connections.txt", "outgoing"),
            (None, None),
        ):
            with self.subTest(original_name=original_name):
                rows, timeline = self.parse_log(original_name, line)
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["event_type"], "session_start")
                self.assertEqual(rows[0]["event_time_raw"], "03-10-2026  23:59:54")
                self.assertEqual(
                    rows[0]["event_time"], "2026-10-03T23:59:54.000000+00:00"
                )
                self.assertEqual(rows[0].get("direction"), direction)
                self.assertNotIn("session_id", rows[0])
                self.assertEqual(len(timeline), 1)

    def test_outgoing_summary_omits_an_unrecorded_end(self):
        rows, timeline = self.parse_log(
            r"C:\Users\Analyst\AppData\Roaming\TeamViewer\Connections.txt",
            "0  04-10-2026 01:32:01  Analyst  RemoteControl  {00112233-4455-AABB-CCDD-010203040506}",
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["event_type"], "session_start")
        self.assertEqual(rows[0]["direction"], "outgoing")
        self.assertEqual(rows[0]["peer_id"], "0")
        self.assertEqual(len(timeline), 1)

    def test_rotated_program_log_preserves_local_times_without_guessing_a_zone(self):
        upload = (
            '2026/10/04 01:34:51.125699  5040 G2  Upload from "C:\\Lab\\example.txt" '
            'to "D:\\Remote Folder\\example.txt" (92 B)'
        )
        send = r"2026/10/04 01:34:53.125699  5040 6172 G2  Send file C:\Lab\other example.txt"
        disconnect = (
            "2026/10/04 01:36:51.239  5040 6172 S0  CGatewaySession[8]::EndSession(): "
            "Session to 001234567890 ended. Estimated capacity=625kBit/s, Latency=50ms"
        )
        rows, timeline = self.parse_log(
            r"C:\Users\Analyst\AppData\Roaming\TeamViewer\TeamViewer15_Logfile_OLD.log",
            "Start:2026/10/04 01:00:00.000 (UTC+1:00)\r\n"
            "2026/10/04 01:34:51.584672  5040 G2  Client connection to "
            "001234567890, server version is 15.37.3, OS = 19 Participant = [001234567890, 0123456789]\r\n"
            "2026/10/04 01:34:51.587672  5040 G2  Router initialized, session 42\r\n"
            + upload
            + "\r\n"
            + send
            + "\r\n"
            + disconnect,
        )
        self.assertEqual(
            [r["event_type"] for r in rows],
            ["connection", "file_transfer", "file_transfer", "session_end"],
        )
        self.assertEqual(rows[0]["peer_id"], "001234567890")
        self.assertNotIn("direction", rows[0])
        self.assertEqual([r["line_number"] for r in rows], [2, 4, 5, 6])
        self.assertEqual(rows[1]["raw_line"], upload)
        self.assertEqual(rows[1]["direction"], "upload")
        self.assertEqual(rows[1]["file_path"], r"C:\Lab\example.txt")
        self.assertEqual(rows[2]["file_path"], r"C:\Lab\other example.txt")
        self.assertEqual(rows[2]["event_time_raw"], "2026/10/04 01:34:53.125699")
        self.assertEqual(rows[3]["peer_id"], "001234567890")
        self.assertEqual(rows[3]["event_time_raw"], "2026/10/04 01:36:51.239")
        self.assertNotIn("direction", rows[3])
        for row in rows:
            self.assertNotIn("event_time", row)
            self.assertNotIn("session_id", row)
        self.assertEqual(timeline, [])

    def test_program_log_uses_source_timezone_for_unambiguous_local_times(self):
        rows, timeline = self.parse_log(
            r"C:\Program Files\TeamViewer\TeamViewer15_Logfile.log",
            "2026/10/25 02:30:00.100  5040 G2  Send file example.txt\n"
            "2026/10/25 03:30:00.200  5040 G2  Send file example.txt\n"
            "2026/10/25 03:30:01.1234  5040 G2  Send file example.txt\n"
            "2026/10/25 03:30:02.12345  5040 G2  Send file example.txt\n"
            "2026/10/32 03:30:00.200  5040 G2  Send file example.txt\n",
            source_timezone="Europe/Paris",
        )
        self.assertEqual(rows[0]["event_time_raw"], "2026/10/25 02:30:00.100")
        self.assertNotIn("event_time", rows[0])
        self.assertEqual(rows[1]["event_time"], "2026-10-25T02:30:00.200000+00:00")
        self.assertNotIn("event_time", rows[4])
        self.assertEqual(
            [event["timestamp"] for event in timeline],
            [
                rows[1]["event_time"],
                "2026-10-25T02:30:01.123400+00:00",
                "2026-10-25T02:30:02.123450+00:00",
            ],
        )
