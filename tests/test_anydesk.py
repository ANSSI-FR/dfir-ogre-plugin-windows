import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.anydesk import AnyDeskLog

from . import CONF_FOLDER


class TestAnyDeskLog(TestCase):
    def parse_log(self, original_name, content):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(content.encode("utf-8-sig"))
            metadata = Metadata("test")
            metadata.original_filename = original_name
            parser = AnyDeskLog()
            self.assertEqual(parser.description().get_command(), "AnyDeskLog")
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / "anydesk.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("raw", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                metadata,
            )
            self.assertIsNone(report.last_error)
            raw_file = folder / "raw.anydesk_log.jsonl"
            timeline_file = folder / "timeline.anydesk_log.jsonl"
            return (
                [json.loads(row) for row in raw_file.read_text().splitlines()],
                [json.loads(row) for row in timeline_file.read_text().splitlines()],
            )

    def test_anydesk_transfer_is_distinct_from_connection(self):
        rows, timeline = self.parse_log(
            r"C:\ProgramData\AnyDesk\connection_trace.txt",
            "Incoming\t2026-10-04, 01:32\tREJECTED\t001234567\t001234567\r\n"
            "ignored\r\n"
            "Outgoing  2026-10-04, 01:33  User  007654321  007654321",
        )
        self.assertEqual(
            [
                (
                    r["event_type"],
                    r["direction"],
                    r["peer_id"],
                    r["status"],
                    r["line_number"],
                )
                for r in rows
            ],
            [
                ("connection", "incoming", "001234567", "REJECTED", 1),
                ("connection", "outgoing", "007654321", "User", 3),
            ],
        )
        self.assertEqual(rows[0]["event_time_raw"], "2026-10-04, 01:32")
        self.assertEqual(rows[0]["event_time"], "2026-10-04T01:32:00.000000+00:00")
        self.assertNotIn("session_id", rows[0])
        self.assertEqual(len(timeline), 2)

        transfer_path = (
            r"C:\Users\Analyst\AppData\Roaming\AnyDesk\file_transfer_trace.txt"
        )
        start = "File Manager\t2026-10-04, 01:34\tstart\tdownload\t'client's notes.txt' (~0 B out of 93 B)"
        finish = "File Manager\t2026-10-04, 01:35\tfinish\tdownload\t'client's notes.txt' (~93 B out of 93 B)"
        cancel = "Clipboard  2026-10-04, 01:36  cancel  upload  'résumé.pdf' (~2 B out of 93 B)"
        rows, timeline = self.parse_log(
            transfer_path, start + "\r\n" + finish + "\r\n" + cancel
        )
        self.assertEqual([r["event_type"] for r in rows], ["file_transfer"] * 3)
        self.assertEqual([r["status"] for r in rows], ["start", "finish", "cancel"])
        self.assertEqual(
            [r["direction"] for r in rows], ["download", "download", "upload"]
        )
        self.assertEqual(rows[0]["file_path"], "client's notes.txt")
        self.assertEqual(rows[2]["file_path"], "résumé.pdf")
        self.assertEqual(rows[1]["raw_line"], finish)
        self.assertEqual(rows[1]["line_number"], 2)
        self.assertEqual(rows[0]["event_time_raw"], "2026-10-04, 01:34")
        self.assertEqual(rows[0]["event_time"], "2026-10-04T01:34:00.000000+00:00")
        self.assertEqual(rows[1]["event_time"], "2026-10-04T01:35:00.000000+00:00")
        self.assertNotIn("peer_id", rows[0])
        self.assertNotIn("session_id", rows[0])
        self.assertEqual(len(timeline), 3)

    def test_verbose_trace_retains_only_recognized_session_messages(self):
        start = "info  2026-10-04 01:32:49.146  lsvc  1152 2052 28  app.session - Session started (ok)."
        unrelated = "info  2026-10-04 01:32:50.123  lsvc  1152 2052  app.network - Session started (ok)."
        end = "info  2026-10-04 01:34:51.237  lsvc  1152 2052  app.session - Session closed by remote side: desk_rt_ipc_error."
        for path in (
            r"C:\ProgramData\AnyDesk\ad_svc.trace",
            r"C:\Users\Analyst\AppData\Roaming\AnyDesk\ad.trace",
        ):
            with self.subTest(path=path):
                rows, timeline = self.parse_log(
                    path, "\n".join((start, unrelated, end))
                )
                self.assertEqual(
                    [r["event_type"] for r in rows], ["session_start", "session_end"]
                )
                self.assertEqual([r["line_number"] for r in rows], [1, 3])
                self.assertEqual(
                    [r["status"] for r in rows], ["ok", "desk_rt_ipc_error"]
                )
                self.assertEqual(rows[0]["event_time_raw"], "2026-10-04 01:32:49.146")
                self.assertEqual(rows[1]["raw_line"], end)
                for row in rows:
                    self.assertNotIn("event_time", row)
                    self.assertNotIn("direction", row)
                    self.assertNotIn("session_id", row)
                self.assertEqual(timeline, [])
