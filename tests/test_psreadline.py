import json
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration
from dfir_ogre_plugin_windows.psreadline import PSReadLineHistory

from . import CONF_FOLDER


class TestPSReadLineHistory(TestCase):
    def parse_history(self, payload, original_filename=None):
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            source = folder / "extracted.data"
            source.write_bytes(payload)
            metadata = Metadata("test")
            metadata.original_filename = original_filename
            metadata.creation_date = datetime(2026, 12, 1, tzinfo=timezone.utc)
            metadata.modif_date = datetime(2026, 12, 2, tzinfo=timezone.utc)
            parser = PSReadLineHistory()
            self.assertEqual(parser.description().get_command(), "PSReadLineHistory")
            report = parser.parse(
                str(source),
                str(Path(CONF_FOLDER) / "psreadline.xml"),
                RunConfiguration(
                    [
                        OutputConfiguration("raw", temporary, include_empty=False),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]
                ),
                metadata,
            )
            self.assertIsNone(report.last_error)
            self.assertEqual(report.num_errors, 0)
            timeline_file = folder / "timeline.psreadline_history.jsonl"
            self.assertEqual(timeline_file.read_text(encoding="utf-8"), "")
            raw_file = folder / "raw.psreadline_history.jsonl"
            with raw_file.open(encoding="utf-8") as records:
                return [json.loads(row) for row in records]

    def test_history_order_multiline_and_duplicates(self):
        original = (
            r"C:\Users\Analyst.DOMAIN\AppData\Roaming\Microsoft\Windows"
            r"\PowerShell\PSReadLine\ConsoleHost_history.txt"
        )
        rows = self.parse_history(
            (
                "if ($true) {`\r\n  'évidence'  `\r\n}\r\n"
                "Get-Date\r\nGet-Date\r\nGet-Location"
            ).encode("utf-8-sig"),
            original,
        )
        self.assertEqual(
            [
                (r["command"], r["sequence"], r["line_start"], r["line_end"])
                for r in rows
            ],
            [
                ("if ($true) {\n  'évidence'  \n}", 1, 1, 3),
                ("Get-Date", 2, 4, 4),
                ("Get-Date", 3, 5, 5),
                ("Get-Location", 4, 6, 6),
            ],
        )
        for row in rows:
            self.assertEqual(row["powershell_host"], "ConsoleHost")
            self.assertEqual(row["profile_user"], "Analyst.DOMAIN")
            self.assertEqual(row["ogre_md"]["original_filename"], original)
            self.assertEqual(
                row["ogre_md"]["creation_date"], "2026-12-01T00:00:00.000000+00:00"
            )
            self.assertEqual(
                row["ogre_md"]["modif_date"], "2026-12-02T00:00:00.000000+00:00"
            )
            self.assertNotIn("timestamp", row)

    def test_removes_one_backtick_and_preserves_partial_commands(self):
        rows = self.parse_history(b"Get-Date` \nWrite-Output ``\n  sample\nGet-Item``")
        self.assertEqual(
            [(r["command"], r["line_start"], r["line_end"]) for r in rows],
            [
                ("Get-Date` ", 1, 1),
                ("Write-Output `\n  sample", 2, 3),
                ("Get-Item``", 4, 4),
            ],
        )
        rows = self.parse_history(b"Write-Output `\n")
        self.assertEqual(rows[0]["command"], "Write-Output \n")

    def test_does_not_infer_an_account_for_the_system_profile(self):
        rows = self.parse_history(
            b"Get-Date\n",
            "C/Windows/System32/config/systemprofile/AppData/Roaming/Microsoft/Windows/"
            "PowerShell/PSReadLine/Visual Studio Code Host_HISTORY.TXT",
        )
        self.assertEqual(rows[0]["powershell_host"], "Visual Studio Code Host")
        self.assertNotIn("profile_user", rows[0])

    def test_preserves_an_explicit_service_profile_name(self):
        rows = self.parse_history(
            b"Get-Date\n",
            "C/Windows/ServiceProfiles/LocalService/AppData/Roaming/Microsoft/Windows/"
            "PowerShell/PSReadLine/ConsoleHost_history.txt",
        )
        self.assertEqual(rows[0]["profile_user"], "LocalService")
