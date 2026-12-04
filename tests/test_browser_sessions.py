import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import lz4.block

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration

from . import CONF_FOLDER


class TestBrowserSessions(TestCase):
    def test_firefox_tab_and_navigation_share_source_and_tab_reference(self):
        from dfir_ogre_plugin_windows import FirefoxSession

        payload = {
            "version": ["sessionrestore", 1],
            "windows": [
                {
                    "selected": 1,
                    "tabs": [
                        {
                            "entries": [
                                {"url": "https://example.test/first", "title": "First"},
                                {
                                    "url": "https://example.test/second",
                                    "title": "Second",
                                },
                            ],
                            "index": 2,
                            "lastAccessed": 1700000000123,
                            "pinned": False,
                        }
                    ],
                }
            ],
        }
        source_name = r"C:\Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\p\sessionstore.jsonlz4"
        with TemporaryDirectory() as temporary:
            path = Path(temporary)
            source = path / "collected.data"
            source.write_bytes(
                b"mozLz40\0" + lz4.block.compress(json.dumps(payload).encode())
            )
            metadata = Metadata("test")
            metadata.original_filename = source_name
            configuration = RunConfiguration(
                [
                    OutputConfiguration("raw", temporary, include_empty=False),
                    OutputConfiguration("timeline", temporary, with_timeline=True),
                ]
            )
            report = FirefoxSession().parse(
                str(source),
                str(Path(CONF_FOLDER) / "firefox_session.xml"),
                configuration,
                metadata,
            )
            self.assertEqual(report.num_errors, 0, report.last_error)
            tab = json.loads((path / "raw.browser_session_tab.jsonl").read_text())
            navigations = [
                json.loads(line)
                for line in (path / "raw.browser_session_navigation.jsonl")
                .read_text()
                .splitlines()
            ]
            timeline = json.loads(
                (path / "timeline.browser_session_tab.jsonl").read_text()
            )
            self.assertEqual(
                (path / "timeline.browser_session_navigation.jsonl").read_text(), ""
            )

        self.assertEqual(tab["url"], "https://example.test/second")
        self.assertEqual(tab["title"], "Second")
        self.assertEqual(tab["browser"], "firefox")
        self.assertEqual(tab["source_file"], "sessionstore.jsonlz4")
        self.assertEqual(tab["ogre_md"]["original_filename"], source_name)
        self.assertEqual(tab["window_index"], 0)
        self.assertEqual(tab["tab_index"], 0)
        self.assertEqual(tab["selected_navigation_index"], 1)
        self.assertFalse(tab["pinned"])
        self.assertEqual(timeline["timestamp"], "2023-11-14T22:13:20.123000+00:00")
        self.assertEqual(
            [(entry["navigation_index"], entry["is_current"]) for entry in navigations],
            [(0, False), (1, True)],
        )
        self.assertTrue(
            all(
                entry["tab_record_index"] == tab["tab_record_index"]
                for entry in navigations
            )
        )
