import json
import struct
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from dfir_ogre_common import Metadata, OutputConfiguration, RunConfiguration

from dfir_ogre_plugin_windows import ChromeSession
from dfir_ogre_plugin_windows.browsers.sessions.chromium import iter_chromium_tabs

from . import CONF_FOLDER


_TIME = 13_380_163_200_123_456
_UTC_TIME = datetime(2025, 1, 1, 0, 0, 0, 123456, tzinfo=timezone.utc)


def _command(command_id, payload=b""):
    return struct.pack("<HB", len(payload) + 1, command_id) + payload


def _pickle(payload):
    return struct.pack("<I", len(payload)) + payload


def _pickled_string(value, encoding="utf-8"):
    data = value.encode(encoding)
    units = len(data) // (2 if encoding == "utf-16-le" else 1)
    return struct.pack("<i", units) + data + bytes(-len(data) % 4)


def _navigation(command_id, tab_id, index, url, title="", *, timestamp=None):
    payload = (
        struct.pack("<ii", tab_id, index)
        + _pickled_string(url)
        + _pickled_string(title, "utf-16-le")
        + _pickled_string("")
        + struct.pack("<i", 1)
    )
    if timestamp is not None:
        payload += (
            struct.pack("<i", 0)
            + _pickled_string("https://referrer.example/")
            + struct.pack("<i", 2)
            + _pickled_string("https://initial.example/")
            + struct.pack("<iq", 0, timestamp)
        )
    return _command(command_id, _pickle(payload))


class ChromiumSessionTest(TestCase):
    def parse(self, *commands, source_name="Current Session", version=3):
        issues = []
        stream = BytesIO(struct.pack("<4sI", b"SNSS", version) + b"".join(commands))
        return list(iter_chromium_tabs(stream, source_name, issues.append)), issues

    def test_chromium_snss_preserves_window_tab_and_navigation_order(self):
        tabs, issues = self.parse(
            _command(0, struct.pack("<ii", 20, 200)),
            _command(2, struct.pack("<ii", 200, 0)),
            _command(0, struct.pack("<ii", 10, 102)),
            _command(2, struct.pack("<ii", 102, 3)),
            _command(0, struct.pack("<ii", 10, 101)),
            _command(2, struct.pack("<ii", 101, 2)),
            _command(8, struct.pack("<ii", 10, 3)),
            _command(7, struct.pack("<ii", 102, 6)),
            _command(12, struct.pack("<i?3x", 102, True)),
            _command(21, struct.pack("<i4xq", 102, _TIME)),
            _navigation(6, 102, 6, "https://late.example/", "Café 🚀", timestamp=_TIME),
            _command(255),
            _command(132, b"ignored"),
            _navigation(6, 102, 4, "https://earlier.example/"),
            _navigation(6, 102, 4, "https://updated.example/"),
            _navigation(6, 101, 0, "https://other.example/"),
            _navigation(6, 200, 0, "https://other-window.example/"),
        )

        self.assertEqual(issues, [])
        self.assertEqual(
            [(tab.window_id, tab.tab_id, tab.tab_index, tab.selected) for tab in tabs],
            [(10, 101, 2, False), (10, 102, 3, True), (20, 200, 0, None)],
        )
        tab = tabs[1]
        self.assertIsNone(tab.window_index)
        self.assertEqual(tab.state, "open")
        self.assertTrue(tab.pinned)
        self.assertEqual(tab.last_accessed, _UTC_TIME)
        self.assertEqual(tab.selected_navigation_index, 6)
        self.assertEqual(list(tab.navigations), [4, 6])
        self.assertEqual(tab.navigations[4].url, "https://updated.example/")
        self.assertIsNone(tab.navigations[4].timestamp)
        self.assertEqual(tab.navigations[6].title, "Café 🚀")
        self.assertEqual(tab.navigations[6].timestamp, _UTC_TIME)

    def test_session_preserves_closures_and_applies_navigation_pruning(self):
        tabs, issues = self.parse(
            _command(0, struct.pack("<ii", 20, 102)),
            _command(2, struct.pack("<ii", 102, 0)),
            _command(8, struct.pack("<ii", 20, 0)),
            _command(7, struct.pack("<ii", 102, 7)),
            _navigation(6, 102, 0, "https://pruned-front.example/"),
            _navigation(6, 102, 4, "https://pruned-middle.example/"),
            _navigation(6, 102, 7, "https://retained.example/"),
            _navigation(6, 102, 9, "https://pruned-back.example/"),
            _command(5, struct.pack("<ii", 102, 9)),
            _command(11, struct.pack("<ii", 102, 1)),
            _command(24, struct.pack("<iii", 102, 3, 2)),
            _command(21, struct.pack("<i4xq", 102, 82_845_000_000)),
            _command(16, struct.pack("<i4xq", 102, _TIME)),
            _command(0, struct.pack("<ii", 20, 103)),
            _command(2, struct.pack("<ii", 103, 1)),
            _command(8, struct.pack("<ii", 20, 1)),
            _navigation(6, 103, 0, "https://second.example/"),
            _command(17, struct.pack("<i4xq", 20, _TIME + 1_000_000)),
            source_name="Last Session",
            version=1,
        )

        self.assertEqual(issues, [])
        first, second = tabs
        self.assertEqual(first.state, "closed")
        self.assertEqual(first.closed_at, _UTC_TIME)
        self.assertTrue(first.selected)
        self.assertIsNone(first.last_accessed)
        self.assertEqual(first.selected_navigation_index, 4)
        self.assertEqual(list(first.navigations), [4])
        self.assertEqual(first.navigations[4].index, 4)
        self.assertEqual(first.navigations[4].url, "https://retained.example/")
        self.assertEqual(second.state, "closed")
        self.assertEqual(second.closed_at, _UTC_TIME.replace(second=1))
        self.assertTrue(second.selected)

    def test_tab_restore_uses_persisted_navigation_positions(self):
        commands = (
            _command(
                9,
                _pickle(
                    struct.pack("<iiiqiiiii", 10, 1, 2, _TIME, 0, 0, 800, 600, 0)
                    + _pickled_string("")
                ),
            ),
            _command(4, struct.pack("<iiq", 101, 1, _TIME + 1_000_000)),
            _command(5, b"\x01"),
            _navigation(1, 101, 5, "https://first.example/"),
            _navigation(1, 101, 8, "https://selected.example/"),
            _command(4, struct.pack("<ii", 102, 0)),
            _navigation(1, 102, 4, "https://second-tab.example/"),
            _command(4, struct.pack("<ii", 200, 0)),
            _navigation(1, 200, 0, "https://standalone.example/"),
            _command(2, struct.pack("<i", 200)),
        )
        for source_name in ("Current Tabs", "Last Tabs", "Tabs_13380163200123456"):
            with self.subTest(source_name=source_name):
                tabs, issues = self.parse(*commands, source_name=source_name)

                self.assertEqual(issues, [])
                first, second, standalone = tabs
                self.assertEqual(
                    (first.window_id, first.tab_index, first.selected), (10, 0, False)
                )
                self.assertEqual(first.state, "closed")
                self.assertTrue(first.pinned)
                self.assertEqual(first.closed_at, _UTC_TIME.replace(second=1))
                self.assertEqual(first.selected_navigation_index, 1)
                self.assertEqual(list(first.navigations), [0, 1])
                self.assertEqual(first.navigations[0].source_index, 5)
                self.assertEqual(first.navigations[1].source_index, 8)
                self.assertEqual(first.navigations[1].url, "https://selected.example/")
                self.assertEqual(
                    (second.window_id, second.tab_index, second.selected), (10, 1, True)
                )
                self.assertFalse(second.pinned)
                self.assertEqual(second.closed_at, _UTC_TIME)
                self.assertIsNone(standalone.window_id)
                self.assertEqual(standalone.state, "restored")
                self.assertIsNone(standalone.closed_at)

    def test_tab_restore_accepts_legacy_window_records(self):
        for payload, closed_at in (
            (struct.pack("<iii", 10, 0, 1), None),
            (struct.pack("<iii4xq", 10, 0, 1, _TIME), _UTC_TIME),
        ):
            with self.subTest(closed_at=closed_at):
                tabs, issues = self.parse(
                    _command(3, payload),
                    _command(4, struct.pack("<ii", 101, 0)),
                    _navigation(1, 101, 0, "https://legacy.example/"),
                    source_name="Last Tabs",
                    version=1,
                )

                self.assertEqual(issues, [])
                self.assertEqual(len(tabs), 1)
                self.assertEqual(tabs[0].window_id, 10)
                self.assertEqual(tabs[0].closed_at, closed_at)

    def test_bad_commands_and_truncation_preserve_complete_navigations(self):
        tabs, issues = self.parse(
            _navigation(6, 101, 0, "https://first.example/"),
            _command(6, _pickle(struct.pack("<iii", 101, 1, -8))),
            _navigation(6, 101, 2, "https://second.example/"),
            b"\xff\x00\x06",
            source_name="renamed.snss",
        )

        self.assertEqual(len(issues), 2)
        self.assertIn("command 6", issues[0])
        self.assertIn("truncated", issues[1])
        self.assertEqual(len(tabs), 1)
        self.assertEqual(
            [nav.url for nav in tabs[0].navigations.values()],
            ["https://first.example/", "https://second.example/"],
        )

    def test_reports_unsupported_versions_and_malformed_headers(self):
        tabs, issues = self.parse(version=5)

        self.assertEqual(tabs, [])
        self.assertEqual(len(issues), 1)
        self.assertIn("version 5", issues[0])

        issues = []
        tabs = list(iter_chromium_tabs(BytesIO(b"SNSS"), "Last Tabs", issues.append))
        self.assertEqual(tabs, [])
        self.assertEqual(len(issues), 1)
        self.assertIn("header", issues[0])

    def test_chrome_plugin_keeps_browser_identity_on_tab_and_navigation_rows(self):
        for product, browser in (
            (r"Google\Chrome", "chrome"),
            (r"Microsoft\Edge", "edge"),
        ):
            with self.subTest(product=product), TemporaryDirectory() as temporary:
                folder = Path(temporary)
                source = folder / "collected.data"
                source.write_bytes(
                    struct.pack("<4sI", b"SNSS", 3)
                    + _navigation(6, 1, 0, "https://page.example/", timestamp=_TIME)
                )
                metadata = Metadata("test")
                metadata.original_filename = (
                    rf"{product}\User Data\Default\Current Session"
                )
                report = ChromeSession().parse(
                    str(source),
                    str(Path(CONF_FOLDER) / "chrome_session.xml"),
                    RunConfiguration([
                        OutputConfiguration("raw", temporary),
                        OutputConfiguration("timeline", temporary, with_timeline=True),
                    ]),
                    metadata,
                )
                self.assertEqual(report.num_errors, 0, report.last_error)
                for data_type in ("browser_session_tab", "browser_session_navigation"):
                    row = json.loads((folder / f"raw.{data_type}.jsonl").read_text())
                    self.assertEqual(row["browser"], browser)
                    self.assertEqual(row["source_file"], "Current Session")
                event = json.loads(
                    (folder / "timeline.browser_session_navigation.jsonl").read_text()
                )
                self.assertEqual(event["timestamp"], "2025-01-01T00:00:00.123456+00:00")
