import json
from datetime import datetime, timezone
from io import BytesIO
from unittest import TestCase

import lz4.block

from dfir_ogre_plugin_windows.browsers.sessions.firefox import iter_firefox_tabs


def moz_lz4(state):
    raw = json.dumps(state, ensure_ascii=False).encode("utf-8")
    return b"mozLz40\0" + lz4.block.compress(raw, store_size=True)


class FirefoxSessionTest(TestCase):
    def test_open_tabs_keep_window_tab_and_navigation_order(self):
        session = moz_lz4(
            {
                "version": ["sessionrestore", 1],
                "windows": [
                    {
                        "__lastSessionWindowID": "1704067200000.42",
                        "selected": 2,
                        "tabs": [
                            {"entries": []},
                            {
                                "entries": [
                                    {
                                        "url": "https://origin.example/",
                                        "title": "Départ",
                                    },
                                    {"url": "https://current.example/"},
                                    {"url": "https://forward.example/"},
                                ],
                                "index": 2,
                                "requestedIndex": 3,
                                "pinned": True,
                                "lastAccessed": 1704067200123,
                            },
                        ],
                    },
                    {"tabs": [{"entries": [{"url": "about:newtab"}]}]},
                ],
                "session": {"lastUpdate": 1704067209999},
            }
        )

        tabs = list(iter_firefox_tabs(BytesIO(session)))
        self.assertEqual(len(tabs), 3)
        empty, selected, new_tab = tabs
        self.assertEqual(
            [
                (tab.window_index, tab.tab_index, tab.selected)
                for tab in (empty, selected, new_tab)
            ],
            [(0, 0, False), (0, 1, True), (1, 0, None)],
        )
        self.assertEqual(selected.window_id, "1704067200000.42")
        self.assertIsNone(selected.tab_id)
        self.assertEqual(selected.state, "open")
        self.assertTrue(selected.pinned)
        self.assertFalse(empty.pinned)
        self.assertIsNone(empty.selected_navigation_index)
        self.assertEqual(empty.navigations, {})
        self.assertEqual(new_tab.selected_navigation_index, 0)
        self.assertIsNone(new_tab.last_accessed)
        self.assertEqual(selected.selected_navigation_index, 1)
        self.assertEqual(
            selected.last_accessed,
            datetime(2024, 1, 1, 0, 0, 0, 123000, tzinfo=timezone.utc),
        )
        self.assertIsNone(selected.closed_at)
        self.assertEqual(
            [
                (key, nav.index, nav.url, nav.title, nav.timestamp)
                for key, nav in selected.navigations.items()
            ],
            [
                (0, 0, "https://origin.example/", "Départ", None),
                (1, 1, "https://current.example/", None, None),
                (2, 2, "https://forward.example/", None, None),
            ],
        )

    def test_closed_tabs_keep_native_ids_and_own_close_dates(self):
        session = moz_lz4(
            {
                "version": ["sessionrestore", 1],
                "windows": [
                    {
                        "tabs": [{"entries": [{"url": "https://open.example/"}]}],
                        "_closedTabs": [
                            {
                                "state": {
                                    "entries": [{"url": "https://closed.example/"}]
                                },
                                "sourceWindowId": "window1",
                                "closedId": 0,
                                "closedAt": 1704067201000,
                                "pos": 2,
                            },
                            {
                                "state": {"entries": [{"url": "https://old.example/"}]},
                                "pos": 2,
                            },
                        ],
                    }
                ],
                "_closedWindows": [
                    {
                        "closedId": 12,
                        "closedAt": 1704067202000,
                        "selected": 1,
                        "tabs": [
                            {"entries": [{"url": "https://closed-window.example/"}]}
                        ],
                        "_closedTabs": [
                            {
                                "state": {
                                    "entries": [
                                        {"url": "https://closed-before-window.example/"}
                                    ]
                                },
                                "sourceWindowId": 12,
                                "closedId": 9,
                                "closedAt": 1704067200000,
                            }
                        ],
                    }
                ],
            }
        )

        tabs = list(iter_firefox_tabs(BytesIO(session)))
        self.assertEqual(len(tabs), 5)
        opened, closed, older, with_window, before_window = tabs
        self.assertEqual(
            [
                (tab.window_index, tab.tab_index, tab.state)
                for tab in (opened, closed, older, with_window, before_window)
            ],
            [
                (0, 0, "open"),
                (0, 2, "closed"),
                (0, 2, "closed"),
                (1, 0, "closed_window"),
                (1, None, "closed"),
            ],
        )
        self.assertEqual((closed.window_id, closed.tab_id), ("window1", 0))
        self.assertIsNone(closed.selected)
        self.assertEqual(
            closed.closed_at, datetime(2024, 1, 1, 0, 0, 1, tzinfo=timezone.utc)
        )
        self.assertIsNone(older.tab_id)
        self.assertIsNone(older.closed_at)
        self.assertEqual((with_window.window_id, with_window.tab_id), (12, None))
        self.assertTrue(with_window.selected)
        self.assertEqual(
            with_window.closed_at, datetime(2024, 1, 1, 0, 0, 2, tzinfo=timezone.utc)
        )
        self.assertEqual((before_window.window_id, before_window.tab_id), (12, 9))
        self.assertEqual(
            before_window.closed_at, datetime(2024, 1, 1, tzinfo=timezone.utc)
        )

    def test_firefox_sessionstore_rejects_invalid_mozlz4_length(self):
        valid = moz_lz4({"windows": []})
        declared_size = int.from_bytes(valid[8:12], "little")
        for size in (0, declared_size - 1, declared_size + 1, 0xFFFFFFFF):
            with self.subTest(declared_size=size), self.assertRaises(ValueError):
                data = valid[:8] + size.to_bytes(4, "little") + valid[12:]
                list(iter_firefox_tabs(BytesIO(data)))
        for data in (valid[:10], valid[:-1], valid + b"\x00" * 64):
            with self.subTest(actual_size=len(data)), self.assertRaises(ValueError):
                list(iter_firefox_tabs(BytesIO(data)))

    def test_rejects_non_session_content(self):
        for data in (
            b'{"windows": []}',
            moz_lz4({"bookmarks": []}),
            moz_lz4({"windows": {}}),
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                list(iter_firefox_tabs(BytesIO(data)))
