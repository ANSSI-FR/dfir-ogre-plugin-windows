"""Read Firefox's mozLz4 sessionstore files and compressed backups."""

import json
import struct
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any, BinaryIO

import lz4.block

from .browser_session_model import BrowserTab, Navigation


_MOZLZ4_HEADER = struct.Struct("<8sI")
_MAX_SESSION_SIZE = 64 * 1024 * 1024
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _read_state(stream: BinaryIO) -> dict[str, Any]:
    header = stream.read(_MOZLZ4_HEADER.size)
    if len(header) != _MOZLZ4_HEADER.size or not header.startswith(b"mozLz40\0"):
        raise ValueError("Invalid Firefox session mozLz4 header")
    _, length = _MOZLZ4_HEADER.unpack(header)
    if not 0 < length <= _MAX_SESSION_SIZE:
        raise ValueError("Invalid Firefox session mozLz4 decompressed length")

    # LZ4_COMPRESSBOUND gives the largest block Firefox can write for this size.
    compressed_limit = length + length // 255 + 16
    compressed = stream.read(compressed_limit + 1)
    if len(compressed) > compressed_limit:
        raise ValueError(
            "Firefox session mozLz4 compressed input exceeds its size bound"
        )
    if length > len(compressed) * 255:
        raise ValueError("Invalid Firefox session mozLz4 decompressed length")
    try:
        raw = lz4.block.decompress(compressed, uncompressed_size=length)
    except lz4.block.LZ4BlockError as error:
        raise ValueError("Invalid Firefox session mozLz4 block") from error
    if len(raw) != length:
        raise ValueError(
            "Firefox session mozLz4 decompressed length does not match the header"
        )

    try:
        state = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as error:
        raise ValueError("Invalid Firefox session JSON") from error
    if not isinstance(state, dict) or not isinstance(state.get("windows"), list):
        raise ValueError("Expected a Firefox session with a windows array")
    return state


def _items(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _nonnegative_int(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _window_identifier(value: object) -> str | int | None:
    if isinstance(value, str) and value:
        return value
    return _nonnegative_int(value)


def _selected_index(value: object, size: int) -> int | None:
    index = _nonnegative_int(value)
    if index is not None and 1 <= index <= size:
        return index - 1
    return None


def _timestamp(value: object) -> datetime | None:
    milliseconds = _nonnegative_int(value)
    if milliseconds is not None:
        try:
            return _UNIX_EPOCH + timedelta(milliseconds=milliseconds)
        except OverflowError:
            pass
    return None


def _populate_tab(tab: BrowserTab, state: dict[str, Any]) -> BrowserTab:
    entries = _items(state.get("entries"))
    # Firefox interprets an omitted active history index as the last entry.
    tab.selected_navigation_index = _selected_index(
        state.get("index", len(entries)), len(entries)
    )
    pinned = state.get("pinned", False)
    tab.pinned = pinned if isinstance(pinned, bool) else None
    tab.last_accessed = _timestamp(state.get("lastAccessed"))
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        url = entry.get("url")
        title = entry.get("title")
        url = url if isinstance(url, str) else None
        title = title if isinstance(title, str) else None
        if url is not None or title is not None:
            tab.navigations[index] = Navigation(index, url=url, title=title)
    return tab


def _iter_window_tabs(
    window: dict[str, Any], window_index: int, *, closed: bool
) -> Iterator[BrowserTab]:
    tabs = _items(window.get("tabs"))
    selected_index = _selected_index(window.get("selected"), len(tabs))
    window_id = _window_identifier(
        window.get("closedId" if closed else "__lastSessionWindowID")
    )
    closed_at = _timestamp(window.get("closedAt")) if closed else None

    for tab_index, state in enumerate(tabs):
        if isinstance(state, dict):
            yield _populate_tab(
                BrowserTab(
                    window_id=window_id,
                    window_index=window_index,
                    tab_index=tab_index,
                    selected=selected_index == tab_index
                    if selected_index is not None
                    else None,
                    state="closed_window" if closed else "open",
                    closed_at=closed_at,
                ),
                state,
            )

    for closed_tab in _items(window.get("_closedTabs")):
        if not isinstance(closed_tab, dict) or not isinstance(
            closed_tab.get("state"), dict
        ):
            continue
        source_window_id = _window_identifier(closed_tab.get("sourceWindowId"))
        yield _populate_tab(
            BrowserTab(
                window_id=source_window_id
                if source_window_id is not None
                else window_id,
                tab_id=_nonnegative_int(closed_tab.get("closedId")),
                window_index=window_index,
                tab_index=_nonnegative_int(closed_tab.get("pos")),
                state="closed",
                closed_at=_timestamp(closed_tab.get("closedAt")),
            ),
            closed_tab["state"],
        )


def iter_firefox_tabs(stream: BinaryIO) -> Iterator[BrowserTab]:
    state = _read_state(stream)
    windows = state["windows"]
    for index, window in enumerate(windows):
        if isinstance(window, dict):
            yield from _iter_window_tabs(window, index, closed=False)
    for index, window in enumerate(
        _items(state.get("_closedWindows")), start=len(windows)
    ):
        if isinstance(window, dict):
            yield from _iter_window_tabs(window, index, closed=True)
