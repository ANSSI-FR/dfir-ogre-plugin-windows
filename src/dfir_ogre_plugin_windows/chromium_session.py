"""Replay cleartext Chromium SNSS session and recently closed tab commands."""

import struct
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import IntEnum
from ntpath import basename
from typing import BinaryIO

from .browser_session_model import BrowserTab, Navigation


_WINDOWS_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_UNIX_EPOCH_MICROSECONDS = 11_644_473_600_000_000


# The command IDs come from Chromium's session_service_commands.cc and
# tab_restore_service_impl.cc. The two files reuse IDs for different actions.
class _SessionCommand(IntEnum):
    SET_TAB_WINDOW = 0
    SET_TAB_INDEX = 2
    PRUNE_BACK = 5
    UPDATE_NAVIGATION = 6
    SELECT_NAVIGATION = 7
    SELECT_TAB = 8
    PRUNE_FRONT = 11
    SET_PINNED = 12
    CLOSE_TAB = 16
    CLOSE_WINDOW = 17
    LAST_ACTIVE = 21
    PRUNE = 24


class _TabsCommand(IntEnum):
    UPDATE_NAVIGATION = 1
    RESTORE_ENTRY = 2
    CLOSE_WINDOW_LEGACY = 3
    CLOSE_TAB = 4
    SET_PINNED = 5
    CLOSE_WINDOW = 9


class _Pickle:
    """Read the fields used here from a Chromium base::Pickle."""

    def __init__(self, data: bytes):
        (size,) = struct.unpack_from("<I", data)
        if size != len(data) - 4:
            raise ValueError("invalid pickle size")
        self.data = data
        self.offset = 4

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, size: int) -> bytes:
        aligned = (size + 3) & ~3
        if size < 0 or aligned > self.remaining:
            raise ValueError("invalid pickle field size")
        start = self.offset
        self.offset += aligned
        return self.data[start : start + size]

    def int32(self) -> int:
        (value,) = struct.unpack("<i", self.take(4))
        return value

    def int64(self) -> int:
        (value,) = struct.unpack("<q", self.take(8))
        return value

    def string(self) -> bytes:
        return self.take(self.int32())

    def string16(self) -> bytes:
        return self.take(2 * self.int32())


def _windows_time(microseconds: int) -> datetime | None:
    if microseconds == 0:
        return None
    return _WINDOWS_EPOCH + timedelta(microseconds=microseconds)


def _read_navigation_time(pickle: _Pickle) -> datetime | None:
    # Older serialized entries can end after any of these optional fields.
    for read in (
        pickle.int32,  # Type mask
        pickle.string,  # Referrer URL
        pickle.int32,  # Obsolete referrer policy
        pickle.string,  # Original request URL
        pickle.int32,  # User-agent override flag
    ):
        if not pickle.remaining:
            return None
        read()
    return _windows_time(pickle.int64()) if pickle.remaining else None


def _read_navigation(
    payload: bytes, report: Callable[[str], None]
) -> tuple[int, Navigation]:
    pickle = _Pickle(payload)
    tab_id = pickle.int32()
    index = pickle.int32()
    if tab_id <= 0 or index < 0:
        raise ValueError("invalid navigation tab ID or index")
    url = pickle.string().decode("utf-8", errors="replace")
    title = pickle.string16().decode("utf-16-le", errors="replace")
    pickle.string()  # Encoded page state
    pickle.int32()  # Transition type
    timestamp = None
    try:
        timestamp = _read_navigation_time(pickle)
    except (ValueError, OverflowError) as error:
        report(f"invalid navigation timestamp fields ({error})")
    return tab_id, Navigation(index, url, title, timestamp)


def _id_and_time(payload: bytes) -> tuple[int, int]:
    # The native struct may pad the 32-bit ID before the 64-bit time.
    return struct.unpack("<iq" if len(payload) == 12 else "<i4xq", payload)


def _position(index: int) -> int | None:
    return index if index >= 0 else None


def _prune_navigations(tab: BrowserTab, start: int, count: int) -> None:
    end = start + count
    retained: dict[int, Navigation] = {}
    for index, navigation in tab.navigations.items():
        if index < start:
            retained[index] = navigation
        elif index >= end:
            navigation.index = index - count
            retained[navigation.index] = navigation
    tab.navigations = retained

    selected_index = tab.selected_navigation_index
    if selected_index is not None:
        if selected_index >= end:
            tab.selected_navigation_index = selected_index - count
        elif selected_index >= start:
            tab.selected_navigation_index = _position(start - 1)


def _commands(
    stream: BinaryIO, on_error: Callable[[str], None]
) -> Iterator[tuple[int, int, bytes]]:
    offset = 8
    while size_bytes := stream.read(2):
        if len(size_bytes) != 2:
            on_error(f"truncated SNSS command size at byte {offset}")
            return
        (size,) = struct.unpack("<H", size_bytes)
        if size == 0:
            on_error(f"invalid empty SNSS command at byte {offset}")
        else:
            data = stream.read(size)
            if len(data) != size:
                on_error(f"truncated SNSS command at byte {offset}")
                return
            yield offset, data[0], data[1:]
        offset += 2 + size


def _iter_session_restore(
    commands: Iterator[tuple[int, int, bytes]], on_error: Callable[[str], None]
) -> Iterator[BrowserTab]:
    tabs: dict[int, BrowserTab] = {}
    window_tabs: dict[int, set[int]] = defaultdict(set)
    selected_tabs: dict[int, int | None] = {}

    def get_tab(tab_id: int) -> BrowserTab:
        if tab_id <= 0:
            raise ValueError("invalid tab ID")
        if tab_id not in tabs:
            tabs[tab_id] = BrowserTab(tab_id=tab_id, state="open")
        return tabs[tab_id]

    def tab_selected(tab: BrowserTab) -> bool | None:
        if not isinstance(tab.window_id, int) or tab.tab_index is None:
            return None
        selected = selected_tabs.get(tab.window_id)
        return tab.tab_index == selected if selected is not None else None

    for offset, command, payload in commands:

        def report(message: str) -> None:
            on_error(f"SNSS command {command} at byte {offset}: {message}")

        try:
            match command:
                case _SessionCommand.SET_TAB_WINDOW:
                    window_id, tab_id = struct.unpack("<ii", payload)
                    if window_id <= 0:
                        raise ValueError("invalid window ID")
                    tab = get_tab(tab_id)
                    if isinstance(tab.window_id, int):
                        window_tabs[tab.window_id].discard(tab_id)
                    tab.window_id = window_id
                    if tab.state == "open":
                        window_tabs[window_id].add(tab_id)
                case _SessionCommand.SET_TAB_INDEX:
                    tab_id, index = struct.unpack("<ii", payload)
                    get_tab(tab_id).tab_index = _position(index)
                case _SessionCommand.UPDATE_NAVIGATION:
                    tab_id, navigation = _read_navigation(payload, report)
                    get_tab(tab_id).navigations[navigation.index] = navigation
                case _SessionCommand.SELECT_NAVIGATION:
                    tab_id, index = struct.unpack("<ii", payload)
                    get_tab(tab_id).selected_navigation_index = _position(index)
                case _SessionCommand.SELECT_TAB:
                    window_id, index = struct.unpack("<ii", payload)
                    if window_id <= 0:
                        raise ValueError("invalid window ID")
                    selected_tabs[window_id] = _position(index)
                case _SessionCommand.SET_PINNED:
                    tab_id, pinned = struct.unpack(
                        "<iB" if len(payload) == 5 else "<iB3x", payload
                    )
                    if pinned not in (0, 1):
                        raise ValueError("invalid pinned flag")
                    get_tab(tab_id).pinned = bool(pinned)
                case _SessionCommand.CLOSE_TAB | _SessionCommand.CLOSE_WINDOW:
                    entry_id, close_time = _id_and_time(payload)
                    closed_at = _windows_time(close_time)
                    if command == _SessionCommand.CLOSE_TAB:
                        tab = get_tab(entry_id)
                        if isinstance(tab.window_id, int):
                            window_tabs[tab.window_id].discard(entry_id)
                        closed_tabs = [tab]
                    else:
                        if entry_id <= 0:
                            raise ValueError("invalid window ID")
                        closed_tabs = [
                            tabs[tab_id] for tab_id in window_tabs.pop(entry_id, ())
                        ]
                    for tab in closed_tabs:
                        if tab.state == "open":
                            tab.selected = tab_selected(tab)
                            tab.state = "closed"
                        if closed_at is not None:
                            tab.closed_at = closed_at
                case _SessionCommand.LAST_ACTIVE:
                    tab_id, active_time = _id_and_time(payload)
                    # Older Chromium persisted monotonic TimeTicks under the
                    # same command ID. Only wall-clock values establish a date.
                    if active_time >= _UNIX_EPOCH_MICROSECONDS:
                        get_tab(tab_id).last_accessed = _windows_time(active_time)
                case _SessionCommand.PRUNE_BACK:
                    tab_id, index = struct.unpack("<ii", payload)
                    if index < 0:
                        raise ValueError("invalid navigation prune index")
                    tab = get_tab(tab_id)
                    tab.navigations = {
                        key: nav for key, nav in tab.navigations.items() if key < index
                    }
                case _SessionCommand.PRUNE_FRONT | _SessionCommand.PRUNE:
                    if command == _SessionCommand.PRUNE_FRONT:
                        tab_id, count = struct.unpack("<ii", payload)
                        index = 0
                    else:
                        tab_id, index, count = struct.unpack("<iii", payload)
                    if index < 0 or count <= 0:
                        raise ValueError("invalid navigation prune range")
                    _prune_navigations(get_tab(tab_id), index, count)
        except (ValueError, OverflowError, struct.error) as error:
            report(str(error))

    # Chromium restores windows in creation order (ascending IDs), and then
    # sorts each window's tabs by their saved visual index.
    for tab in sorted(tabs.values(), key=_session_tab_order):
        if tab.state == "open":
            tab.selected = tab_selected(tab)
        tab.navigations = dict(sorted(tab.navigations.items()))
        yield tab


def _session_tab_order(tab: BrowserTab) -> tuple[bool, int, bool, int, int]:
    window_id = tab.window_id if isinstance(tab.window_id, int) else 0
    return (
        tab.window_id is None,
        window_id,
        tab.tab_index is None,
        tab.tab_index or 0,
        tab.tab_id or 0,
    )


@dataclass
class _ClosedWindow:
    id: int
    selected_tab: int | None
    count: int
    closed_at: datetime | None
    next_tab: int = 0


def _read_closed_window(command: int, payload: bytes) -> _ClosedWindow:
    if command == _TabsCommand.CLOSE_WINDOW:
        pickle = _Pickle(payload)
        window_id = pickle.int32()
        selected_tab = pickle.int32()
        count = pickle.int32()
        close_time = pickle.int64()
        pickle.take(20)  # Window bounds and show state
        pickle.string()  # Workspace
    elif len(payload) == 12:
        window_id, selected_tab, count = struct.unpack("<iii", payload)
        close_time = 0
    else:
        fmt = "<iiiq" if len(payload) == 20 else "<iii4xq"
        window_id, selected_tab, count, close_time = struct.unpack(fmt, payload)

    if window_id <= 0 or count <= 0:
        raise ValueError("invalid closed window ID or tab count")
    return _ClosedWindow(
        window_id, _position(selected_tab), count, _windows_time(close_time)
    )


def _iter_tab_restore(
    commands: Iterator[tuple[int, int, bytes]], on_error: Callable[[str], None]
) -> Iterator[BrowserTab]:
    tabs: list[BrowserTab] = []
    entries: dict[int, list[BrowserTab]] = {}
    window: _ClosedWindow | None = None
    current: BrowserTab | None = None
    next_navigation = 0

    for offset, command, payload in commands:

        def report(message: str) -> None:
            on_error(f"SNSS command {command} at byte {offset}: {message}")

        try:
            match command:
                case _TabsCommand.CLOSE_WINDOW | _TabsCommand.CLOSE_WINDOW_LEGACY:
                    window = None
                    current = None
                    window = _read_closed_window(command, payload)
                    entries[window.id] = []
                case _TabsCommand.CLOSE_TAB:
                    current = None
                    next_navigation = 0
                    tab_index = None
                    parent_window = window
                    if parent_window is not None:
                        tab_index = parent_window.next_tab
                        parent_window.next_tab += 1
                        if parent_window.next_tab == parent_window.count:
                            window = None
                    if len(payload) == 8:
                        tab_id, index = struct.unpack("<ii", payload)
                        close_time = 0
                    else:
                        tab_id, index, close_time = struct.unpack("<iiq", payload)
                    if tab_id <= 0:
                        raise ValueError("invalid tab ID")
                    current = BrowserTab(
                        tab_id=tab_id,
                        state="closed",
                        pinned=False,
                        selected_navigation_index=_position(index),
                        closed_at=_windows_time(close_time),
                    )
                    tabs.append(current)
                    entries[tab_id] = [current]
                    if parent_window is not None:
                        current.window_id = parent_window.id
                        current.tab_index = tab_index
                        if parent_window.selected_tab is not None:
                            current.selected = tab_index == parent_window.selected_tab
                        if current.closed_at is None:
                            current.closed_at = parent_window.closed_at
                        entries[parent_window.id].append(current)
                case _TabsCommand.UPDATE_NAVIGATION:
                    position = next_navigation
                    next_navigation += 1
                    tab_id, navigation = _read_navigation(payload, report)
                    if current is None or current.tab_id != tab_id:
                        report("navigation without a matching tab entry")
                        current = BrowserTab(tab_id=tab_id, state="closed")
                        tabs.append(current)
                        entries[tab_id] = [current]
                        position = 0
                        next_navigation = 1
                    # Tab restore uses the position among the saved commands.
                    # The navigation pickle contains its original history index.
                    navigation.source_index = navigation.index
                    navigation.index = position
                    current.navigations[position] = navigation
                case _TabsCommand.SET_PINNED:
                    if current is None:
                        raise ValueError("pinned state without a tab entry")
                    current.pinned = True
                case _TabsCommand.RESTORE_ENTRY:
                    (entry_id,) = struct.unpack("<i", payload)
                    for tab in entries.pop(entry_id, ()):
                        tab.state = "restored"
                    current = None
                    window = None
        except (ValueError, OverflowError, struct.error) as error:
            report(str(error))

    yield from tabs


def iter_chromium_tabs(
    stream: BinaryIO, source_name: str, on_error: Callable[[str], None]
) -> Iterator[BrowserTab]:
    """Read tabs and navigations from a cleartext SNSS file."""
    header = stream.read(8)
    if len(header) != 8 or header[:4] != b"SNSS":
        on_error("invalid SNSS header")
        return
    (version,) = struct.unpack_from("<I", header, 4)
    if version not in (1, 3):
        on_error(f"unsupported SNSS version {version}")
        return

    name = basename(source_name).casefold()
    commands = _commands(stream, on_error)
    if name in {"current tabs", "last tabs"} or name.startswith("tabs_"):
        yield from _iter_tab_restore(commands, on_error)
    else:
        yield from _iter_session_restore(commands, on_error)
