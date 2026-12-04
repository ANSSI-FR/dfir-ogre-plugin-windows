"""Associate companion files within one collected Windows store."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from dfir_ogre_common import BatchEntry

_LIVE_SNAPSHOT = "00000000-0000-0000-0000-000000000000"
_ORC_SAMPLE = re.compile(
    r"(?P<volume>[0-9a-f]+)_[0-9a-f]+_[0-9a-f]+_[0-9]+_(?P<name>.+)_"
    r"\{(?P<snapshot>[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\}\.data",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class StoreKey:
    collection: tuple[str | None, ...]
    source_parent: str
    member_parent: Path
    volume: str | None
    snapshot: str | None
    member_snapshot: str | None


def _member(entry: BatchEntry) -> PureWindowsPath:
    return PureWindowsPath(entry.metadata.archive_filename or entry.file)


def store_entry_basename(entry: BatchEntry) -> str:
    if source := entry.metadata.original_filename:
        return PureWindowsPath(source).name.casefold()
    name = _member(entry).name
    if match := _ORC_SAMPLE.fullmatch(name):
        name = match["name"]
    return name.casefold()


def _snapshot(value: str | None) -> str | None:
    normalized = (value or "").strip("{}").casefold()
    return normalized if normalized and normalized != _LIVE_SNAPSHOT else None


def group_windows_stores(
    entries: Iterable[BatchEntry],
) -> dict[StoreKey, list[BatchEntry]]:
    groups: dict[StoreKey, list[BatchEntry]] = {}
    for entry in entries:
        metadata = entry.metadata
        member = _member(entry)
        source = (
            PureWindowsPath(metadata.original_filename)
            if metadata.original_filename
            else member
        )
        match = _ORC_SAMPLE.fullmatch(member.name)
        snapshot = _snapshot(metadata.vss)
        member_snapshot = _snapshot(match["snapshot"]) if match else None
        source_directory = (entry.run_config.params or {}).get("ese_source_directory")
        key = StoreKey(
            collection=(
                metadata.computer,
                metadata.orc_id,
                metadata.folder,
                metadata.archive,
                metadata.subarchive,
            ),
            source_parent=str(source.parent).casefold(),
            member_parent=Path(source_directory) if source_directory else Path(entry.file).parent,
            volume=match["volume"].casefold() if match else None,
            snapshot=snapshot or member_snapshot,
            member_snapshot=member_snapshot or snapshot,
        )
        groups.setdefault(key, []).append(entry)
    return groups
