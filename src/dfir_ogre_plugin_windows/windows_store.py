"""Associate companion files within one collected Windows store."""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from dfir_ogre_common import BatchEntry, Metadata, RunReport, resolve_getthis_sample


@dataclass(frozen=True)
class StoreKey:
    collection: tuple[str | None, ...]
    source_parent: str
    member_parent: Path
    volume: str
    snapshot: str


def _member(entry: BatchEntry) -> PureWindowsPath:
    return PureWindowsPath(entry.metadata.archive_filename or entry.file)


def store_entry_basename(entry: BatchEntry) -> str:
    return source_basename(entry.file, entry.metadata)


def source_basename(path: str, metadata: Metadata) -> str:
    if metadata.original_filename:
        return PureWindowsPath(metadata.original_filename).name.casefold()
    name = PureWindowsPath(metadata.archive_filename or path).name
    encoded_name, _, _ = resolve_getthis_sample(name, None, None)
    return (encoded_name or name).casefold()


def source_capture_key(entry: BatchEntry) -> tuple[str | None, ...]:
    metadata = entry.metadata
    index = entry.capture_id
    if (
        not index
        and not metadata.archive
        and metadata.original_filename
        and metadata.archive_filename
    ):
        # Direct callers may supply indexed member paths without an index ID.
        index = str(_member(entry).parent)
    return metadata.computer, metadata.orc_id, metadata.folder, metadata.archive, index


def source_volume_snapshot(entry: BatchEntry) -> tuple[str, str]:
    _, volume, snapshot = resolve_getthis_sample(
        _member(entry).name, entry.volume_id, entry.metadata.vss
    )
    return volume, snapshot


def group_windows_stores(
    entries: Iterable[BatchEntry], report: RunReport,
) -> Iterator[list[BatchEntry]]:
    groups: dict[StoreKey, list[BatchEntry]] = {}
    for entry in entries:
        metadata = entry.metadata
        member = _member(entry)
        source = (
            PureWindowsPath(metadata.original_filename)
            if metadata.original_filename
            else member
        )
        try:
            _, volume, snapshot = resolve_getthis_sample(
                member.name, entry.volume_id, metadata.vss
            )
        except ValueError as error:
            report.add_error(str(error))
            # UAL can still read this database without companion enrichment.
            yield [entry]
            continue
        key = StoreKey(
            collection=(
                metadata.computer,
                metadata.orc_id,
                metadata.folder,
                metadata.archive,
                metadata.subarchive,
            ),
            source_parent=str(source.parent).casefold(),
            member_parent=Path(entry.file).parent,
            volume=volume,
            snapshot=snapshot,
        )
        groups.setdefault(key, []).append(entry)
    yield from groups.values()
