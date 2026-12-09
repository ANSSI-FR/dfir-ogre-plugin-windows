import logging
from collections.abc import Iterator
from datetime import timezone, tzinfo
from pathlib import PureWindowsPath
from typing import List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dfir_ogre_common import BatchEntry, Metadata, Registry, RunConfiguration, RunReport

from dfir_ogre_plugin_windows.common import win_tz_to_iana

from .windows_store import (
    source_capture_key,
    source_volume_snapshot,
    store_entry_basename,
)


logger = logging.getLogger(__name__)

_OVERRIDE = "source_timezone_override"


def read_source_timezone(hive_path: str) -> str | None:
    """Read the IANA timezone name from a Windows SYSTEM hive."""
    registry = Registry.load(hive_path, "\\HKLM\\SYSTEM")
    zone = get_system_timezone(registry)
    return zone.key if zone is not None else None


def effective_source_timezone(
    metadata: Metadata,
    run_config: RunConfiguration,
    report: RunReport,
    *,
    legacy_parameter: str | None = None,
) -> ZoneInfo | None:
    params = run_config.params
    parameter = None
    if _OVERRIDE in params:
        parameter = _OVERRIDE
    elif legacy_parameter and params.get(legacy_parameter):
        parameter = legacy_parameter

    name = params[parameter] if parameter else metadata.source_timezone
    if name is None and parameter is None:
        return None
    try:
        if name is not None:
            return ZoneInfo(name)
    except (ValueError, ZoneInfoNotFoundError):
        pass
    report.add_error(f"Invalid {parameter or 'source_timezone'}: {name!r}")
    return None


def needs_legacy_source_timezone(
    metadata: Metadata, run_config: RunConfiguration
) -> bool:
    params = run_config.params
    return (
        params.get("source_timezone_prepared") != "true"
        and _OVERRIDE not in params
        and metadata.source_timezone is None
    )


def batch_entry_timezones(
    entries: List[BatchEntry],
    system_entries: List[BatchEntry],
    snapshot: str | None,
    report: RunReport,
) -> Iterator[tuple[BatchEntry, tzinfo | None]]:
    """Use a batch's SYSTEM hives only for legacy direct calls."""
    fallback = {}
    for entry in entries:
        zone: tzinfo | None = effective_source_timezone(
            entry.metadata, entry.run_config, report
        )
        if zone is None and needs_legacy_source_timezone(
            entry.metadata, entry.run_config
        ):
            capture = _legacy_capture(entry)
            if capture not in fallback:
                matching = []
                if capture is not None:
                    collection, volume, drive = capture
                    for system in system_entries:
                        donor = _legacy_capture(system)
                        if donor is None:
                            continue
                        other_collection, other_volume, other_drive = donor
                        if (
                            collection == other_collection
                            and (
                                not (volume and other_volume) or volume == other_volume
                            )
                            and (not (drive and other_drive) or drive == other_drive)
                        ):
                            matching.append(system)
                fallback[capture] = resolve_system_timezone_or_utc(
                    matching, snapshot, report
                )
            zone = fallback[capture]
        yield entry, zone


def _legacy_capture(
    entry: BatchEntry,
) -> tuple[tuple[str | None, ...], str, str] | None:
    try:
        volume, _ = source_volume_snapshot(entry)
    except ValueError:
        return None
    drive = PureWindowsPath(entry.metadata.original_filename or "").drive.casefold()
    return source_capture_key(entry), volume, drive


def entry_snapshot(entry: BatchEntry) -> Optional[str]:
    try:
        _, snapshot = source_volume_snapshot(entry)
    except ValueError:
        return None
    return snapshot or None


def entry_source_basename(entry: BatchEntry) -> str:
    return store_entry_basename(entry)


def is_system_hive(entry: BatchEntry) -> bool:
    filename = entry_source_basename(entry)
    if filename.endswith(
        (".lnk", ".automaticdestinations-ms", ".customdestinations-ms")
    ):
        return False
    return (
        filename == "system"
        or filename.startswith("system.")
        or filename.startswith("system_")
    )


def resolve_system_timezone(
    system_entries: List[BatchEntry],
    snapshot: Optional[str],
    report: RunReport,
) -> Optional[ZoneInfo]:
    if not system_entries:
        report.add_error(f"No SYSTEM hive found for VSS snapshot {snapshot!r}")
        return None
    if len(system_entries) != 1:
        report.add_error(f"Multiple SYSTEM hives match VSS snapshot {snapshot!r}")
        return None

    entry = system_entries[0]
    try:
        registry = Registry.load(entry.file, "\\HKLM\\SYSTEM")
    except Exception as e:
        report.add_error(f"Unable to load SYSTEM hive {entry.file!r}: {e}")
        return None
    timezone_info = get_system_timezone(registry)
    if timezone_info is None:
        report.add_error(
            f"Unable to resolve Windows timezone from SYSTEM hive {entry.file!r}"
        )
    return timezone_info


def resolve_system_timezone_or_utc(
    system_entries: List[BatchEntry],
    snapshot: Optional[str],
    report: RunReport,
) -> tzinfo:
    timezone_info = resolve_system_timezone(system_entries, snapshot, report)
    if timezone_info is not None:
        return timezone_info

    logger.warning(
        "Unable to resolve source timezone for VSS snapshot %r; "
        "interpreting local timestamps as UTC",
        snapshot,
    )
    return timezone.utc


def get_system_timezone(registry: Registry) -> Optional[ZoneInfo]:
    current = registry_value_data(registry, "\\HKLM\\SYSTEM\\Select", "Current")
    try:
        control_set = f"ControlSet{int(current):03d}"
    except (TypeError, ValueError):
        control_set = "ControlSet001"

    return windows_timezone_to_iana(windows_timezone_name(registry, control_set))


def windows_timezone_name(registry: Registry, control_set: str) -> str | None:
    timezone_path = f"\\HKLM\\SYSTEM\\{control_set}\\Control\\TimeZoneInformation"
    windows_name = registry_value_data(registry, timezone_path, "TimeZoneKeyName")
    if not windows_name:
        windows_name = registry_value_data(registry, timezone_path, "StandardName")
    return windows_name.rstrip("\x00") if isinstance(windows_name, str) else None


def windows_timezone_to_iana(windows_name: str | None) -> ZoneInfo | None:
    if windows_name is None:
        return None
    iana_name = win_tz_to_iana.get(windows_name)
    if iana_name is None:
        return None

    try:
        return ZoneInfo(iana_name)
    except ZoneInfoNotFoundError:
        return None


def registry_value_data(registry: Registry, path: str, name: str):
    keys, errors = registry.glob_keys(path)
    for error in errors:
        logger.warning("%s", error)
    if not keys:
        return None
    registry_value = keys[-1].value(name)
    if registry_value is None:
        return None
    return registry_value.data()
