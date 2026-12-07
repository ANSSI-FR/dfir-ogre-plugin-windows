"""Registry and installation observations that complement SYSTEM mass storage."""

import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import PureWindowsPath
from typing import Iterator
from uuid import UUID
from zoneinfo import ZoneInfo

from dfir_ogre_common import (
    BatchEntry,
    OgreBatchedPlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    Registry,
    RunReport,
)

from ..common import unambiguous_utc, value
from ..setupapi import iter_device_installs
from ..system_timezone import effective_source_timezone
from ..windows_store import (
    source_capture_key,
    source_volume_snapshot,
    store_entry_basename,
)
from .mass_storage import iter_mounted_devices, iter_usb_storage, usbstor_instance_id


_MOUNT_POINTS = r"\HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
_READYBOOST = r"\HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt"
_USBSTOR_INTERFACE = re.compile(
    r"USBSTOR#([^\\]+?)#([^#\\]+)#\{[0-9a-f-]{36}\}", re.IGNORECASE
)
_READYBOOST_PREFIX = "_??_"
_SETUPAPI_FILE = re.compile(r"setupapi\.dev(?:\..+)?\.log")
_DIRECT_USBSTOR = re.compile(r"usbstor\\([^\\]+)\\([^\\]+)")
_WRAPPED_USBSTOR_PREFIXES = (
    "swd\\wpdbusenum\\",
    "storage\\volume\\",
    "wpdbusenumroot\\umb\\",
)


@dataclass
class SystemEvidence:
    volume_devices: dict[str, set[str]] = field(default_factory=dict)
    usb_storage: dict[str, set[str]] = field(default_factory=dict)
    source: str | None = None


class RegMassStorageEvidence(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "RegMassStorageEvidence",
            "Collect MassStorage evidence from MountPoints2, ReadyBoost and SetupAPI",
            accepts_recovered_registry=True,
            accepts_source_timezone=True,
            accepts_system_hive=True,
        )

    def parse(self, input_files: list[BatchEntry], plugin_file: str) -> RunReport:
        config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        for path, source, supporting in _group_by_system(input_files):
            system = SystemEvidence()
            if path is not None:
                system = read_system_evidence(
                    path,
                    source,
                    report,
                    needs_volumes=any(name in _PROFILE_HIVES for name, _ in supporting),
                    needs_usb=any(
                        _SETUPAPI_FILE.fullmatch(name) for name, _ in supporting
                    ),
                )

            for name, entry in supporting:
                try:
                    if name == "software":
                        data_type = "mass_storage_readyboost"
                        records = readyboost_records(entry.file)
                    elif name in _PROFILE_HIVES:
                        data_type = "mass_storage_mount_point"
                        records = mount_point_records(entry, system)
                    elif _SETUPAPI_FILE.fullmatch(name):
                        data_type = "mass_storage_setupapi"
                        tz = effective_source_timezone(
                            entry.metadata,
                            entry.run_config,
                            report,
                            legacy_parameter="setupapi_timezone",
                        )
                        records = setupapi_records(entry.file, system, tz)
                    else:
                        continue
                    with Output(
                        entry.run_config, config, entry.metadata, data_type
                    ) as output:
                        try:
                            for record in records:
                                output.write(record)
                        finally:
                            report.add_output_report(output.get_report())
                except Exception as e:
                    report.add_error(
                        f"{entry.metadata.original_filename or entry.file}: {e}"
                    )
        return report


_SYSTEM_SUFFIX = ("windows", "system32", "config", "system")
_LOOSE_PROFILE_DIRS = {"users", "documents and settings"}
_PROFILE_HIVES = {"ntuser.dat", "ntuser.man"}


@dataclass(frozen=True)
class _DirectSource:
    snapshot: str
    volume: str
    drive: str
    installation: tuple[str, ...] | None

    def matches(self, other: "_DirectSource", *, profile: bool) -> bool:
        if self.installation is not None or other.installation is not None:
            return self.installation == other.installation
        if profile:
            # Profile and SYSTEM volumes can differ within one proven capture.
            return bool(self.snapshot or (self.drive and self.drive == other.drive))
        if self.volume and other.volume and self.volume != other.volume:
            return False
        if self.drive and other.drive and self.drive != other.drive:
            return False
        try:
            shadow = UUID(self.snapshot).int != 0 if self.snapshot else False
        except ValueError:
            return False
        return bool(
            (self.volume and other.volume) or (self.drive and other.drive) or shadow
        )


def _direct_source(entry: BatchEntry, name: str) -> _DirectSource | None:
    metadata = entry.metadata
    try:
        volume, snapshot = source_volume_snapshot(entry)
    except ValueError:
        return None

    original = metadata.original_filename
    drive = PureWindowsPath(original or "").drive.casefold()
    if drive.startswith("\\"):
        return None
    installation = None
    if not (original or metadata.archive or volume or snapshot):
        parts = PureWindowsPath(metadata.archive_filename or entry.file).parts
        if name == "system":
            installation = parts[:-4]
        elif len(parts) >= 3:
            root, parent = (part.casefold() for part in parts[-3:-1])
            if name in _PROFILE_HIVES:
                if root in _LOOSE_PROFILE_DIRS:
                    installation = parts[:-3]
            elif (root, parent) == ("windows", "inf"):
                installation = parts[:-3]
    return _DirectSource(snapshot, volume, drive, installation)


def _canonical_system(entry: BatchEntry) -> bool:
    metadata = entry.metadata
    source = metadata.original_filename or metadata.archive_filename or entry.file
    path = PureWindowsPath(source)
    parts = tuple(part.casefold() for part in path.parts)
    if metadata.original_filename:
        return bool(path.root) and parts[1:] == _SYSTEM_SUFFIX
    return parts[-4:] == _SYSTEM_SUFFIX


def _index_direct_hives(entries: list[BatchEntry]):
    direct_hives = defaultdict(list)
    for entry in entries:
        if (
            _canonical_system(entry)
            and (source := _direct_source(entry, "system")) is not None
        ):
            direct_hives[source_capture_key(entry), source.snapshot].append(
                (source, entry)
            )
    return direct_hives


def _group_by_system(entries: list[BatchEntry]):
    supporting = []
    system_entries = []
    for entry in entries:
        name = store_entry_basename(entry)
        if name == "system":
            system_entries.append(entry)
        else:
            supporting.append((name, entry))

    direct_hives = None
    sources = {}
    groups = defaultdict(list)
    for name, entry in supporting:
        path = source_name = None
        profile = name in _PROFILE_HIVES
        if profile or _SETUPAPI_FILE.fullmatch(name):
            if entry.system_hive_prepared:
                path, source_name = entry.system_hive, entry.system_hive_source
            elif (source := _direct_source(entry, name)) is not None:
                if direct_hives is None:
                    direct_hives = _index_direct_hives(system_entries)
                candidates = [
                    hive
                    for donor, hive in direct_hives.get(
                        (source_capture_key(entry), source.snapshot), ()
                    )
                    if source.matches(donor, profile=profile)
                ]
                if len(candidates) == 1:
                    hive = candidates[0]
                    path = hive.file
                    source_name = (
                        hive.metadata.original_filename
                        or hive.metadata.archive_filename
                    )
        groups[path].append((name, entry))
        if source_name is not None:
            sources.setdefault(path, source_name)
    return ((path, sources.get(path), group) for path, group in groups.items())


def read_system_evidence(
    path: str,
    source: str | None,
    report: RunReport,
    *,
    needs_volumes: bool,
    needs_usb: bool,
) -> SystemEvidence:
    evidence = SystemEvidence(source=source)
    try:
        system = Registry.load(path, r"\HKLM\SYSTEM")
        if needs_volumes:
            for key in system.glob_keys(r"\HKLM\SYSTEM\MountedDevices"):
                for device in iter_mounted_devices(key, report):
                    device_id = usbstor_instance_id(device.class_id, device.instance_id)
                    if device.volume_guid and device_id:
                        evidence.volume_devices.setdefault(
                            device.volume_guid.lower(), set()
                        ).add(device_id)

        if needs_usb:
            for key, instances in iter_usb_storage(system):
                for instance in instances:
                    device_id = f"USB\\{key.name}\\{instance.name}".casefold()
                    evidence.usb_storage.setdefault(device_id, set()).add(instance.path)
    except Exception as e:
        report.add_error(f"{source or path}: {e}")
    return evidence


def mount_point_records(
    entry: BatchEntry, evidence: SystemEvidence
) -> Iterator[Record]:
    reg = Registry.load(entry.file, r"\HKCU")
    metadata = entry.metadata
    original = metadata.original_filename
    if original is None and metadata.archive is None:
        original = metadata.archive_filename
    profile = str(PureWindowsPath(original).parent) if original else None
    if profile == ".":
        profile = None
    for base in reg.glob_keys(_MOUNT_POINTS):
        for key in base.sub_keys():
            try:
                guid = "{" + str(UUID(key.name)) + "}"
            except ValueError:
                continue

            candidates = evidence.volume_devices.get(guid, set())
            shell = key.sub_key("shell")
            autoplay = shell.sub_key("AutoPlay") if shell else None
            autorun = shell.sub_key("AutoRun") if shell else None
            drop_target = autoplay.sub_key("DropTarget") if autoplay else None
            command = autorun.sub_key("command") if autorun else None
            fields = {
                "volume_guid": guid,
                "profile_path": profile,
                "registry_path": key.path,
                "last_modified": key.mtime,
                "autoplay_clsid": drop_target.value_data("CLSID")
                if drop_target
                else None,
                "autorun_command": command.value_data("(default)") if command else None,
                "device_instance_id": next(iter(candidates))
                if len(candidates) == 1
                else None,
                "mounted_devices_system_hive": evidence.source
                if len(candidates) == 1
                else None,
                "volume_link_ambiguous": len(candidates) > 1,
            }
            yield build_record(fields)


def readyboost_records(path: str) -> Iterator[Record]:
    reg = Registry.load(path, r"\HKLM\SOFTWARE")
    for base in reg.glob_keys(_READYBOOST):
        for key in base.sub_keys():
            if not key.name.startswith(_READYBOOST_PREFIX):
                continue
            match = _USBSTOR_INTERFACE.match(key.name, len(_READYBOOST_PREFIX))
            if match is None:
                continue
            label, _, serial = key.name[match.end() :].rpartition("_")
            serial_number = (
                int(serial) if re.fullmatch(r"[0-9]{1,10}", serial) else None
            )
            if serial_number is not None and serial_number > 0xFFFFFFFF:
                serial_number = None
            attributes = key.value_data("Attributes")
            fields = {
                "device_instance_id": usbstor_instance_id(match[1], match[2]),
                "registry_path": key.path,
                "last_modified": key.mtime,
                "volume_label": label or None,
                "volume_serial": serial_number,
                "physical_device_size_mb": key.value_data("PhysicalDeviceSizeMB"),
                "attributes": list(struct.unpack_from("<III", attributes))
                if isinstance(attributes, bytes) and len(attributes) >= 12
                else None,
            }
            yield build_record(fields)


def setupapi_records(
    path: str, evidence: SystemEvidence, tz: ZoneInfo | None
) -> Iterator[Record]:
    for section in iter_device_installs(path):
        raw_id = section.device_instance_id
        normalized = raw_id.casefold()
        registry_paths = evidence.usb_storage.get(normalized)
        if _DIRECT_USBSTOR.fullmatch(normalized) or registry_paths:
            device_id = normalized
        else:
            wrapped = (
                _USBSTOR_INTERFACE.search(raw_id)
                if normalized.startswith(_WRAPPED_USBSTOR_PREFIXES)
                else None
            )
            if wrapped is None:
                continue
            device_id = usbstor_instance_id(wrapped[1], wrapped[2])

        fields = {
            "device_instance_id": device_id,
            "setupapi_instance_id": raw_id,
            "usb_registry_paths": sorted(registry_paths) if registry_paths else None,
            "usb_system_hive": evidence.source if registry_paths else None,
            "reason": section.reason,
            "source_line": section.source_line,
            "section_start_local": section.start.isoformat() if section.start else None,
            "section_end_local": section.end.isoformat() if section.end else None,
            "section_start_utc": unambiguous_utc(section.start, tz),
            "section_end_utc": unambiguous_utc(section.end, tz),
            "setupapi_timezone": tz.key if tz else None,
            "exit_status": section.exit_status,
            "section_complete": section.exit_status is not None,
        }
        yield build_record(fields)


def build_record(fields: dict) -> Record:
    record = Record()
    for name, data in fields.items():
        if data is not None:
            record.add(name, value(data))
    return record
