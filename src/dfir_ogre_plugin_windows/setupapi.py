"""Installation sections from Windows SetupAPI logs."""

import codecs
import re
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from io import TextIOWrapper
from itertools import chain
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from dfir_ogre_common import (
    Metadata,
    OgrePlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    RunConfiguration,
    RunReport,
)

from .common import unambiguous_utc, value

_HEADER = re.compile(r"^>>>\s+\[(.+)\]$")
_DEVICE_OPERATION = re.compile(
    r"(?P<operation>(?P<action>Device Install|Device Uninstall)"
    r"(?: \((?P<reason>[^)]*)\))?) - (?P<target>.+)",
    re.IGNORECASE,
)
_TIMESTAMP = r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
_START = re.compile(
    rf"^>>>\s+(?:Section start\s+(?P<first>{_TIMESTAMP})|"
    rf"(?P<last>{_TIMESTAMP}):?\s+Section start)\.?$",
    re.IGNORECASE,
)
_END = re.compile(
    rf"^<<<\s+(?:Section end\s+(?P<first>{_TIMESTAMP})|"
    rf"\[(?P<last>{_TIMESTAMP}):?\s+Section end\])\.?$",
    re.IGNORECASE,
)
_EXIT = re.compile(r"^<<<\s+\[Exit status\s*([:(])\s*(.+)\]$", re.IGNORECASE)
_EXIT_CODE = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
_INSTANCE_ID = re.compile(r"[^\s\\/:]+\\[^\s\\/:]+\\[^\s\\/:]+")
_DRIVER_ENTRY = re.compile(r"^\s+(dvi|ndv):([ \t]+)(\S.*)$", re.IGNORECASE)
_BODY_INSTANCE = re.compile(
    r"\{(?:Plug and Play Service: Device Install for |Install(?:ing)? Device - )"
    r"(.+)\}(?: \d{2}:\d{2}:\d{2}(?:\.\d+)?)?",
    re.IGNORECASE,
)
_SELECTED_INF = re.compile(
    r"Selected driver installs from section \[.+\] in (['\"])(.+)\1\.?$",
    re.IGNORECASE,
)
_LEGACY_HEADER = re.compile(rf"^\[({_TIMESTAMP})\s+[0-9]+\.[0-9]+(?:\s+(.+?))?\]$")
_LEGACY_ENTRY = re.compile(
    r"(?:@\s+(?P<time>[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?)\s+)?"
    r"#[A-Z-][0-9]{3}\s+(?P<message>.+)",
    re.IGNORECASE,
)
_LEGACY_DEVICE = re.compile(
    r"(?:Doing (?:full|copy-only) install of|(?P<null>Installing NULL driver for)) "
    r'"(?P<device>[^"]+)"\.?',
    re.IGNORECASE,
)
_LEGACY_RESULT = re.compile(
    r'Device install of "(?P<device>[^"]+)" (?P<status>finished successfully\.?|failed\b.*)',
    re.IGNORECASE,
)


@dataclass
class DeviceInstall:
    device_instance_id: str
    reason: str | None
    source_line: int
    start: datetime | None = None
    end: datetime | None = None
    exit_status: str | None = None


def _section_time(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    timestamp, separator, fraction = raw.replace("/", "-").partition(".")
    if separator:
        timestamp += separator + fraction.ljust(6, "0")
    try:
        return datetime.fromisoformat(timestamp)
    except ValueError:
        return None


def _inf_file(text: str) -> str | None:
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.strip("\"'")
    if text.lower().endswith(".inf"):
        return text
    return None


def _record(fields: dict, tz: ZoneInfo | None) -> Record:
    record = Record()
    for name, data in fields.items():
        if data is not None:
            record.add(name, value(data))
    for key in ("start_time", "end_time"):
        if date := unambiguous_utc(_section_time(fields.get(f"{key}_raw")), tz):
            record.add(key, value(date))
    return record


@dataclass
class _Section:
    heading: str
    line_start: int
    start_time_raw: str | None = None
    end_time_raw: str | None = None
    exit_status: str | None = None
    driver: str | None = None
    selected_inf: str | None = None
    driver_node: str | None = None
    driver_inf_path: str | None = None
    _selection_indent: int = 0
    _device_ids: dict[str, str] = field(default_factory=dict)

    def read_driver_entry(self, line: str) -> None:
        entry = _DRIVER_ENTRY.fullmatch(line)
        if entry is None:
            self._selection_indent = 0
            return

        category, padding, message = entry.groups()
        indent = len(padding)
        is_device_installer = category.lower() == "dvi"
        if not is_device_installer or indent <= self._selection_indent:
            self._selection_indent = 0

        if is_device_installer and message.lower() in ("selected:", "selected driver:"):
            self._selection_indent = indent
            self.driver = self.selected_inf = None
        elif self._selection_indent:
            label, _, text = message.partition(" - ")
            label = label.rstrip().lower()
            if label == "description" and text:
                self.driver = text.removeprefix("[").removesuffix("]")
            elif label == "inffile" and (inf := _inf_file(text)):
                self.selected_inf = inf
        elif selected := _SELECTED_INF.fullmatch(message):
            self.selected_inf = _inf_file(selected[2])
        elif message.startswith("Driver INF Path: "):
            self.driver_inf_path = _inf_file(message.removeprefix("Driver INF Path: "))
        elif message.startswith("Driver Node Name: "):
            self.driver_node = message.removeprefix("Driver Node Name: ")
        elif len(self._device_ids) < 2 and (
            device := _BODY_INSTANCE.fullmatch(message)
        ):
            if _INSTANCE_ID.fullmatch(device[1]):
                self._device_ids.setdefault(device[1].casefold(), device[1])

    def record(self, tz: ZoneInfo | None) -> Record:
        device_operation = _DEVICE_OPERATION.fullmatch(self.heading)
        if device_operation:
            operation, target = (
                device_operation["operation"],
                device_operation["target"],
            )
        else:
            operation, _, target = self.heading.partition(" - ")

        target_inf = _inf_file(target)
        device_id = None
        if device_operation and target_inf is None and _INSTANCE_ID.fullmatch(target):
            device_id = target
        elif len(self._device_ids) == 1:
            device_id = next(iter(self._device_ids.values()))

        exit_code = _EXIT_CODE.search(self.exit_status or "")
        fields = {
            "operation": operation,
            "device_instance_id": device_id,
            "inf_file": target_inf or self.selected_inf or self.driver_inf_path,
            "driver": self.driver or self.driver_node,
            "start_time_raw": self.start_time_raw,
            "end_time_raw": self.end_time_raw,
            "exit_status": self.exit_status,
            "exit_code": exit_code[0] if exit_code else None,
            "section_complete": self.exit_status is not None,
            "line_start": self.line_start,
        }
        return _record(fields, tz)


@dataclass
class _LegacySection:
    start_time_raw: str
    heading: str | None
    line_start: int
    device_ids: dict[str, str] = field(default_factory=dict)
    inf_paths: dict[str, str] = field(default_factory=dict)
    exit_status: str | None = None
    end_time_raw: str | None = None
    class_install: bool = False
    null_driver: bool = False

    def read_entry(self, line: str) -> None:
        entry = _LEGACY_ENTRY.fullmatch(line.lstrip())
        if entry is None:
            return
        message = entry["message"]
        if result := _LEGACY_RESULT.fullmatch(message):
            if _INSTANCE_ID.fullmatch(result["device"]):
                self.remember_device(result["device"])
                self.exit_status = result["status"]
                self.end_time_raw = entry["time"]
        elif install := _LEGACY_DEVICE.fullmatch(message):
            if _INSTANCE_ID.fullmatch(install["device"]):
                self.remember_device(install["device"])
                self.null_driver |= install["null"] is not None
        elif selected := _SELECTED_INF.fullmatch(message):
            if len(self.inf_paths) < 2 and (inf := _inf_file(selected[2])):
                self.inf_paths.setdefault(inf.casefold(), inf)
        elif message.startswith("Installing device class:"):
            self.class_install = True
        elif (
            self.class_install and message == "Class install completed with no errors."
        ):
            self.exit_status = message
            self.end_time_raw = entry["time"]

    def remember_device(self, name: str) -> None:
        if len(self.device_ids) < 2:
            self.device_ids.setdefault(name.casefold(), name)

    def record(self, tz: ZoneInfo | None) -> Record:
        if self.device_ids:
            operation = "Device Install"
        elif self.class_install:
            operation = "Device Class Install"
        else:
            operation = "SetupAPI section"
        device_id = (
            next(iter(self.device_ids.values())) if len(self.device_ids) == 1 else None
        )
        inf_file = (
            next(iter(self.inf_paths.values())) if len(self.inf_paths) == 1 else None
        )
        unambiguous = len(self.device_ids) < 2 and not (
            self.class_install and self.device_ids
        )
        status = self.exit_status if unambiguous else None
        exit_code = _EXIT_CODE.search(status or "")
        return _record(
            {
                "operation": self.heading or operation,
                "device_instance_id": device_id if unambiguous else None,
                "inf_file": inf_file if unambiguous else None,
                "driver": "NULL"
                if self.null_driver and unambiguous and not inf_file
                else None,
                "start_time_raw": self.start_time_raw,
                "end_time_raw": self.end_time_raw if status else None,
                "exit_status": status,
                "exit_code": exit_code[0] if exit_code else None,
                "section_complete": status is not None,
                "line_start": self.line_start,
            },
            tz,
        )


@contextmanager
def _open_log(path: str) -> Iterator[TextIOWrapper]:
    with open(path, "rb") as stream:
        prefix = stream.read(3)
        stream.seek(0)
        encoding = "cp1252"
        if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            encoding = "utf-16"
        elif prefix.startswith(codecs.BOM_UTF8):
            encoding = "utf-8-sig"
        with TextIOWrapper(stream, encoding=encoding, errors="replace") as log:
            yield log


def _iter_sections(
    lines: Iterator[tuple[int, str]], *, read_driver_details: bool = True
) -> Iterator[_Section]:
    section = None
    for number, line in lines:
        line = line.rstrip()
        if header := _HEADER.fullmatch(line):
            if section is not None:
                yield section
            section = _Section(header[1], number)
        elif section is not None:
            if start := _START.fullmatch(line):
                section.start_time_raw = start["first"] or start["last"]
            elif end := _END.fullmatch(line):
                section.end_time_raw = end["first"] or end["last"]
            elif status := _EXIT.fullmatch(line):
                section.exit_status = (
                    status[2].removesuffix(")") if status[1] == "(" else status[2]
                )
                yield section
                section = None
            elif read_driver_details:
                section.read_driver_entry(line)
    if section is not None:
        yield section


def _iter_legacy_sections(lines: Iterator[tuple[int, str]]) -> Iterator[_LegacySection]:
    section = None
    for number, source in lines:
        line = source.rstrip()
        if header := _LEGACY_HEADER.fullmatch(line):
            if section is not None:
                yield section
            section = _LegacySection(header[1], header[2], number)
        elif section is not None:
            section.read_entry(line)
    if section is not None:
        yield section


def _iter_installation_records(
    log: TextIOWrapper, tz: ZoneInfo | None
) -> Iterator[Record]:
    lines = enumerate(log, 1)
    sections: Iterator[_Section | _LegacySection]
    for number, source in lines:
        header = source.rstrip()
        if _HEADER.fullmatch(header):
            sections = _iter_sections(chain(((number, source),), lines))
        elif _LEGACY_HEADER.fullmatch(header):
            sections = _iter_legacy_sections(chain(((number, source),), lines))
        else:
            continue
        for section in sections:
            yield section.record(tz)
        return


def iter_device_installs(path: str) -> Iterator[DeviceInstall]:
    with _open_log(path) as log:
        for section in _iter_sections(enumerate(log, 1), read_driver_details=False):
            install = _DEVICE_OPERATION.fullmatch(section.heading)
            if install and install["action"].lower() == "device install":
                yield DeviceInstall(
                    install["target"],
                    install["reason"],
                    section.line_start,
                    _section_time(section.start_time_raw),
                    _section_time(section.end_time_raw),
                    section.exit_status,
                )


class SetupApiLog(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "SetupApiLog", "Read Windows SetupAPI installation logs"
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        plugin_config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        tz = None
        tz_name = run_config.params.get("setupapi_timezone")
        if tz_name:
            try:
                tz = ZoneInfo(tz_name)
            except (ValueError, ZoneInfoNotFoundError):
                report.add_error(f"Invalid SetupAPI timezone: {tz_name!r}")

        with Output(run_config, plugin_config, metadata) as output:
            try:
                with _open_log(input_file) as log:
                    for record in _iter_installation_records(log, tz):
                        output.write(record)
            except Exception as error:
                report.add_error(str(error))
            report.add_output_report(output.get_report())
        return report
