"""Read Microsoft Defender MPLog records from an offline text file."""

import codecs
import re
from collections.abc import Iterable, Iterator
from datetime import timezone
from io import TextIOWrapper

from dateutil.parser import isoparse
from dfir_ogre_common import (
    Metadata,
    OgrePlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    RunConfiguration,
    RunReport,
    Value,
)

_ISO_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
_OFFSET = r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
_TIMESTAMP = re.compile(rf"^({_ISO_TIME}(?:Z|[+-][0-9]{{2}}:[0-9]{{2}})?)(?=[ \t]|$)")
_ZONED_TIME = re.compile(rf"{_ISO_TIME}{_OFFSET}")

_DETECTION = re.compile(
    r"(?:DETECTION_ADD(?:#[0-9]+)?|DETECTIONEVENT MPSOURCE_[A-Z0-9_]+|"
    r"DETECTION_CLEANEVENT MPSOURCE_[A-Z0-9_]+ "
    r"(?P<action>MP_THREAT_ACTION_[A-Z0-9_]+) (?P<result>0[xX][0-9A-Fa-f]+))"
    r"\s+\w+:[^\s]+\s+(?P<schema>file|webfile|containerfile|process):(?P<resource>.+)"
)
_PROCESS_IMAGE = re.compile(
    r"ProcessImageName:\s*(?P<process_path>.+?),\s*(?:Pid:\s*[0-9]+,\s*)?"
    r"TotalTime:\s*[0-9]+,\s*Count:\s*[0-9]+,\s*MaxTime:\s*[0-9]+,\s*"
    r"MaxTimeFile:\s*(?P<resource_path>.*?),\s*EstimatedImpact:\s*[0-9]+%?"
)
_MINI_FILTER = re.compile(
    r"(?:\[RTP\]\s+)?\[Mini-filter\]\s+"
    r"(?P<kind>Unsuccessful scan status|Blocked file)(?:\(#[0-9]+\))?:\s*"
    r"(?P<resource_path>.+?)\s+Process:\s*(?P<process_path>.+?),\s*"
    r"Status:\s*(?P<result>0[xX][0-9A-Fa-f]+),\s*State:\s*.+"
)
_EXCLUSION = re.compile(r"\[Exclusion\]\s+(?P<resource_path>.+?)\s+->\s+\S.*")

_BLOCKS = {
    "Beginning threat actions": ("action", "Finished threat actions", "Start time"),
    "Begin Resource Scan": ("resource_scan", "End Scan", "Start Time"),
    "BEGIN BM telemetry": ("bm_telemetry", "END BM telemetry", "CreationTime"),
    "**RTP Perf Log**": ("rtp_performance", "**END RTP Perf Log**", "RTP Start"),
}
_REMOVAL_SUCCESS = "File cleaned/removed successfully"
# Keep damaged or exceptionally large blocks recoverable as individual source lines.
_MAX_BLOCK_LINES = 4096
_MAX_BLOCK_CHARS = 1024 * 1024


def _record(
    event_type: str,
    line_start: int,
    message: str,
    event_time_raw: str | None = None,
    **fields: str | None,
) -> Record:
    record = Record()
    record.add("event_type", Value.String(event_type))
    record.add("line_start", Value.Int(line_start))
    record.add("message", Value.String(message))
    if event_time_raw:
        record.add("event_time_raw", Value.String(event_time_raw))
        if event_type != "unclassified" and _ZONED_TIME.fullmatch(event_time_raw):
            try:
                value = isoparse(event_time_raw).astimezone(timezone.utc)
            except (ValueError, OverflowError):
                pass
            else:
                record.add("event_time", Value.Date(value))
    for name, value in fields.items():
        if value:
            record.add(name, Value.String(value))
    return record


def _line_record(start: int, message: str, timestamp: re.Match[str] | None) -> Record:
    if timestamp:
        raw_time = timestamp[1]
        body = message[timestamp.end() :].strip()
        if detection := _DETECTION.fullmatch(body):
            resource = (
                detection["resource"]
                .partition(" PropBag [length:")[0]
                .removesuffix(";")
            )
            return _record(
                "action" if detection["action"] else "detection",
                start,
                message,
                raw_time,
                resource_path=resource if detection["schema"] != "process" else None,
                action=detection["action"],
                result=detection["result"],
            )
        if image := _PROCESS_IMAGE.fullmatch(body):
            return _record(
                "process_image", start, message, raw_time, **image.groupdict()
            )
        if scan := _MINI_FILTER.fullmatch(body):
            process = scan["process_path"]
            return _record(
                "blocked_file" if scan["kind"] == "Blocked file" else "scan_failure",
                start,
                message,
                raw_time,
                resource_path=scan["resource_path"].removesuffix("."),
                process_path=process if process != "(unknown)" else None,
                result=scan["result"],
            )
        if exclusion := _EXCLUSION.fullmatch(body):
            return _record(
                "exclusion", start, message, raw_time, **exclusion.groupdict()
            )
    return _record("unclassified", start, message, timestamp[1] if timestamp else None)


def _block_record(
    event_type: str, time_label: str, start: int, lines: list[str]
) -> Record:
    labels: dict[str, set[str]] = {}
    scan_targets = set()
    threat_count = 0
    for line in lines[1:-1]:
        label, separator, value = line.strip().partition(":")
        if separator and value.strip():
            if label == "Threat Name":
                threat_count += 1
            labels.setdefault(label, set()).add(value.strip())
            if label == "Resource Path" and "Result Count" not in labels:
                scan_targets.add(value.strip())

    def single(label: str) -> str | None:
        values = labels.get(label)
        return next(iter(values)) if values and len(values) == 1 else None

    fields = {}
    if event_type == "resource_scan":
        fields = {
            "resource_path": next(iter(scan_targets))
            if len(scan_targets) == 1
            else None,
            "threat_id": single("ID") if threat_count <= 1 else None,
        }
    elif (
        event_type == "action"
        and threat_count <= 1
        and len(labels.get("Threat ID", ())) <= 1
    ):
        fields = {"threat_id": single("Threat ID")}
        resources = labels.get("Path", set()) | labels.get("File Name", set())
        # A block reports a batch. Only associate a result with an unambiguous resource.
        if len(resources) == 1:
            fields["resource_path"] = next(iter(resources))
            action = single("Action")
            fields["action"] = action
            if action == "remove" and any(
                line.strip() == _REMOVAL_SUCCESS for line in lines
            ):
                fields["result"] = _REMOVAL_SUCCESS
    elif event_type == "bm_telemetry":
        fields = {"process_path": single("ImagePath")}
    return _record(
        event_type,
        start,
        "".join(lines).rstrip("\r\n"),
        single(time_label),
        **fields,
    )


def _unclassified_lines(start: int, lines: Iterable[str]) -> Iterator[Record]:
    for number, line in enumerate(lines, start):
        if line.strip():
            yield _record("unclassified", number, line.rstrip("\r\n"))


def _records(lines: Iterable[str]) -> Iterator[Record]:
    block = None
    block_start = 0
    block_lines = []
    block_chars = 0
    for number, line in enumerate(lines, 1):
        message = line.rstrip("\r\n")
        content = message.strip()
        # RTP banners can use much longer asterisk delimiters than the marker itself.
        if content.startswith("**") and content.endswith("**"):
            content = f"**{content.strip('*')}**"
        timestamp = _TIMESTAMP.match(message)
        next_block = _BLOCKS.get(content)
        if block:
            event_type, end, time_label = block
            fits = (
                len(block_lines) < _MAX_BLOCK_LINES
                and block_chars + len(line) <= _MAX_BLOCK_CHARS
            )
            if fits and content == end:
                block_lines.append(line)
                yield _block_record(event_type, time_label, block_start, block_lines)
                block = None
                block_lines.clear()
                continue
            if fits and not (timestamp or next_block):
                block_lines.append(line)
                block_chars += len(line)
                continue
            yield from _unclassified_lines(block_start, block_lines)
            block = None
            block_lines.clear()
        if next_block and len(line) <= _MAX_BLOCK_CHARS:
            block = next_block
            block_start = number
            block_lines.append(line)
            block_chars = len(line)
        elif content:
            yield _line_record(number, message, timestamp)
    yield from _unclassified_lines(block_start, block_lines)


class DefenderMPLog(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "DefenderMPLog", "Parse Microsoft Defender MPLog files"
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        report = RunReport()
        output = None
        try:
            plugin_config = PluginConfiguration.load(plugin_file)
            with Output(run_config, plugin_config, metadata) as output:
                with open(input_file, "rb") as source:
                    prefix = source.peek(2)
                    encoding = (
                        "utf-16"
                        if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
                        else "utf-8-sig"
                    )
                    with TextIOWrapper(
                        source, encoding=encoding, errors="replace", newline=""
                    ) as log:
                        for record in _records(log):
                            output.write(record)
        except Exception as error:
            report.add_error(f"DefenderMPLog: {error}")
        finally:
            if output is not None:
                report.add_output_report(output.get_report())
        return report
