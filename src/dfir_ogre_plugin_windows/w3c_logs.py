"""Read IIS W3C and Windows Firewall text logs."""

import codecs
import re
from datetime import datetime, timezone, tzinfo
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

from .common import unambiguous_utc
from .system_timezone import effective_source_timezone

_TOKEN = re.compile(r'("(?:[^"]|"")*"|[^"\s]\S*)(?:\s+|$)')
_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}"
    r"(?::[0-9]{2}(?:\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:[0-9]{2})?"
)

_IIS_FIELDS = {
    "c-ip": ("client_ip", str),
    "cs-method": ("method", str),
    "cs-uri-stem": ("uri_stem", str),
    "cs-uri-query": ("uri_query", str),
    "cs-username": ("username", str),
    "s-ip": ("server_ip", str),
    "s-port": ("server_port", int),
    "sc-status": ("status_code", int),
    "sc-substatus": ("substatus_code", int),
    "sc-win32-status": ("win32_status", int),
    "time-taken": ("time_taken_ms", int),
}
_FIREWALL_FIELDS = {
    "action": ("action", str),
    "protocol": ("protocol", str),
    "src-ip": ("source_ip", str),
    "dst-ip": ("destination_ip", str),
    "src-port": ("source_port", int),
    "dst-port": ("destination_port", int),
    "path": ("direction", str),
}


def _tokens(line: str) -> list[str]:
    if '"' not in line:
        return line.split()
    tokens = []
    position = 0
    while position < len(line):
        token = _TOKEN.match(line, position)
        if token is None:
            return []
        tokens.append(token[1])
        position = token.end()
    return tokens


def _event_time(raw: str, source_timezone: tzinfo | None) -> datetime | None:
    if not _TIMESTAMP.fullmatch(raw):
        return None
    try:
        parsed = datetime.fromisoformat(raw) if len(raw) == 19 else isoparse(raw)
        if parsed.tzinfo is not None:
            return parsed.astimezone(timezone.utc)
        return unambiguous_utc(parsed, source_timezone)
    except (ValueError, OverflowError):
        return None


def _int_value(text: str) -> Value | None:
    if len(text) <= 19 and text.isascii() and text.isdecimal():
        number = int(text)
        if number <= 2**63 - 1:
            return Value.Int(number)
    return None


def _record(
    columns: list[tuple[str, str]],
    tokens: list[str],
    line_number: int,
    field_mapping: dict,
    source_timezone: tzinfo | None,
) -> Record:
    record = Record()
    record.add("line_number", Value.Int(line_number))
    date, time = "", ""
    additional = []
    for (original, name), token in zip(columns, tokens):
        if token == "-":
            continue
        text = token[1:-1].replace('""', '"') if token.startswith('"') else token
        if name == "date":
            date = text
            continue
        if name == "time":
            time = text
            continue
        if field := field_mapping.get(name):
            output_name, value_type = field
            value = _int_value(text) if value_type is int else Value.String(text)
            if value is not None:
                record.add(output_name, value)
                continue
        extra = Record()
        extra.add("name", Value.String(original))
        extra.add("value", Value.String(text))
        additional.append(Value.Object(extra))
    if additional:
        record.add("additional_fields", Value.Array(additional))
    raw_time = " ".join(part for part in (date, time) if part)
    if raw_time:
        record.add("event_time_raw", Value.String(raw_time))
        if timestamp := _event_time(raw_time, source_timezone):
            record.add("event_time", Value.Date(timestamp))
    return record


def _read_log(
    stream: TextIOWrapper,
    output: Output,
    report: RunReport,
    *,
    evidence: str,
    local_timezone: tzinfo | None,
    iis: bool,
) -> None:
    columns = []
    found_schema = False
    fields = _IIS_FIELDS if iis else _FIREWALL_FIELDS
    time_formats = {"utc": timezone.utc, "gmt": timezone.utc, "local": local_timezone}
    source_timezone = timezone.utc if iis else local_timezone
    first_bad_line = 0
    bad_lines = 0
    for line_number, raw in enumerate(stream, 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            directive, _, value = line.partition(":")
            match directive.casefold():
                case "#fields":
                    columns = [(name, name.casefold()) for name in value.split()]
                    if columns and len({name for _, name in columns}) == len(columns):
                        found_schema = True
                        continue
                    columns = []
                case "#time format" if not iis:
                    source_timezone = time_formats.get(value.strip().casefold())
                    continue
                case "#software" if not iis:
                    source_timezone = local_timezone
                    continue
                case _:
                    continue
        elif columns and len(tokens := _tokens(line)) == len(columns):
            output.write(_record(columns, tokens, line_number, fields, source_timezone))
            continue
        bad_lines += 1
        first_bad_line = first_bad_line or line_number
    if not iis and not found_schema:
        report.add_error(
            f"Windows Firewall log {evidence!r} has no valid #Fields schema"
        )
    elif bad_lines:
        report.add_error(
            f"Skipped {bad_lines} malformed W3C line(s), first at line {first_bad_line}"
        )


def _parse_w3c(
    input_file: str,
    plugin_file: str,
    run_config: RunConfiguration,
    metadata: Metadata,
    *,
    iis: bool,
) -> RunReport:
    report = RunReport()
    local_timezone = None
    if not iis:
        local_timezone = effective_source_timezone(
            metadata, run_config, report, legacy_parameter="firewall_timezone"
        )

    output = None
    try:
        configuration = PluginConfiguration.load(plugin_file)
        with Output(run_config, configuration, metadata) as output:
            with open(input_file, "rb") as source:
                encoding = (
                    "utf-16"
                    if source.peek(2).startswith(
                        (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
                    )
                    else "utf-8-sig"
                )
                with TextIOWrapper(source, encoding=encoding, errors="replace") as log:
                    _read_log(
                        log,
                        output,
                        report,
                        evidence=metadata.archive_filename
                        or metadata.original_filename
                        or input_file,
                        local_timezone=local_timezone,
                        iis=iis,
                    )
    except Exception as error:
        report.add_error(str(error))
    finally:
        if output is not None:
            report.add_output_report(output.get_report())
    return report


class IisW3CLog(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription("IisW3CLog", "Parse IIS W3C request logs")

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        return _parse_w3c(input_file, plugin_file, run_config, metadata, iis=True)


class WindowsFirewallLog(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "WindowsFirewallLog",
            "Parse Windows Firewall text logs",
            accepts_source_timezone=True,
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        return _parse_w3c(input_file, plugin_file, run_config, metadata, iis=False)
