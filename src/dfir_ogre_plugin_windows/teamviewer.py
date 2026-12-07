"""Read TeamViewer connection summaries and selected program log records."""

import codecs
import re
from collections.abc import Iterator
from datetime import datetime, timezone, tzinfo
from io import TextIOWrapper
from pathlib import PureWindowsPath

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

# The connection summaries contain UTC times. The program logs use local time.
# https://community.teamviewer.com/English/discussion/5523/~/English/categories/community-blog-en
# https://doi.org/10.1080/23742917.2022.2049560
_SUMMARY_TIME = re.compile(
    r"(?<!\S)[0-9]{2}-[0-9]{2}-[0-9]{4} +[0-9]{2}:[0-9]{2}:[0-9]{2}(?!\S)"
)
_GUID = r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}"
_SESSION_ID = re.compile(rf"\{{({_GUID})\}}|\(({_GUID})\)")
_PEER_ID = re.compile(r"[0-9]+")
_CONNECTION_TYPE = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_DIRECTIONS = {"connections_incoming.txt": "incoming", "connections.txt": "outgoing"}
_PROGRAM_LINE = re.compile(
    r"(?P<event_time_raw>[0-9]{4}/[0-9]{2}/[0-9]{2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3,6})[ \t]+"
    r"[0-9]+[ \t]+(?:[0-9]+[ \t]+)?[A-Z][0-9]+[ \t]+(?P<details>.+)"
)
_CLIENT_CONNECTION = re.compile(
    r"Client connection to (?P<peer_id>[0-9]+), server version is .+"
)
# https://community.teamviewer.com/English/discussion/8357/
_SESSION_END = re.compile(
    r"CGatewaySession\[[0-9]+\]::EndSession\(\): "
    r"Session to (?P<peer_id>[0-9]+) ended\.(?: .+)?"
)
_TRANSFER = re.compile(
    r"(?P<direction>Upload|Download) from [\"'“‘](?P<source>.+?)[\"'”’] "
    r"to [\"'“‘](?P<destination>.+?)[\"'”’] \([^)]+\)"
)


def _tab_summary(
    columns: list[str], direction: str | None
) -> tuple[str, str, str, str, re.Match[str] | None] | None:
    session_id = _SESSION_ID.fullmatch(columns[-1])
    if session_id:
        columns.pop()
    # Incoming summaries have a display-name column immediately after the peer ID.
    expected = {"incoming": (6,), "outgoing": (5,)}.get(direction, (5, 6))
    if len(columns) not in expected:
        return None
    start, end, _, connection_type = columns[-4:]
    if not _SUMMARY_TIME.fullmatch(start) or (end and not _SUMMARY_TIME.fullmatch(end)):
        return None
    return columns[0], start, end, connection_type, session_id


def _space_summary(
    line: str, direction: str | None
) -> tuple[str, str, str, str, re.Match[str] | None] | None:
    fields = line.rsplit(maxsplit=2)
    if len(fields) != 3 or not (session_id := _SESSION_ID.fullmatch(fields[-1])):
        return None
    prefix, connection_type, _ = fields
    parts = prefix.split(maxsplit=1)
    if len(parts) != 2:
        return None
    peer_id, details = parts
    times = _SUMMARY_TIME.finditer(details)
    start, end = next(times, None), next(times, None)
    if start is None or next(times, None) is not None:
        return None
    has_display_name = start.start() > 0
    if direction == "outgoing" and has_display_name:
        return None
    if (direction == "incoming" or has_display_name) and (
        not has_display_name or end is None
    ):
        return None
    if end is not None and not details[start.end() : end.start()].isspace():
        return None
    return peer_id, start[0], end[0] if end else "", connection_type, session_id


def _summary_events(line: str, direction: str | None) -> Iterator[Record]:
    if "\t" in line:
        summary = _tab_summary(
            [column.strip() for column in line.split("\t")], direction
        )
    else:
        summary = _space_summary(line, direction)
    if summary is None:
        return
    peer_id, start, end, connection_type, session_id = summary
    if not _PEER_ID.fullmatch(peer_id) or not _CONNECTION_TYPE.fullmatch(
        connection_type
    ):
        return
    for boundary, event_time_raw in (("start", start), ("end", end)):
        if not event_time_raw:
            continue
        record = Record()
        record.add("event_type", Value.String(f"session_{boundary}"))
        record.add("event_time_raw", Value.String(event_time_raw))
        record.add("peer_id", Value.String(peer_id))
        if session_id:
            record.add("session_id", Value.String(session_id[1] or session_id[2]))
        record.add("connection_type", Value.String(connection_type))
        if direction:
            record.add("direction", Value.String(direction))
        try:
            date = datetime.strptime(event_time_raw, "%d-%m-%Y %H:%M:%S")
        except ValueError:
            pass
        else:
            record.add("event_time", Value.Date(date.replace(tzinfo=timezone.utc)))
        yield record


def _program_event(line: str, source_timezone: tzinfo | None) -> Record | None:
    match = _PROGRAM_LINE.fullmatch(line)
    if match is None:
        return None
    details = match["details"]
    record = Record()
    record.add("event_time_raw", Value.String(match["event_time_raw"]))
    if connection := _CLIENT_CONNECTION.fullmatch(details):
        record.add("event_type", Value.String("connection"))
        record.add("peer_id", Value.String(connection["peer_id"]))
    elif session_end := _SESSION_END.fullmatch(details):
        record.add("event_type", Value.String("session_end"))
        record.add("peer_id", Value.String(session_end["peer_id"]))
    elif transfer := _TRANSFER.fullmatch(details):
        direction = transfer["direction"].lower()
        path = transfer["source"] if direction == "upload" else transfer["destination"]
        record.add("event_type", Value.String("file_transfer"))
        record.add("direction", Value.String(direction))
        record.add("file_path", Value.String(path))
    elif details.startswith("Send file ") and (
        path := details.removeprefix("Send file ")
    ):
        record.add("event_type", Value.String("file_transfer"))
        record.add("direction", Value.String("upload"))
        record.add("file_path", Value.String(path))
    else:
        return None
    if source_timezone is not None:
        try:
            local = datetime.strptime(match["event_time_raw"], "%Y/%m/%d %H:%M:%S.%f")
        except ValueError:
            pass
        else:
            if timestamp := unambiguous_utc(local, source_timezone):
                record.add("event_time", Value.Date(timestamp))
    return record


def _line_events(
    line: str, direction: str | None, source_timezone: tzinfo | None
) -> Iterator[Record]:
    if record := _program_event(line, source_timezone):
        yield record
    else:
        yield from _summary_events(line, direction)


class TeamViewerLog(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "TeamViewerLog",
            "Read TeamViewer connections and program logs",
            accepts_source_timezone=True,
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
        source_timezone = effective_source_timezone(metadata, run_config, report)
        name = PureWindowsPath(metadata.original_filename or input_file).name.lower()
        direction = _DIRECTIONS.get(name)
        with Output(run_config, plugin_config, metadata) as output:
            try:
                with open(input_file, "rb") as stream:
                    has_utf16_bom = stream.peek(2).startswith(
                        (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
                    )
                    encoding = "utf-16" if has_utf16_bom else "utf-8-sig"
                    with TextIOWrapper(
                        stream, encoding=encoding, errors="replace"
                    ) as log:
                        for line_number, line in enumerate(log, 1):
                            raw_line = line.removesuffix("\n")
                            for record in _line_events(
                                raw_line.strip(), direction, source_timezone
                            ):
                                record.add("line_number", Value.Int(line_number))
                                record.add("raw_line", Value.String(raw_line))
                                output.write(record)
            except Exception as error:
                report.add_error(str(error))
            report.add_output_report(output.get_report())
        return report
