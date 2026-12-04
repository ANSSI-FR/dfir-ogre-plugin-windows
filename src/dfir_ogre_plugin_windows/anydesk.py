"""Read AnyDesk connection, file transfer, and session traces."""

import re
from datetime import datetime, timezone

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

_SUMMARY_TIME = (
    r"(?P<event_time_raw>[0-9]{4}-[0-9]{2}-[0-9]{2},[ \t]+[0-9]{2}:[0-9]{2})"
)
# The compact connection and transfer layouts use UTC in the published captures.
# https://zenn.dev/attack_anatomy/articles/a12be2fc6d9cf9?locale=en
# https://github.com/EricZimmerman/KapeFiles/blob/master/Targets/Apps/AnyDesk.tkape
_CONNECTION = re.compile(
    rf"(?P<direction>Incoming|Outgoing)[ \t]+{_SUMMARY_TIME}[ \t]+"
    r"(?P<status>User|Passwd|Token|REJECTED)(?:[ \t]+(?P<peer_details>.+))?"
)
_TRANSFER = re.compile(
    rf"(?:File Manager|Clipboard)[ \t]+{_SUMMARY_TIME}[ \t]+"
    r"(?P<status>start|finish|cancel)[ \t]+(?P<direction>upload|download)[ \t]+"
    r"'(?P<file_path>.+)'[ \t]+\(~[^()]+\)"
)
_SESSION = re.compile(
    r"[a-z]+[ \t]+(?P<event_time_raw>[0-9]{4}-[0-9]{2}-[0-9]{2} "
    r"[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3})[ \t]+"
    r"\S+[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+(?:[0-9]+[ \t]+)?app\.session - "
    r"(?:(?P<start>Session started)(?: \((?P<start_status>[^)]+)\))?"
    r"|Session closed (?:locally|by remote side): (?P<end_status>[a-z0-9_]+))\.?"
)


def _parse_line(line: str) -> tuple[dict[str, str], bool] | None:
    # The compact trace layouts also identify their format in renamed exports.
    if match := _CONNECTION.fullmatch(line):
        fields = {
            "event_type": "connection",
            "direction": match["direction"].lower(),
            "event_time_raw": match["event_time_raw"],
            "status": match["status"],
        }
        # The last field is the numeric ID. Any alias before it is kept in raw_line.
        if match["peer_details"]:
            peer_id = match["peer_details"].rsplit(maxsplit=1)[-1]
            if peer_id.isascii() and peer_id.isdecimal():
                fields["peer_id"] = peer_id
        return fields, True
    if match := _TRANSFER.fullmatch(line):
        return {"event_type": "file_transfer", **match.groupdict()}, True
    if match := _SESSION.fullmatch(line):
        fields = {
            "event_type": "session_start" if match["start"] else "session_end",
            "event_time_raw": match["event_time_raw"],
        }
        if status := match["start_status"] or match["end_status"]:
            fields["status"] = status
        return fields, False
    return None


class AnyDeskLog(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "AnyDeskLog", "Read AnyDesk connection, session, and file transfer traces"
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
        with Output(run_config, plugin_config, metadata) as output:
            try:
                with open(input_file, encoding="utf-8-sig", errors="replace") as stream:
                    for line_number, line in enumerate(stream, 1):
                        raw_line = line.removesuffix("\n")
                        result = _parse_line(raw_line.strip())
                        if result is None:
                            continue
                        fields, is_utc = result
                        record = Record()
                        for name, value in fields.items():
                            record.add(name, Value.String(value))
                        record.add("line_number", Value.Int(line_number))
                        record.add("raw_line", Value.String(raw_line))
                        if is_utc:
                            try:
                                date = datetime.strptime(
                                    fields["event_time_raw"], "%Y-%m-%d, %H:%M"
                                )
                            except ValueError:
                                pass
                            else:
                                record.add(
                                    "event_time",
                                    Value.Date(date.replace(tzinfo=timezone.utc)),
                                )
                        output.write(record)
            except Exception as error:
                report.add_error(str(error))
            report.add_output_report(output.get_report())
        return report
