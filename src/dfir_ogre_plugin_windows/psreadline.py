"""Read commands persisted by PowerShell's PSReadLine module."""

import re
from collections.abc import Iterable, Iterator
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

_HISTORY_SUFFIX = "_history.txt"
_PROFILE = re.compile(
    r"(?:^|[\\/])(?:Users|Windows[\\/]ServiceProfiles)[\\/]([^\\/]+)[\\/]AppData[\\/]",
    re.IGNORECASE,
)


def _history_commands(lines: Iterable[str]) -> Iterator[tuple[str, int, int]]:
    command_lines = []
    line_start = 1
    for line_end, line in enumerate(lines, 1):
        # PSReadLine adds one backtick before each embedded LF, even if a backtick is already present.
        if line.endswith("`\n"):
            command_lines.append(line[:-2] + "\n")
            continue

        command_lines.append(line.removesuffix("\n"))
        command = "".join(command_lines)
        if command and not command.isspace():
            yield command, line_start, line_end
        command_lines.clear()
        line_start = line_end + 1

    if command_lines:
        # Keep the text of a command whose continuation reaches the end of the collected file.
        command = "".join(command_lines)
        if not command.isspace():
            yield command, line_start, line_start + len(command_lines) - 1


class PSReadLineHistory(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription("PSReadLineHistory", "Read saved PowerShell commands")

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        plugin_config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        original_filename = metadata.original_filename
        name = PureWindowsPath(original_filename or input_file).name
        powershell_host = (
            name[: -len(_HISTORY_SUFFIX)]
            if name.lower().endswith(_HISTORY_SUFFIX)
            else ""
        )
        profile = _PROFILE.search(original_filename) if original_filename else None

        with Output(run_config, plugin_config, metadata) as output:
            try:
                with open(input_file, encoding="utf-8-sig", errors="replace") as stream:
                    for sequence, (command, start, end) in enumerate(
                        _history_commands(stream), 1
                    ):
                        record = Record()
                        record.add("command", Value.String(command))
                        record.add("sequence", Value.Int(sequence))
                        record.add("line_start", Value.Int(start))
                        record.add("line_end", Value.Int(end))
                        if powershell_host:
                            record.add("powershell_host", Value.String(powershell_host))
                        if profile:
                            record.add("profile_user", Value.String(profile[1]))
                        output.write(record)
            except Exception as error:
                report.add_error(str(error))
            report.add_output_report(output.get_report())
        return report
