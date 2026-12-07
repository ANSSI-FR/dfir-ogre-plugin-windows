import logging
import sqlite3
from contextlib import closing
from pathlib import Path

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

from .model import (
    ActivityCacheError,
    parse_activity_cache,
)
from dfir_ogre_plugin_windows.common import value


logger = logging.getLogger(__name__)


def _decode_text(raw: bytes) -> str | UnicodeDecodeError:
    # Keep SQLite cursor iteration alive so normalization can report the bad row.
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        return error


def _quick_check(connection: sqlite3.Connection) -> None:
    results = tuple(
        str(row[0])
        for row in connection.execute("PRAGMA quick_check")
    )
    if results != ("ok",):
        raise ActivityCacheError(
            "SQLite quick_check failed: " + "; ".join(results)
        )


class ActivityCache(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "ActivityCache",
            "Parse Windows Activity Cache databases across schema versions",
            accepts_sqlite_wal=True,
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        report = RunReport()
        try:
            plugin_config = PluginConfiguration.load(plugin_file)
        except Exception as exception:
            report.add_error(f"ActivityCache configuration: {exception}")
            return report

        try:
            uri = f"{Path(input_file).resolve().as_uri()}?mode=ro&immutable=1"
            with closing(sqlite3.connect(uri, uri=True)) as connection:
                connection.row_factory = sqlite3.Row
                connection.text_factory = _decode_text
                connection.execute("PRAGMA query_only=ON")
                _quick_check(connection)
                parsed = parse_activity_cache(connection)
        except (ActivityCacheError, OSError, sqlite3.Error) as exception:
            report.add_error(f"ActivityCache: {exception}")
            return report

        for warning in parsed.warnings:
            logger.warning("ActivityCache: %s", warning)
        for diagnostic in parsed.diagnostics:
            logger.warning("ActivityCache: %s", diagnostic)
            report.add_error(f"ActivityCache: {diagnostic}")

        try:
            with Output(
                run_config,
                plugin_config,
                metadata,
            ) as output:
                for parsed_record in parsed.records:
                    record = Record()
                    for name, parsed_value in parsed_record.values.items():
                        record.add(name, value(parsed_value))
                    output.write(record)
                report.add_output_report(output.get_report())
        except Exception as exception:
            report.add_error(f"ActivityCache output: {exception}")
        return report
