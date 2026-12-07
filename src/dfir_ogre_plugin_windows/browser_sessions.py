"""Publish browser session snapshots into tab and navigation records."""

from collections.abc import Callable, Iterator
from pathlib import PureWindowsPath
from typing import BinaryIO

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

from .browser_session_model import BrowserTab
from .chromium_session import iter_chromium_tabs
from .common import value
from .firefox_session import iter_firefox_tabs


def _record(fields: dict) -> Record:
    record = Record()
    for name, data in fields.items():
        if data is not None:
            record.add(name, value(data))
    return record


def _export_session(
    input_file: str,
    plugin_file: str,
    run_config: RunConfiguration,
    metadata: Metadata,
    browser: str,
    source_name: str,
    read_tabs: Callable[[BinaryIO, RunReport], Iterator[BrowserTab]],
) -> RunReport:
    config = PluginConfiguration.load(plugin_file)
    report = RunReport()
    with (
        Output(run_config, config, metadata, "browser_session_tab") as tabs,
        Output(
            run_config, config, metadata, "browser_session_navigation"
        ) as navigations,
    ):
        try:
            with open(input_file, "rb") as stream:
                for tab_record_index, tab in enumerate(read_tabs(stream, report)):
                    reference = {
                        "browser": browser,
                        "source_file": source_name,
                        "tab_record_index": tab_record_index,
                        "window_id": str(tab.window_id)
                        if tab.window_id is not None
                        else None,
                        "tab_id": str(tab.tab_id) if tab.tab_id is not None else None,
                        "window_index": tab.window_index,
                        "tab_index": tab.tab_index,
                        "state": tab.state,
                    }
                    selected_index = tab.selected_navigation_index
                    current = (
                        tab.navigations.get(selected_index)
                        if selected_index is not None
                        else None
                    )
                    tabs.write(
                        _record(
                            {
                                **reference,
                                "selected_navigation_index": selected_index,
                                "selected": tab.selected,
                                "pinned": tab.pinned,
                                "url": current.url if current else None,
                                "title": current.title if current else None,
                                "last_accessed": tab.last_accessed,
                                "closed_at": tab.closed_at,
                            }
                        )
                    )
                    for entry in tab.navigations.values():
                        navigations.write(
                            _record(
                                {
                                    **reference,
                                    "navigation_index": entry.index,
                                    "source_navigation_index": entry.source_index,
                                    "is_current": entry.index == selected_index
                                    if selected_index is not None
                                    else None,
                                    "url": entry.url,
                                    "title": entry.title,
                                    "navigation_time": entry.timestamp,
                                }
                            )
                        )
        except Exception as error:
            report.add_error(str(error))
        report.add_output_report(tabs.get_report())
        report.add_output_report(navigations.get_report())
    return report


def _chromium_browser(path: PureWindowsPath) -> str:
    parts = [part.casefold() for part in path.parts]
    for vendor, product in zip(parts, parts[1:]):
        if vendor == "google" and product.startswith("chrome"):
            return "chrome"
        if vendor == "microsoft" and product == "edge":
            return "edge"
    return "chromium"


class ChromeSession(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "ChromeSession", "Read Chrome and Edge session and tab logs"
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        source = PureWindowsPath(metadata.original_filename or input_file)
        return _export_session(
            input_file,
            plugin_file,
            run_config,
            metadata,
            _chromium_browser(source),
            source.name,
            lambda stream, report: iter_chromium_tabs(
                stream, source.name, report.add_error
            ),
        )


class FirefoxSession(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription("FirefoxSession", "Read Firefox session snapshots")

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        source = PureWindowsPath(metadata.original_filename or input_file)
        return _export_session(
            input_file,
            plugin_file,
            run_config,
            metadata,
            "firefox",
            source.name,
            lambda stream, _report: iter_firefox_tabs(stream),
        )
