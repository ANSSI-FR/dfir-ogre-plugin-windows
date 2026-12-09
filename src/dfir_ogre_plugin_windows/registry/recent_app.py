import logging
import uuid

from dfir_ogre_common import (
    Metadata,
    OgrePlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    Registry,
    RegKey,
    RunConfiguration,
    RunReport,
    Value,
)

from dfir_ogre_plugin_windows.common import filetime_to_utc, value

logger = logging.getLogger(__name__)


class RegRecentApp(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "RegRecentApp",
            "Get applications and files recorded by Windows 10 RecentApps "
            "(introduced in 1607 and removed in 1709) from NTUSER.DAT",
            accepts_recovered_registry=True,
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
        try:
            reg = Registry.load(input_file, "\\HKCU")
        except Exception as e:
            report.add_error(f"{e}")
            return report

        with Output(
            run_config,
            plugin_config,
            metadata,
        ) as output:
            try:
                keys, errors = reg.glob_keys(
                    "\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search\\RecentApps\\*"
                )
                report.add_errors(errors)
                for key in keys:
                    self.parse_key(key, output, report)
            except Exception as e:
                report.add_error(f"{e}")

            report.add_output_report(output.get_report())

        return report

    def parse_key(self, key: RegKey, output: Output, report: RunReport):
        try:
            items = []
            try:
                recent_items = key.sub_key("RecentItems")
                if recent_items:
                    items, errors = recent_items.sub_keys()
                    report.add_errors(errors)
            except Exception as error:
                report.add_error(f"{key.path}: {error}")

            if items:
                for item in items:
                    output.write(recent_app_record(key, item))
            else:
                output.write(recent_app_record(key))
        except Exception as e:
            report.add_error(f"{e}")


def recent_app_record(key: RegKey, item: RegKey | None = None) -> Record:
    record = Record()

    guid_app = uuid.UUID(key.name[1:-1])
    record.add("guid_app", value(str(guid_app)))

    app_id = key.value_data("AppId")
    record.add("app_id", value(app_id))

    app_path = key.value_data("AppPath")
    record.add("app_path", value(app_path))

    launch_count = key.value_data("LaunchCount")
    record.add("launch_count", value(launch_count))

    app_last_accessed_time_int = key.value_data("LastAccessedTime")
    if app_last_accessed_time_int:
        app_last_accessed_time = filetime_to_utc(app_last_accessed_time_int)
        record.add("app_last_accessed_time", value(app_last_accessed_time))

    registry_key = key
    if item:
        guid_file = uuid.UUID(item.name[1:-1])
        record.add("guid_file", value(str(guid_file)))

        display_name = item.value_data("DisplayName")
        record.add("display_name", value(display_name))

        path = item.value_data("Path")
        record.add("path", value(path))

        arguments = item.value_data("Arguments")
        record.add("arguments", value(arguments))

        file_last_accessed_time_int = item.value_data("LastAccessedTime")
        if file_last_accessed_time_int:
            file_last_accessed_time = filetime_to_utc(file_last_accessed_time_int)
            record.add("file_last_accessed_time", value(file_last_accessed_time))

        registry_key = item

    record.add("key_path", value(registry_key.path))
    record.add("key_modif_time", value(registry_key.mtime))
    record.add(
        "key_security",
        Value.Object(registry_key.security_descriptor.to_record()),
    )

    return record
