import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
from io import BytesIO
from typing import Dict, List, Optional
from uuid import UUID

from dateutil.parser import isoparse
from dfir_ogre_common import (
    BatchEntry,
    OgreBatchedPlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    Registry,
    RegKey,
    RegValue,
    RunReport,
    Value,
)

from dfir_ogre_plugin_windows.common import (
    filetime_to_utc,
    normalize_guid,
    unambiguous_utc,
    value,
)
from dfir_ogre_plugin_windows.security_descriptor import SecurityDescriptor
from dfir_ogre_plugin_windows.system_timezone import (
    batch_entry_timezones,
    entry_snapshot,
    entry_source_basename,
    is_system_hive,
)

logger = logging.getLogger(__name__)

_REGISTRATION_DATETIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?"
)


@dataclass
class ScheduledTaskBatch:
    software_entries: List[BatchEntry]
    system_entries: List[BatchEntry]


def is_software_hive(entry: BatchEntry) -> bool:
    filename = entry_source_basename(entry)
    return (
        filename == "software"
        or filename.startswith("software.")
        or filename.startswith("software_")
    )


def group_scheduled_task_inputs(
    input_files: List[BatchEntry],
) -> Dict[Optional[str], ScheduledTaskBatch]:
    grouped: Dict[Optional[str], ScheduledTaskBatch] = {}
    for entry in input_files:
        snapshot = entry_snapshot(entry)
        batch = grouped.setdefault(snapshot, ScheduledTaskBatch([], []))
        if is_system_hive(entry):
            batch.system_entries.append(entry)
        elif is_software_hive(entry):
            batch.software_entries.append(entry)
    return grouped


def registration_date_to_utc(
    registration_date: str,
    source_timezone: tzinfo | None,
) -> datetime | None:
    timestamp = registration_date.strip()
    if not _REGISTRATION_DATETIME.fullmatch(timestamp):
        return None
    try:
        parsed = isoparse(timestamp)
        if parsed.tzinfo is None:
            return unambiguous_utc(parsed, source_timezone)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


class RegScheduledTask(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "RegScheduledTask",
            "Get scheduled tasks from the Software hive",
            accepts_recovered_registry=True,
            accepts_source_timezone=True,
        )

    def parse(
        self,
        input_files: List[BatchEntry],
        plugin_file: str,
    ) -> RunReport:
        plugin_config = PluginConfiguration.load(plugin_file)
        report = RunReport()

        for snapshot, batch in group_scheduled_task_inputs(input_files).items():
            for entry, timezone_info in batch_entry_timezones(
                batch.software_entries, batch.system_entries, snapshot, report
            ):
                self.parse_software(entry, plugin_config, timezone_info, report)

        return report

    def parse_software(
        self,
        entry: BatchEntry,
        plugin_config: PluginConfiguration,
        timezone_info: tzinfo | None,
        report: RunReport,
    ) -> None:
        key_paths = [
            "\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache",
            "\\HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Schedule",
        ]

        try:
            reg = Registry.load(entry.file, "\\HKLM\\SOFTWARE")
        except Exception as e:
            report.add_error(f"{e}")
            return

        with Output(
            entry.run_config,
            plugin_config,
            entry.metadata,
        ) as output:
            try:
                for key_path in key_paths:
                    keys, errors = reg.glob_keys(key_path)
                    report.add_errors(errors)

                    for key in keys:
                        self.parse_key(output, key, report, timezone_info)

            except Exception as e:
                report.add_error(f"{e}")

            report.add_output_report(output.get_report())

    def parse_key(
        self,
        output: Output,
        task_cache_key: RegKey,
        report: RunReport,
        timezone_info: tzinfo | None,
    ):
        tasks = task_cache_key.sub_key("Tasks")

        if not tasks:
            return

        children, errors = tasks.sub_keys()
        report.add_errors(errors)
        for task in children:
            path_tree = task.value_data("Path")
            if path_tree:
                tree = task_cache_key.sub_path("Tree" + path_tree)
            else:
                tree = None

            tuple = Record()

            tuple.add("guid", value(normalize_guid(task.name)))

            author = task.value_data("Author")
            tuple.add("author", value(author))

            data = task.value_data("Data")
            tuple.add("data", value(data))

            registration_date_local = task.value_data("Date")
            if isinstance(registration_date_local, str) and registration_date_local:
                tuple.add(
                    "registration_date_raw", Value.String(registration_date_local)
                )
                registration_date = registration_date_to_utc(
                    registration_date_local,
                    timezone_info,
                )
                tuple.add("registration_date_local", value(registration_date))

            task_description = task.value_data("Description")
            tuple.add("task_description", value(task_description))

            documentation = task.value_data("Documentation")
            tuple.add("documentation", value(documentation))

            dyninfo_dispatcher = task.value("DynamicInfo")
            if dyninfo_dispatcher:
                process_dyninfo(dyninfo_dispatcher, tuple)

            hash = task.value_data("Hash")

            if hash and isinstance(hash, bytes):
                tuple.add("hash", Value.String(hash.hex()))

            task_path = task.value_data("Path")
            tuple.add("task", value(task_path))

            schema = task.value_data("Schema")
            if schema:
                tuple.add("schema", value(int(schema)))

            sd = task.value_data("SecurityDescriptor")
            if sd:
                security_descriptor = SecurityDescriptor()
                security_descriptor.from_string(sd)
                tuple.add(
                    "security_descriptor", Value.Object(security_descriptor.to_record())
                )

            source = task.value_data("Source")
            tuple.add("source", value(source))

            trigger = task.value_data("Trigger")
            tuple.add("trigger", value(trigger))

            uri = task.value_data("URI")
            tuple.add("uri", value(uri))

            version = task.value_data("Version")
            tuple.add("version", value(version))

            actions_data = task.value_data("Actions")
            actions: List[Value] = []
            if isinstance(actions_data, bytes) and actions_data:
                stream = BytesIO(actions_data)
                try:
                    version = int.from_bytes(_read_exact(stream, 2), "little")
                    if version >= 2:
                        _read_action_string(stream)  # Principal context
                    while stream.tell() < len(actions_data):
                        actions.append(Value.Object(_read_task_action(stream, version)))
                except ValueError as error:
                    report.add_error(f"{task.path}: {error}")

            if actions:
                tuple.add("actions", Value.Array(actions))

            boot = task_cache_key.sub_path(f"Boot\\{task.name}")
            if boot:
                tuple.add("boot", Value.Object(boot.to_record()))

            logon = task_cache_key.sub_path(f"Logon\\{task.name}")
            if logon:
                tuple.add("logon", Value.Object(logon.to_record()))

            maintenance = task_cache_key.sub_path(f"Maintenance\\{task.name}")
            if maintenance:
                tuple.add("maintenance", Value.Object(maintenance.to_record()))

            plain = task_cache_key.sub_path(f"Plain\\{task.name}")
            if plain:
                tuple.add("plain", Value.Object(plain.to_record()))

            if tree:
                tuple.add("tree", Value.Object(tree.to_record()))

            tuple.add("key_path", value(task.path))
            tuple.add("key_modif_time", value(task.mtime))
            tuple.add(
                "key_security", Value.Object(task.security_descriptor.to_record())
            )

            output.write(tuple)


def _read_exact(stream: BytesIO, size: int) -> bytes:
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Truncated scheduled task action")
    return data


def _read_action_string(stream: BytesIO) -> str:
    size = int.from_bytes(_read_exact(stream, 4), "little")
    return _read_exact(stream, size).decode("utf-16-le")


def _read_task_action(stream: BytesIO, version: int | None) -> Record:
    kind = int.from_bytes(_read_exact(stream, 2), "little")
    record = Record()
    if action_id := _read_action_string(stream):
        record.add("action_id", Value.String(action_id))

    if kind == 0x6666:
        record.add("action_type", Value.String("Exec"))
        fields = ("exec_command", "exec_arguments", "exec_working_dir")
    elif kind == 0x7777:
        record.add("action_type", Value.String("ComHandler"))
        class_id = UUID(bytes_le=_read_exact(stream, 16))
        record.add("com_classid", Value.String(str(class_id)))
        fields = ("com_data",)
    elif kind == 0x8888:
        record.add("action_type", Value.String("SendEmail"))
        fields = (
            "email_from",
            "email_to",
            "email_cc",
            "email_bcc",
            "email_replyto",
            "email_server",
            "email_subject",
            "email_body",
        )
    elif kind == 0x9999:
        record.add("action_type", Value.String("ShowMessage"))
        fields = ("message_body", "message_title")
    else:
        raise ValueError(f"Unknown scheduled task action type {kind:#06x}")

    for field in fields:
        if text := _read_action_string(stream):
            record.add(field, Value.String(text))

    if kind == 0x6666 and version is not None and version >= 3:
        _read_exact(stream, 2)  # Action flags
    elif kind == 0x8888:
        count = int.from_bytes(_read_exact(stream, 4), "little")
        attachments = []
        for _ in range(count):
            if attachment := _read_action_string(stream):
                attachments.append(Value.String(attachment))
        if attachments:
            record.add("email_attachments", Value.Array(attachments))
        if version is not None:
            header_count = int.from_bytes(_read_exact(stream, 4), "little")
            for _ in range(header_count):
                _read_action_string(stream)  # Header name
                _read_action_string(stream)  # Header value
    return record


def decode_task_action(data: bytes) -> Record:
    return _read_task_action(BytesIO(data), None)


def process_dyninfo(reg_value: RegValue, record: Record):
    """Dispatch the content of the DynamicInfo key"""
    dyninfo = reg_value.data()
    creation_date = int.from_bytes(dyninfo[0x4:0xC], byteorder="little", signed=False)
    if creation_date:
        record.add("creation_date", Value.Date(filetime_to_utc(creation_date)))

    last_run_launch_date = int.from_bytes(
        dyninfo[0xC:0x14], byteorder="little", signed=False
    )
    if last_run_launch_date:
        record.add(
            "last_run_launch_date", Value.Date(filetime_to_utc(last_run_launch_date))
        )
    # version = NT6.0 ou NT6.1
    if len(dyninfo) == 0x1C:
        last_run_exit_code = int.from_bytes(
            dyninfo[0x14:0x18], byteorder="little", signed=False
        )
        record.add("last_run_exit_code", Value.Int(last_run_exit_code))
    # version > NT6.1
    if len(dyninfo) == 0x24:
        last_run_exit_date = int.from_bytes(
            dyninfo[0x1C:0x24], byteorder="little", signed=False
        )
        if last_run_exit_date:
            record.add(
                "last_run_exit_date", Value.Date(filetime_to_utc(last_run_exit_date))
            )

        last_run_exit_code = int.from_bytes(
            dyninfo[0x18:0x1C], byteorder="little", signed=False
        )
        record.add("last_run_exit_code", Value.Int(last_run_exit_code))
