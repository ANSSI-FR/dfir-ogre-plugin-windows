import re
from datetime import datetime, timezone
from xml.etree import ElementTree

from dateutil.parser import isoparse
from dfir_ogre_common import (
    BatchEntry,
    Metadata,
    OgreBatchedPlugin,
    OgrePlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    RunConfiguration,
    RunReport,
    Value,
)

from dfir_ogre_plugin_windows.common import value
from .job import (
    has_legacy_task_header,
    parse_legacy_task,
)

TASK_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
MAX_TASK_BYTES = 4 * 1024 * 1024
MAX_XML_DEPTH = 64
MAX_XML_ELEMENTS = 16_384
XML_PREFIXES = (b"<", b"\x00<", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")
REGISTRATION_DATETIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
    r"(?:Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))"
)

ACTION_FIELDS = {
    "Exec": {
        "Command": "command",
        "Arguments": "arguments",
        "WorkingDirectory": "working_directory",
    },
    "ComHandler": {"ClassId": "class_id"},
}
PRINCIPAL_FIELDS = {
    "UserId": "user_id",
    "GroupId": "group_id",
    "LogonType": "logon_type",
    "RunLevel": "run_level",
}


class _TaskTreeBuilder(ElementTree.TreeBuilder):
    def __init__(self) -> None:
        super().__init__()
        self.depth = 0
        self.elements = 0

    def start(self, tag: str, attrs: dict[str, str]) -> ElementTree.Element:
        self.depth += 1
        self.elements += 1
        if self.depth > MAX_XML_DEPTH:
            raise ValueError(f"XML exceeds the depth limit of {MAX_XML_DEPTH}")
        if self.elements > MAX_XML_ELEMENTS:
            raise ValueError(f"XML exceeds the element limit of {MAX_XML_ELEMENTS}")
        return super().start(tag, attrs)

    def end(self, tag: str) -> ElementTree.Element:
        self.depth -= 1
        return super().end(tag)

    def doctype(self, name: str, pubid: str | None, system: str | None) -> None:
        raise ValueError("DOCTYPE declarations are prohibited in task XML")


def _xml_details(element: ElementTree.Element) -> dict:
    details = {}
    if element.attrib:
        details["attributes"] = [
            {"name": name, "value": text} for name, text in element.attrib.items()
        ]
    if element.text and (not len(element) or element.text.strip()):
        details["text"] = element.text
    if len(element):
        details["fields"] = []
        for child in element:
            field = {"name": child.tag.removeprefix(TASK_NS), **_xml_details(child)}
            if child.tail and child.tail.strip():
                field["tail"] = child.tail
            details["fields"].append(field)
    return details


def _xml_entry(element: ElementTree.Element) -> dict:
    return {"type": element.tag.removeprefix(TASK_NS), **_xml_details(element)}


def _named_values(element: ElementTree.Element, names: dict[str, str]) -> dict:
    fields = {}
    for tag, name in names.items():
        text = element.findtext(TASK_NS + tag)
        if text is not None:
            fields[name] = text
    return fields


def _xml_action(element: ElementTree.Element) -> dict:
    action = _xml_entry(element)
    action.update(_named_values(element, ACTION_FIELDS.get(action["type"], {})))
    return action


def _registration_date(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    timestamp = raw.strip()
    if not REGISTRATION_DATETIME.fullmatch(timestamp):
        return None
    try:
        return isoparse(timestamp).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _xml_boolean(raw: str | None) -> bool | None:
    if raw is None:
        return None
    return {"false": False, "0": False, "true": True, "1": True}.get(raw.strip())


def _parse_xml_task(payload: bytes) -> dict:
    parser = ElementTree.XMLParser(target=_TaskTreeBuilder())
    try:
        task = ElementTree.fromstring(payload, parser=parser)
    except (ElementTree.ParseError, LookupError) as error:
        raise ValueError(f"Invalid task XML: {error}") from error
    if task.tag != TASK_NS + "Task":
        raise ValueError("Unexpected task XML root or namespace")

    date_raw = task.findtext(f"{TASK_NS}RegistrationInfo/{TASK_NS}Date")
    principal = task.find(f"{TASK_NS}Principals/{TASK_NS}Principal")
    return {
        "task_uri": task.findtext(f"{TASK_NS}RegistrationInfo/{TASK_NS}URI"),
        "format": "xml",
        "principal": (
            {**_xml_details(principal), **_named_values(principal, PRINCIPAL_FIELDS)}
            if principal is not None
            else None
        ),
        "enabled": _xml_boolean(task.findtext(f"{TASK_NS}Settings/{TASK_NS}Enabled")),
        "hidden": _xml_boolean(task.findtext(f"{TASK_NS}Settings/{TASK_NS}Hidden")),
        "actions": [
            _xml_action(action) for action in task.findall(f"{TASK_NS}Actions/*")
        ],
        "triggers": [
            _xml_entry(trigger) for trigger in task.findall(f"{TASK_NS}Triggers/*")
        ],
        "registration_date": _registration_date(date_raw),
        "registration_date_raw": date_raw,
    }


def _record(fields: dict) -> Record:
    record = Record()
    for name, field in fields.items():
        record.add(name, _field_value(field))
    return record


def _field_value(field) -> Value:
    if isinstance(field, dict):
        return Value.Object(_record(field))
    if isinstance(field, list):
        return Value.Array([_field_value(item) for item in field])
    return value(field)


def _is_legacy_job(payload: bytes, source_name: str) -> bool:
    if has_legacy_task_header(payload):
        return True
    # Keep useful binary diagnostics for damaged jobs whose names are known.
    return source_name.casefold().endswith(".job") and not payload.lstrip().startswith(
        XML_PREFIXES
    )


class ScheduledTaskFile(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "ScheduledTaskFile", "Parse Windows scheduled task files"
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        return ScheduledTaskFileBatched().parse(
            [BatchEntry(input_file, run_config, metadata)], plugin_file
        )


class ScheduledTaskFileBatched(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "ScheduledTaskFileBatched", "Parse Windows scheduled task files in a batch"
        )

    def parse(self, input_files: list[BatchEntry], plugin_file: str) -> RunReport:
        report = RunReport()
        try:
            config = PluginConfiguration.load(plugin_file)
        except Exception as error:
            report.add_error(f"ScheduledTaskFile: {error}")
            return report

        for entry in input_files:
            source_name = entry.metadata.original_filename or entry.file
            try:
                with open(entry.file, "rb") as source:
                    payload = source.read(MAX_TASK_BYTES + 1)
                if len(payload) > MAX_TASK_BYTES:
                    raise ValueError(
                        f"Task file exceeds the size limit of {MAX_TASK_BYTES} bytes"
                    )
                if _is_legacy_job(payload, source_name):
                    fields = parse_legacy_task(payload)
                else:
                    fields = _parse_xml_task(payload)
                output = Output(entry.run_config, config, entry.metadata)
                try:
                    with output as writer:
                        writer.write(_record(fields))
                finally:
                    report.add_output_report(output.get_report())
            except Exception as error:
                if entry.metadata.vss:
                    source_name = f"{source_name} (snapshot {entry.metadata.vss})"
                report.add_error(f"ScheduledTaskFile {source_name}: {error}")
        return report
