"""Read indexed event subscriptions from an offline WMI repository."""

import re
from collections.abc import Iterator
from contextlib import ExitStack
from os import fstat
from typing import BinaryIO

from dfir_ogre_common import (
    BatchEntry,
    OgreBatchedPlugin,
    Output,
    PluginConfiguration,
    PluginDescription,
    Record,
    RunReport,
    Value,
)
from dissect.cim import cim
from dissect.cim.c_cim import CIM_TYPES, DATA_PAGE_SIZE, INDEX_PAGE_SIZE, CimType, c_cim
from dissect.cim.classes import ClassDefinition, ClassInstanceProperty
from dissect.cim.index import Key
from dissect.cim.mappings import MappingEntry
from dissect.cim.utils import is_xp_mapping

from .common import value
from .windows_store import group_windows_stores, store_entry_basename

_REPOSITORY_FILES = {"index.btr", "objects.data"}
_XP_FILES = {"index.map", "objects.map", "mapping.ver"}
_MAPPING_NAME = re.compile(r"mapping[0-9]+\.map")
_OBJECT_KINDS = {
    "__eventfilter": "event_filter",
    "__eventconsumer": "event_consumer",
    "__filtertoconsumerbinding": "filter_consumer_binding",
}


def _read_mapping_header(stream: BinaryIO, xp: bool = False):
    header = c_cim.mapping_header_xp(stream) if xp else c_cim.mapping_header(stream)
    if header.signature != 0xABCD or not header.version:
        raise ValueError("invalid WMI mapping header")
    return header


def _skip_mapping_table(stream: BinaryIO, entry_count: int, entry_size: int) -> None:
    stream.seek(entry_count * entry_size, 1)
    free_entries = c_cim.uint32(stream)
    stream.seek(free_entries * 4, 1)


def _mapping_tables(
    stream: BinaryIO, objects_header: c_cim.mapping_header
) -> tuple[tuple[c_cim.mapping_header, int], ...]:
    """Return each validated mapping header and the offset of its page entries."""
    if is_xp_mapping(objects_header):
        stream.seek(0)
        xp_header = _read_mapping_header(stream, xp=True)
        _skip_mapping_table(stream, xp_header.mapping_entry_count, 4)
        if c_cim.uint32(stream) != 0xDCBA:
            raise ValueError("invalid WMI mapping layout")
        raise NotImplementedError("unsupported_format: WMI repository version 2.1")

    objects_offset = stream.tell()
    entry_size = len(c_cim.mapping_entry)
    _skip_mapping_table(stream, objects_header.mapping_entry_count, entry_size)
    if c_cim.uint32(stream) != 0xDCBA:
        raise ValueError("invalid WMI objects mapping footer")
    index_header = _read_mapping_header(stream)
    if index_header.version != objects_header.version:
        raise ValueError("objects and index mapping sequence numbers differ")
    if (index_header.first_id, index_header.second_id) != (
        objects_header.first_id,
        objects_header.second_id,
    ):
        raise ValueError("objects and index mapping identifiers differ")

    index_offset = stream.tell()
    # Some modern repositories omit the index mapping footer.
    _skip_mapping_table(stream, index_header.mapping_entry_count, entry_size)
    if stream.tell() > fstat(stream.fileno()).st_size:
        raise ValueError("truncated WMI index mapping")
    return (objects_header, objects_offset), (index_header, index_offset)


class _IndexedCIM(cim.CIM):
    def get_class_definition(self, key: Key) -> ClassDefinition:
        # Enumerating classes already yields the object's physical reference.
        if key.is_data_reference:
            return ClassDefinition(self, self.objects.get(key))
        return super().get_class_definition(key)


def _open_repository(files: dict[str, BatchEntry], stack: ExitStack) -> cim.CIM:
    mappings = {}
    for name, entry in files.items():
        if _MAPPING_NAME.fullmatch(name):
            stream = stack.enter_context(open(entry.file, "rb"))
            try:
                mappings[name] = (_read_mapping_header(stream), stream)
            except (EOFError, ValueError, cim.Error) as error:
                raise ValueError(
                    f"invalid {name.upper()}: {error or 'truncated mapping'}"
                ) from error

    versions = {
        "2.1" if is_xp_mapping(header) else "2.2" for header, _ in mappings.values()
    }
    if len(versions) > 1 or ("2.2" in versions and files.keys() & _XP_FILES):
        raise ValueError("mixed WMI mapping formats")
    if not mappings:
        if files.keys() & _XP_FILES:
            raise NotImplementedError("unsupported_format: WMI repository version 2.1")
        raise ValueError("missing MAPPING*.MAP")

    # Modern repositories keep successive mapping generations with a sequence
    # number in each header. Dissect selects the highest sequence number.
    sequence = max(header.version for header, _ in mappings.values())
    current = [
        name for name, (header, _) in mappings.items() if header.version == sequence
    ]
    if len(current) != 1:
        raise ValueError(f"ambiguous mapping for sequence {sequence}")
    name = current[0]
    header, mapping = mappings[name]
    try:
        objects_table, index_table = _mapping_tables(mapping, header)
    except (EOFError, ValueError, cim.Error) as error:
        raise ValueError(
            f"invalid {name.upper()}: {error or 'truncated mapping'}"
        ) from error
    for name in ("objects.data", "index.btr"):
        if name not in files:
            raise ValueError(f"missing {name.upper()}")
    objects = stack.enter_context(open(files["objects.data"].file, "rb"))
    index = stack.enter_context(open(files["index.btr"].file, "rb"))
    for stream, (table, offset), page_size, name in (
        (objects, objects_table, DATA_PAGE_SIZE, "OBJECTS.DATA"),
        (index, index_table, INDEX_PAGE_SIZE, "INDEX.BTR"),
    ):
        pages, partial = divmod(fstat(stream.fileno()).st_size, page_size)
        if not pages or partial or not table.physical_page_count:
            raise ValueError(f"{name} size does not match the current mapping")
        # A mapping can reserve trailing pages that were never written.
        if pages < table.physical_page_count:
            mapping.seek(offset)
            for _ in range(table.mapping_entry_count):
                entry = MappingEntry(c_cim.mapping_entry(mapping))
                if entry.is_mapped and entry.page_number >= pages:
                    raise ValueError(
                        f"{name} is missing mapped page {entry.page_number} "
                        f"(file contains {pages} pages)"
                    )
    mapping.seek(0)
    return _IndexedCIM(index, objects, [mapping])


def _namespace_classes(namespace: cim.Namespace) -> Iterator[tuple[str, cim.Class]]:
    classes = {class_.name.casefold(): class_ for class_ in namespace.classes}
    for class_ in classes.values():
        name = class_.name.casefold()
        parent = class_.super_class_name.casefold()
        object_kind = _OBJECT_KINDS.get(name)
        seen = {name}
        while parent and parent not in seen:
            # Only consumers have subscription records in derived classes.
            if parent == "__eventconsumer":
                object_kind = _OBJECT_KINDS[parent]
            seen.add(parent)
            ancestor = classes.get(parent)
            parent = ancestor.super_class_name.casefold() if ancestor else ""
        if object_kind and not parent:
            yield object_kind, class_


def _object_path(namespace: str, class_name: str, keys: dict) -> str | None:
    if not keys:
        return None
    parts = []
    for name, data in keys.items():
        if isinstance(data, str):
            escaped = data.replace("\\", "\\\\").replace('"', '\\"')
            data = f'"{escaped}"'
        elif isinstance(data, bool):
            data = str(data).upper()
        elif not isinstance(data, (int, float)):
            return None
        parts.append(f"{name}={data}")
    return f"{namespace}:{class_name}.{','.join(parts)}"


def _scalar_value(data: CimType) -> Value:
    if isinstance(data, int) and data >= 2**63:
        return Value.UInt(data)
    return value(data)


def _property_value(prop: ClassInstanceProperty) -> Value:
    data = prop.value
    if not isinstance(data, list):
        return _scalar_value(data)

    if prop.type.type in (CIM_TYPES.STRING, CIM_TYPES.REFERENCE, CIM_TYPES.DATETIME):
        # Dissect returns offsets into the data region where the array was stored.
        region = prop.class_instance.data
        if prop.is_default_value:
            for ancestor in reversed(prop.class_instance.class_.derivation):
                if not ancestor.property_default_values.state[prop.index].is_inherited:
                    region = ancestor.class_definition.property_data
                    break
        return Value.Array([Value.String(region.get_string(offset)) for offset in data])
    return Value.Array([_scalar_value(item) for item in data])


def _instance_record(
    namespace: str, class_name: str, instance: cim.Instance, object_kind: str
) -> Record:
    record = Record()
    record.add("object_kind", Value.String(object_kind))
    record.add("namespace", Value.String(namespace))
    record.add("class_name", Value.String(class_name))
    record.add("format_version", Value.String("2.2"))
    record.add("allocation_state", Value.String("active"))
    if path := _object_path(namespace, class_name, instance.key):
        record.add("object_path", Value.String(path))

    properties = Record()
    for name, prop in instance.properties.items():
        if prop.is_initialized:
            properties.add(name, _property_value(prop))
            if object_kind == "filter_consumer_binding" and isinstance(prop.value, str):
                if name.casefold() == "filter":
                    record.add("filter_reference", Value.String(prop.value))
                elif name.casefold() == "consumer":
                    record.add("consumer_reference", Value.String(prop.value))
    record.add("properties", Value.Object(properties))
    return record


class WmiRepository(OgreBatchedPlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "WmiRepository", "Read offline WMI event subscriptions"
        )

    def parse(self, input_files: list[BatchEntry], plugin_file: str) -> RunReport:
        config = PluginConfiguration.load(plugin_file)
        report = RunReport()
        for entries in group_windows_stores(input_files, report):
            files = {}
            source = entries[0].metadata.original_filename or entries[0].file
            try:
                for entry in entries:
                    name = store_entry_basename(entry)
                    if name in _REPOSITORY_FILES | _XP_FILES or _MAPPING_NAME.fullmatch(
                        name
                    ):
                        if name in files:
                            raise ValueError(f"duplicate {name.upper()}")
                        files[name] = entry
                if files:
                    self._parse_store(files, config, report)
            except Exception as error:
                report.add_error(f"WMI repository {source!r}: {error}")
        return report

    @staticmethod
    def _parse_store(
        files: dict[str, BatchEntry], config: PluginConfiguration, report: RunReport
    ) -> None:
        with ExitStack() as stack:
            repository = _open_repository(files, stack)
            source = files["objects.data"]
            output = stack.enter_context(
                Output(
                    source.run_config, config, source.metadata, "wmi_repository_object"
                )
            )
            namespaces = [repository.root]
            seen = set()
            while namespaces:
                namespace = namespaces.pop()
                name = namespace.name.casefold()
                if name in seen:
                    continue
                seen.add(name)
                try:
                    namespaces.extend(namespace.namespaces)
                    for object_kind, class_ in _namespace_classes(namespace):
                        try:
                            for instance in class_.instances:
                                output.write(
                                    _instance_record(
                                        namespace.name,
                                        class_.name,
                                        instance,
                                        object_kind,
                                    )
                                )
                        except Exception as error:
                            report.add_error(
                                f"WMI {namespace.name}:{class_.name}: {error}"
                            )
                except Exception as error:
                    report.add_error(f"WMI namespace {namespace.name}: {error}")
            report.add_output_report(output.get_report())
