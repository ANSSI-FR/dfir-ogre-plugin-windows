"""Read Windows Defender DetectionHistory records."""

from io import SEEK_CUR, SEEK_END
from struct import Struct
from typing import BinaryIO
from uuid import UUID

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

from ..common import filetime_to_utc

_VALUE_HEADER = Struct("<II")
_UINT32 = 0x06
_UINT64 = 0x08
_FILETIME = 0x0A
_TEXT = 0x15
_GUID = 0x1E
_BLOB = 0x28
_VERSION_PREFIX = "Magic.Version:"
_VERSION = "1.2"
_FIXED_SIZES = {0x00: 4, 0x05: 4, _UINT32: 4, _UINT64: 8, _FILETIME: 8, _GUID: 16}


class _Values:
    """Consume length/type/value fields with padding to an eight-byte boundary."""

    def __init__(self, source: BinaryIO):
        self.source = source
        self.size = source.seek(0, SEEK_END)
        source.seek(0)

    @property
    def remaining(self) -> int:
        return self.size - self.source.tell()

    def read(
        self, kind: int, *, skip: bool = False, length: int | None = None
    ) -> bytes:
        offset = self.source.tell()
        header = self.source.read(_VALUE_HEADER.size)
        if len(header) != _VALUE_HEADER.size:
            raise ValueError(f"value header exceeds file bounds at offset {offset}")
        size, actual_kind = _VALUE_HEADER.unpack(header)
        padding = -size % 8
        if size + padding > self.remaining:
            raise ValueError(f"value exceeds file bounds at offset {offset}")
        if actual_kind != kind:
            raise ValueError(
                f"expected value type {kind:#x} at offset {offset}, found {actual_kind:#x}"
            )
        expected_size = length if length is not None else _FIXED_SIZES.get(kind)
        if expected_size is not None and size != expected_size:
            raise ValueError(
                f"expected value size {expected_size} at offset {offset}, found {size}"
            )
        if skip:
            self.source.seek(size + padding, SEEK_CUR)
            return b""
        data = self.source.read(size)
        if len(data) != size:
            raise ValueError(f"value exceeds file bounds at offset {offset}")
        self.source.seek(padding, SEEK_CUR)
        return data

    def skip(self, *kinds: int) -> None:
        for kind in kinds:
            self.read(kind, skip=True)

    def uint32(self) -> int:
        return int.from_bytes(self.read(_UINT32), "little")

    def text(self) -> str:
        return self.read(_TEXT).decode("utf-16-le").removesuffix("\0")


def _read_resources(values: _Values, count: int) -> list[Value]:
    # Each resource needs at least six value headers even before its payloads.
    if count > values.remaining // (6 * _VALUE_HEADER.size):
        raise ValueError("resource count exceeds file bounds")
    resources = []
    for _ in range(count):
        if values.text() != _VERSION_PREFIX + _VERSION:
            raise ValueError("unsupported DetectionHistory resource version")
        kind = values.text()
        location = values.text()
        values.skip(_UINT32)
        blob_length = values.uint32()
        values.read(_BLOB, skip=True, length=blob_length)
        resource = Record()
        resource.add("type", Value.String(kind))
        resource.add("location", Value.String(location))
        resources.append(Value.Object(resource))
    return resources


def _parse_detection(source: BinaryIO) -> Record:
    # Section layout: https://github.com/cert-orangecyberdefense/wddh-parser/blob/master/doc.md
    values = _Values(source)
    values.skip(_UINT64)
    detection_id = str(UUID(bytes_le=values.read(_GUID)))
    threat_name = values.text()
    has_header_version = threat_name.startswith(_VERSION_PREFIX)
    if has_header_version:
        if threat_name != _VERSION_PREFIX + _VERSION:
            raise ValueError(f"unsupported DetectionHistory version {threat_name!r}")
        threat_name = values.text()

    flags = values.uint32()
    values.skip(_UINT32, _UINT32, _UINT32, _UINT32)
    remediation_status = values.uint32()
    extra_flags = values.uint32()
    if extra_flags + 1 > values.remaining // 16:
        raise ValueError("flag count exceeds file bounds")
    for _ in range(extra_flags):
        values.skip(_UINT32)

    resources = _read_resources(values, values.uint32())
    # Skip LastThreatStatusChangeTime and any extra metadata before InitialDetectionTime.
    values.skip(_FILETIME, 0x05, _UINT32, _GUID, _UINT32)
    if flags == 4:
        values.skip(_TEXT, _TEXT, _UINT32, _UINT32, _TEXT, _TEXT)
    values.skip(_UINT32, _TEXT, _UINT32, _TEXT, _UINT32, _UINT32, _UINT32)
    detection_time = int.from_bytes(values.read(_FILETIME), "little")
    values.skip(_UINT32, _FILETIME, _UINT32, 0x00, _UINT32, _TEXT, _UINT32)
    resources.extend(_read_resources(values, values.uint32()))
    values.skip(0x00, _UINT32, _UINT32, _UINT32, _UINT32)
    if values.remaining:
        raise ValueError("unexpected data after DetectionHistory footer")

    record = Record()
    record.add("detection_id", Value.String(detection_id))
    record.add("threat_name", Value.String(threat_name))
    record.add("resources", Value.Array(resources))
    record.add("remediation_status", Value.Int(remediation_status))
    if has_header_version or resources:
        record.add("format_version", Value.String(_VERSION))
    if detection_time:
        record.add("detection_time", Value.Date(filetime_to_utc(detection_time)))
    return record


class DefenderDetectionHistory(OgrePlugin):
    def description(self) -> PluginDescription:
        return PluginDescription(
            "DefenderDetectionHistory",
            "Parse Microsoft Defender DetectionHistory files",
        )

    def parse(
        self,
        input_file: str,
        plugin_file: str,
        run_config: RunConfiguration,
        metadata: Metadata,
    ) -> RunReport:
        report = RunReport()
        output = None
        try:
            plugin_config = PluginConfiguration.load(plugin_file)
            with open(input_file, "rb") as source:
                record = _parse_detection(source)
            with Output(run_config, plugin_config, metadata) as output:
                output.write(record)
        except Exception as error:
            report.add_error(f"DefenderDetectionHistory: {error}")
        finally:
            if output is not None:
                report.add_output_report(output.get_report())
        return report
