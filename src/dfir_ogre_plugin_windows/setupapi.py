"""Device installation sections from modern Windows SetupAPI logs."""

import codecs
import re
from dataclasses import dataclass
from datetime import datetime
from io import TextIOWrapper
from typing import Iterator


_HEADER = re.compile(r"^>>>\s+\[(.+)\]$")
_DEVICE_INSTALL = re.compile(
    r"^(Device Install)(?: \(([^)]*)\))? - (.+)$", re.IGNORECASE
)
_TIMESTAMP = r"\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?"
_START = re.compile(
    rf"^>>>\s+(?:Section start\s+(?P<first>{_TIMESTAMP})|"
    rf"(?P<last>{_TIMESTAMP}):?\s+Section start)\.?$",
    re.IGNORECASE,
)
_END = re.compile(
    rf"^<<<\s+(?:Section end\s+(?P<first>{_TIMESTAMP})|"
    rf"\[(?P<last>{_TIMESTAMP}):?\s+Section end\])\.?$",
    re.IGNORECASE,
)
_EXIT = re.compile(r"^<<<\s+\[Exit status\s*([:(])\s*(.+)\]$", re.IGNORECASE)


@dataclass
class DeviceInstall:
    device_instance_id: str
    reason: str | None
    source_line: int
    start: datetime | None = None
    end: datetime | None = None
    exit_status: str | None = None


def _section_time(match: re.Match[str]) -> datetime | None:
    try:
        return datetime.fromisoformat(
            (match["first"] or match["last"]).replace("/", "-")
        )
    except ValueError:
        return None


def iter_device_installs(path: str) -> Iterator[DeviceInstall]:
    with open(path, "rb") as stream:
        prefix = stream.read(3)
        stream.seek(0)
        encoding = "cp1252"
        if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            encoding = "utf-16"
        elif prefix.startswith(codecs.BOM_UTF8):
            encoding = "utf-8-sig"
        with TextIOWrapper(stream, encoding=encoding, errors="replace") as log:
            section = None
            for number, line in enumerate(log, 1):
                line = line.rstrip()
                if header := _HEADER.fullmatch(line):
                    if section is not None:
                        yield section
                    match = _DEVICE_INSTALL.fullmatch(header[1])
                    section = (
                        DeviceInstall(match[3], match[2], number) if match else None
                    )
                elif section is not None:
                    if start := _START.fullmatch(line):
                        section.start = _section_time(start)
                    elif end := _END.fullmatch(line):
                        section.end = _section_time(end)
                    elif status := _EXIT.fullmatch(line):
                        section.exit_status = (
                            status[2].removesuffix(")")
                            if status[1] == "("
                            else status[2]
                        )
                        yield section
                        section = None
            if section is not None:
                yield section
