"""Read Task Scheduler 1.0 files using the layout in MS-TSCH section 2.4."""

from struct import Struct, unpack_from
from typing import Any


_APPLICATION_NAME_START = 70  # Fixed-length data and the running instance count.
_PRODUCT_VERSIONS = {
    0x0400,
    0x0500,
    0x0501,
    0x0502,
    0x0600,
    0x0601,
    0x0602,
    0x0603,
    0x0A00,
}
_TASK_FLAG_DISABLED = 0x0004
_TASK_FLAG_HIDDEN = 0x0200
_JOB_SIGNATURE_SIZE = 68

_TRIGGER = Struct("<H2x8H4I8s4x")
_TRIGGER_TYPES = {
    0: "TimeTrigger",
    1: "CalendarTrigger",
    2: "CalendarTrigger",
    3: "CalendarTrigger",
    4: "CalendarTrigger",
    5: "IdleTrigger",
    6: "BootTrigger",
    7: "LogonTrigger",
}
_TRIGGER_HAS_END_DATE = 0x01
_TRIGGER_STOP_AT_DURATION_END = 0x02
_TRIGGER_DISABLED = 0x04


def _read_sized(
    data: bytes, offset: int, limit: int, name: str, unit: int = 1
) -> tuple[int, int]:
    start = offset + 2
    if start > limit:
        raise ValueError(f"truncated .job {name} length")
    (count,) = unpack_from("<H", data, offset)
    end = start + count * unit
    if end > limit:
        raise ValueError(f"truncated .job {name}")
    return start, end


def _parse_trigger(data: bytes, offset: int) -> dict[str, Any]:
    (
        size,
        year,
        month,
        day,
        end_year,
        end_month,
        end_day,
        hour,
        minute,
        duration,
        interval,
        flags,
        kind,
        specific,
    ) = _TRIGGER.unpack_from(data, offset)
    if size != _TRIGGER.size:
        raise ValueError(f"invalid .job trigger size {size} at offset {offset}")

    fields = {"Enabled": "false" if flags & _TRIGGER_DISABLED else "true"}
    if year or month or day:
        start = f"{year:04d}-{month:02d}-{day:02d}"
        if kind <= 4:
            fields["StartBoundary"] = f"{start}T{hour:02d}:{minute:02d}"
        else:
            fields["BeginDate"] = start
    if flags & _TRIGGER_HAS_END_DATE:
        fields["EndBoundary"] = f"{end_year:04d}-{end_month:02d}-{end_day:02d}"
    if duration or interval:
        fields.update(MinutesDuration=str(duration), MinutesInterval=str(interval))
    if flags & _TRIGGER_STOP_AT_DURATION_END:
        fields["StopAtDurationEnd"] = "true"

    if kind == 1:
        (days_interval,) = unpack_from("<H", specific)
        fields["DaysInterval"] = str(days_interval)
    elif kind == 2:
        weeks_interval, days_mask = unpack_from("<HH", specific)
        fields.update(
            WeeksInterval=str(weeks_interval), DaysOfWeekMask=f"{days_mask:#06x}"
        )
    elif kind == 3:
        days_mask, months_mask = unpack_from("<IH", specific)
        fields.update(
            DaysOfMonthMask=f"{days_mask:#010x}", MonthsMask=f"{months_mask:#06x}"
        )
    elif kind == 4:
        which_week, days_mask, months_mask = unpack_from("<HHH", specific)
        fields.update(
            WeekOfMonth=str(which_week),
            DaysOfWeekMask=f"{days_mask:#06x}",
            MonthsMask=f"{months_mask:#06x}",
        )
    elif kind not in _TRIGGER_TYPES:
        fields.update(
            TriggerType=f"{kind:#010x}",
            TriggerFlags=f"{flags:#010x}",
            StartHour=str(hour),
            StartMinute=str(minute),
            TriggerData=specific.hex(),
        )

    return {
        "type": _TRIGGER_TYPES.get(kind, "Unknown"),
        "fields": [{"name": name, "text": value} for name, value in fields.items()],
    }


def has_legacy_task_header(data: bytes) -> bool:
    if len(data) < 4:
        return False
    product, version = unpack_from("<HH", data)
    return product in _PRODUCT_VERSIONS and version == 1


def parse_legacy_task(data: bytes) -> dict[str, Any]:
    """Return the supported fields of a version 1 .job definition."""
    if len(data) < _APPLICATION_NAME_START:
        raise ValueError("truncated .job header")
    product, version = unpack_from("<HH", data)
    if version != 1:
        raise ValueError(f"unsupported .job file version {version:#06x}")
    if product not in _PRODUCT_VERSIONS:
        raise ValueError(f"unsupported .job product version {product:#06x}")

    application_offset, trigger_offset = unpack_from("<HH", data, 20)
    if not _APPLICATION_NAME_START <= application_offset < trigger_offset:
        raise ValueError(f"invalid .job application name offset {application_offset}")
    if trigger_offset + 2 > len(data):
        raise ValueError(f"invalid .job trigger offset {trigger_offset}")

    action = {"type": "Exec"}
    offset = application_offset
    for key, name in (
        ("command", "application name"),
        ("arguments", "parameters"),
        ("working_directory", "working directory"),
        (None, "author"),
        (None, "comment"),
    ):
        start, offset = _read_sized(data, offset, trigger_offset, name, unit=2)
        if start == offset:
            continue
        if data[offset - 2 : offset] != b"\x00\x00":
            raise ValueError(f"unterminated .job {name}")
        try:
            value = data[start : offset - 2].decode("utf-16-le")
        except UnicodeDecodeError as error:
            raise ValueError(f"invalid UTF-16 in .job {name}") from error
        if "\0" in value:
            raise ValueError(f"embedded terminator in .job {name}")
        if key is not None:
            action[key] = value

    for name in ("user data", "reserved data"):
        _, offset = _read_sized(data, offset, trigger_offset, name)
    if offset != trigger_offset:
        raise ValueError(
            f"invalid .job trigger offset {trigger_offset}, expected {offset}"
        )

    start = trigger_offset + 2
    (count,) = unpack_from("<H", data, trigger_offset)
    end = start + count * _TRIGGER.size
    if end > len(data):
        raise ValueError("truncated .job trigger array")
    if len(data) - end not in (0, _JOB_SIGNATURE_SIZE):
        raise ValueError("invalid .job optional signature length")

    (flags,) = unpack_from("<I", data, 48)
    return {
        "format": "job",
        "enabled": not bool(flags & _TASK_FLAG_DISABLED),
        "hidden": bool(flags & _TASK_FLAG_HIDDEN),
        "actions": [action] if "command" in action else [],
        "triggers": [
            _parse_trigger(data, offset) for offset in range(start, end, _TRIGGER.size)
        ],
    }
