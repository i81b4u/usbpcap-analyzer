"""Bounded parsing and decoding of USB HID Input report layouts."""

from collections import defaultdict
from dataclasses import dataclass, replace
from typing import Iterator

MAX_DESCRIPTOR = 65535
MAX_REPORT_BITS = 65536
MAX_FIELDS = 4096


@dataclass(frozen=True, slots=True)
class Globals:
    page: int = 0
    minimum: int = 0
    maximum: int = 0
    size: int = 0
    count: int = 0
    report_id: int = 0


@dataclass(frozen=True, slots=True)
class Field:
    offset: int
    width: int
    usage: tuple[int, int] | None
    page: int
    minimum: int
    maximum: int
    relative: bool
    array: bool
    usage_set: tuple[tuple[int, int], ...]
    usage_range: tuple[tuple[int, int], tuple[int, int]] | None
    sensitive: bool

    def decode(self, bits: int) -> dict:
        value = (bits >> self.offset) & ((1 << self.width) - 1)
        if self.minimum < 0 and value >= (1 << (self.width - 1)):
            value -= 1 << self.width
        usage = self.usage
        if self.array:
            index = value - self.minimum
            if 0 <= index < len(self.usage_set):
                usage = self.usage_set[index]
            elif self.usage_range:
                first, last = self.usage_range
                if first[0] == last[0] and 0 <= index <= last[1] - first[1]:
                    usage = first[0], first[1] + index
        return {"bit_offset": self.offset, "bit_width": self.width,
                "usage_page": usage[0] if usage else self.page, "usage": usage[1] if usage else None,
                "value": value, "relative": self.relative, "array": self.array,
                "out_of_range": not self.minimum <= value <= self.maximum}


@dataclass(slots=True)
class ReportDescriptor:
    applications: set[tuple[int, int]]
    report_ids: set[int]
    widths: dict[int, int]
    fields: dict[int, list[Field]]

    def metadata(self) -> dict:
        return {"report_ids": sorted(self.report_ids),
                "application_usages": [{"page": page, "usage": code}
                                       for page, code in sorted(self.applications)]}

    def decode(self, data: bytes, include_keyboard: bool, selected_id: int | None = None) -> dict:
        report_id = None
        if self.report_ids:
            if not data:
                return {"status": "missing_report_id"}
            report_id, data = data[0], data[1:]
        if selected_id is not None and report_id != selected_id:
            return {"status": "unexpected_report_id", "report_id": report_id}
        identifier = report_id or 0
        width = self.widths.get(identifier)
        if width is None:
            return {"status": "unknown_input_report", "report_id": report_id}
        expected = (width + 7) // 8
        if len(data) != expected:
            return {"status": "report_length_mismatch", "report_id": report_id,
                    "expected_data_bytes": expected, "observed_data_bytes": len(data)}
        bits = int.from_bytes(data, "little")
        fields = self.fields.get(identifier, ())
        visible = [item.decode(bits) for item in fields if include_keyboard or not item.sensitive]
        return {"status": "ok", "format": "descriptor_input", "report_id": report_id,
                "fields": visible, "redacted_fields": len(fields) - len(visible)}


def read_items(data: bytes) -> Iterator[tuple[int, int, int, int]]:
    """Yield short items as operation, unsigned value, signed value and width."""
    cursor = 0
    while cursor < len(data):
        prefix = data[cursor]
        cursor += 1
        if prefix == 0xfe:
            if cursor + 2 > len(data) or cursor + 2 + data[cursor] > len(data):
                raise ValueError("truncated HID long item")
            cursor += 2 + data[cursor]
            continue
        size = (0, 1, 2, 4)[prefix & 3]
        if cursor + size > len(data):
            raise ValueError("truncated HID short item")
        raw = data[cursor:cursor + size]
        cursor += size
        yield prefix & 0xfc, int.from_bytes(raw, "little"), int.from_bytes(raw, "little", signed=True), size


def parse_report_descriptor(data: bytes) -> ReportDescriptor:
    """Parse input fields with independent bit offsets per report ID."""
    if not data or len(data) > MAX_DESCRIPTOR:
        raise ValueError("HID descriptor length is outside 1–65535 bytes")
    state = Globals()
    saved: list[Globals] = []
    collections: list[bool] = []
    usages: list[tuple[int, int]] = []
    low = high = None
    alternatives = False
    result = ReportDescriptor(set(), set(), {}, defaultdict(list))
    field_count = 0
    global_names = {0x04: "page", 0x14: "minimum", 0x24: "maximum", 0x74: "size",
                    0x84: "report_id", 0x94: "count"}
    for operation, value, signed, size in read_items(data):
        if operation in global_names:
            if operation == 0x84:
                if not 1 <= value <= 255:
                    raise ValueError("invalid HID report ID")
                result.report_ids.add(value)
            if operation == 0x14 or (operation == 0x24 and state.minimum < 0):
                value = signed
            state = replace(state, **{global_names[operation]: value})
        elif operation == 0xa4:
            saved.append(state)
        elif operation == 0xb4:
            if not saved:
                raise ValueError("unbalanced HID global pop")
            state = saved.pop()
        elif operation in (0x08, 0x18, 0x28):
            usage = (value >> 16, value & 0xffff) if size == 4 else (state.page, value)
            if operation == 0x08:
                usages.append(usage)
            elif operation == 0x18:
                low = usage
            else:
                high = usage
        elif operation == 0xa8:
            alternatives = True
        elif operation & 0x0c == 0:
            usage_range = (low, high) if low is not None and high is not None else None
            if operation == 0xa0:
                application = usages[0] if value == 1 and usages else None
                if application:
                    result.applications.add(application)
                collections.append(bool(application in {(1, 6), (1, 7)} or
                                        (collections and collections[-1])))
            elif operation == 0xc0:
                if not collections:
                    raise ValueError("unbalanced HID end collection")
                collections.pop()
            elif operation == 0x80:
                previous = result.widths.get(state.report_id, 0)
                end = previous + state.size * state.count
                if end > MAX_REPORT_BITS:
                    raise ValueError("HID report exceeds the supported bit length")
                result.widths[state.report_id] = end
                if not value & 1 and state.count:
                    if not 1 <= state.size <= 32 or field_count + state.count > MAX_FIELDS:
                        raise ValueError("HID input field exceeds the supported width or count")
                    if alternatives or value & 0x100:
                        raise ValueError("unsupported HID delimiter or buffered input")
                    variable = bool(value & 2)
                    usage_set = () if variable else tuple(usages)
                    sensitive = (bool(collections and collections[-1]) or state.page == 7 or
                                 any(page == 7 for page, _ in usages) or
                                 bool(low and low[0] == 7) or bool(high and high[0] == 7))
                    for index in range(state.count):
                        selected = None
                        if variable:
                            if index < len(usages):
                                selected = usages[index]
                            elif usage_range and low[0] == high[0] and low[1] <= high[1]:
                                selected = low[0], min(high[1], low[1] + index - len(usages))
                            elif usages:
                                selected = usages[-1]
                        result.fields[state.report_id].append(Field(
                            previous + index * state.size, state.size, selected, state.page,
                            state.minimum, state.maximum, bool(value & 4), not variable,
                            usage_set, usage_range, sensitive,
                        ))
                    field_count += state.count
            usages.clear()
            low = high = None
            alternatives = False
    if collections or saved or (result.report_ids and 0 in result.widths):
        raise ValueError("unbalanced or mixed numbered and unnumbered HID layout")
    return result
