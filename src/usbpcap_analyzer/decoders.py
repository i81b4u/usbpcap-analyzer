"""Structured decoders for explicitly selected USB report formats."""

from abc import ABC, abstractmethod
from dataclasses import dataclass

from .gcode import GCodeStream
from .hid import ReportDescriptor
from .models import Event


@dataclass(frozen=True)
class DecoderOptions:
    report_id: int | None = None
    keyboard_events: bool = False
    keyboard_layout: str | None = None


class Decoder(ABC):
    """Interpret one transfer at a time, retaining state for one endpoint."""

    description: str
    direction: str | None = None
    transfer_types: frozenset[str] = frozenset()

    def __init__(self, options: DecoderOptions):
        self.options = options

    def decode(self, event: Event) -> dict:
        if event.truncated:
            return {"status": "truncated"}
        if self.transfer_types and event.kind not in self.transfer_types:
            return {"status": "unsupported_transfer_type"}
        if self.direction and event.direction != self.direction:
            return {"status": "unsupported_direction"}
        payload = event.payload
        report_id = self.options.report_id
        if report_id is not None:
            if not payload or payload[0] != report_id:
                return {"status": "unexpected_report_id"}
            payload = payload[1:]
        return {"report_id": report_id, **self.decode_payload(payload)}

    @abstractmethod
    def decode_payload(self, payload: bytes) -> dict:
        """Return structured data or a status describing an unsupported record."""


class Raw(Decoder):
    description = "Original USB frame payloads and capture metadata"

    def decode_payload(self, payload: bytes) -> dict:
        return {"status": "ok", "payload_hex": payload.hex(),
                "payload_ascii": "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in payload)}


class Hid(Raw):
    description = "Generic HID reports and descriptor-driven Input fields"
    transfer_types = frozenset({"interrupt", "control"})

    def decode_input(self, event: Event, layout: ReportDescriptor) -> dict:
        if event.truncated:
            return {"status": "truncated"}
        if event.direction != "in" or event.kind != "interrupt":
            return {"status": "unsupported_descriptor_transfer"}
        return layout.decode(event.payload, self.options.keyboard_events, self.options.report_id)

    def decode_payload(self, payload: bytes) -> dict:
        return {"format": "generic_hid", "report_length": len(payload),
                **super().decode_payload(payload)}


class Serial(Raw):
    description = "Generic serial or CDC payload timeline"
    transfer_types = frozenset({"bulk"})

    def decode_payload(self, payload: bytes) -> dict:
        return {"line_breaks": payload.count(b"\n"), **super().decode_payload(payload)}


class GCode(Decoder):
    description = "Reconstructed G-code lines and linear XY motion"
    transfer_types = frozenset({"bulk"})

    def __init__(self, options: DecoderOptions):
        super().__init__(options)
        self.stream = GCodeStream()

    def decode(self, event: Event) -> dict:
        if event.truncated or event.issue or event.error or event.omitted_payload_bytes:
            self.stream.gap()
            return {"status": "capture_gap"}
        return self.decode_payload(event.payload, event.frame)

    def decode_payload(self, payload: bytes, frame: int = 0) -> dict:
        return {"status": "ok", "blocks": list(self.stream.feed(payload, frame))}


class Mouse(Decoder):
    description = "Boot mouse and common 8-bit wheel reports"
    direction = "in"
    transfer_types = frozenset({"interrupt"})

    def __init__(self, options: DecoderOptions):
        super().__init__(options)
        self.x = self.y = 0
        self.buttons: set[int] | None = None

    def decode_payload(self, payload: bytes) -> dict:
        if len(payload) not in (3, 4, 5):
            return {"status": "unsupported_report_length"}
        buttons = {bit + 1 for bit in range(8) if payload[0] & (1 << bit)}
        dx, dy, *scroll = (byte if byte < 128 else byte - 256 for byte in payload[1:])
        self.x += dx
        self.y += dy
        previous = self.buttons
        self.buttons = buttons
        return {
            "status": "ok", "format": "boot_compatible" if not scroll else "extended_8bit",
            "dx": dx, "dy": dy, "relative_x": self.x, "relative_y": self.y,
            "buttons": sorted(buttons),
            "pressed_buttons": sorted(buttons - previous) if previous is not None else None,
            "released_buttons": sorted(previous - buttons) if previous is not None else None,
            "vertical_scroll": scroll[0] if scroll else None,
            "horizontal_scroll": scroll[1] if len(scroll) == 2 else None,
        }


def boot_keys(payload: bytes) -> bool:
    """Check the boot keyboard envelope and its nonzero key slot structure."""
    if len(payload) != 8 or payload[1] != 0:
        return False
    keys = [key for key in payload[2:] if key]
    if keys in ([1] * 6, [2] * 6, [3] * 6):
        return True
    return len(keys) == len(set(keys)) and all(4 <= key <= 0xdf for key in keys)


US_PUNCTUATION = {
    45: "-_", 46: "=+", 47: "[{", 48: "]}", 49: "\\|", 51: ";:", 52: "'\"",
    53: "`~", 54: ",<", 55: ".>", 56: "/?",
}


def us_label(usage: int, modifiers: int) -> str | None:
    shifted = bool(modifiers & 0x22)
    if 4 <= usage <= 29:
        return chr((ord("A") if shifted else ord("a")) + usage - 4)
    if 30 <= usage <= 39:
        return ("!@#$%^&*()" if shifted else "1234567890")[usage - 30]
    if usage in US_PUNCTUATION:
        return US_PUNCTUATION[usage][shifted]
    return {40: "Enter", 42: "Backspace", 43: "Tab", 44: "Space"}.get(usage)


class Keyboard(Decoder):
    description = "Boot keyboard report state and usage transitions"
    direction = "in"
    transfer_types = frozenset({"interrupt"})

    def __init__(self, options: DecoderOptions):
        super().__init__(options)
        self.keys: set[int] | None = None
        self.previous_report: bytes | None = None

    def decode_payload(self, payload: bytes) -> dict:
        if not boot_keys(payload):
            self.keys = self.previous_report = None
            return {"status": "malformed_boot_report"}
        if any(0 < key < 4 for key in payload[2:]):
            self.keys = self.previous_report = None
            return {"status": "keyboard_state_unavailable"}
        modifiers = payload[0]
        keys = set(payload[2:]) - {0}
        keys.update(0xe0 + bit for bit in range(8) if modifiers & (1 << bit))
        previous = self.keys
        self.keys = keys
        repeated = payload == self.previous_report
        self.previous_report = payload
        if not self.options.keyboard_events:
            return {"status": "ok", "keyboard_events_redacted": True}
        result = {
            "status": "ok", "usage_page": 7, "observed_usages": sorted(keys),
            "modifier_mask": modifiers, "repeated_report": repeated,
            "pressed_usages": sorted(keys - previous) if previous is not None else None,
            "released_usages": sorted(previous - keys) if previous is not None else None,
        }
        if self.options.keyboard_layout == "us":
            result["assumed_layout"] = "us"
            result["inferred_pressed_labels"] = (
                [label for key in sorted(keys - previous) if (label := us_label(key, modifiers))]
                if previous is not None else None
            )
        return result


DECODERS: dict[str, type[Decoder]] = {
    "raw": Raw, "hid": Hid, "keyboard": Keyboard, "mouse": Mouse, "serial": Serial, "gcode": GCode,
}
