"""Endpoint protocol candidates supported by descriptors and traffic evidence."""

from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Iterable, Iterator

from .analysis import Transfer, consume_capture, device_fields
from .bot import parse_cbw, parse_csw
from .decoders import boot_keys
from .gcode import GCodeStream, MODES, MOTION
from .hid import ReportDescriptor, parse_report_descriptor
from .models import Device, Event
from .uas import UasPipes

SAMPLE_LIMIT = 256
CLASS_NAMES = {
    1: "USB Audio", 2: "CDC control", 3: "HID", 6: "Still Image",
    7: "Printer", 8: "Mass Storage", 9: "Hub", 10: "CDC data",
    11: "Smart Card", 14: "USB Video", 255: "Vendor-specific",
}


@dataclass(frozen=True)
class EndpointDescriptor:
    address: int
    interface: int
    alternate: int
    configuration: int
    usb_class: int
    subclass: int
    protocol: int
    transfer_type: int
    pipe_usage: int | None = None


def configuration_endpoints(data: bytes) -> Iterator[EndpointDescriptor]:
    """Read standard interface and endpoint descriptors from a configuration reply."""
    if len(data) < 9 or data[0] < 9 or data[1] != 2:
        return
    limit = min(len(data), int.from_bytes(data[2:4], "little"))
    offset = data[0]
    interface = None
    endpoint = None
    while offset + 2 <= limit:
        length, kind = data[offset:offset + 2]
        if length < 2 or offset + length > limit:
            break
        item = data[offset:offset + length]
        if kind in (4, 5) and endpoint is not None:
            yield endpoint
            endpoint = None
        if kind == 4:
            interface = (item[2], item[3], item[5], item[6], item[7]) if length >= 9 else None
        elif kind == 5 and length >= 7 and interface:
            endpoint = EndpointDescriptor(item[2], *interface[:2], data[5], *interface[2:], item[3] & 3)
        elif kind == 0x24 and length == 4 and endpoint and endpoint.usb_class == 8 and endpoint.protocol == 0x62:
            endpoint = replace(endpoint, pipe_usage=item[2])
        offset += length
    if endpoint is not None:
        yield endpoint


def candidate(protocol: str, confidence: str, evidence: list[str], decoder: str,
              contradictions: list[str] | None = None) -> dict:
    return {"protocol": protocol, "confidence": confidence, "evidence": evidence,
            "contradictions": contradictions or [], "decoder": decoder}


@dataclass(slots=True)
class Observations:
    kind: str
    direction: str | None
    frames: int = 0
    samples: int = 0
    lengths: Counter = field(default_factory=Counter)
    keyboard_shapes: int = 0
    keyboard_report_ids: Counter[int] = field(default_factory=Counter)
    mouse_shapes: int = 0
    mouse_movement: int = 0
    mouse_buttons: set[int] = field(default_factory=set)
    text_records: int = 0
    line_breaks: int = 0
    gcode: GCodeStream | None = None
    gcode_blocks: int = 0
    gcode_motion_blocks: int = 0
    bot_wrappers: int = 0

    def sample(self, event: Event) -> None:
        payload = event.payload
        if not payload or event.truncated or self.samples >= SAMPLE_LIMIT:
            return
        self.samples += 1
        self.lengths[len(payload)] += 1
        if self.kind == "interrupt" and self.direction == "in":
            self.keyboard_shapes += boot_keys(payload)
            if len(payload) == 9 and payload[0] and boot_keys(payload[1:]):
                self.keyboard_report_ids[payload[0]] += 1
            if len(payload) in (3, 4, 5) and payload[0] < 8:
                self.mouse_shapes += 1
                self.mouse_movement += bool(payload[1] or payload[2])
                self.mouse_buttons.add(payload[0])
        if self.kind == "bulk":
            if self.direction == "out":
                wrapper = parse_cbw(payload)
            elif self.direction == "in":
                wrapper = parse_csw(payload)
            else:
                wrapper = None
            self.bot_wrappers += wrapper is not None
            sample = payload[:4096]
            self.text_records += all(32 <= byte <= 126 or byte in (9, 10, 13) for byte in sample)
            self.line_breaks += sample.count(b"\n")
            if self.direction == "out":
                if self.gcode is None:
                    self.gcode = GCodeStream()
                for block in self.gcode.feed(sample, event.frame):
                    commands = set(block.get("commands", ()))
                    parameters = block.get("parameters", {})
                    if commands & (MOTION | MODES):
                        self.gcode_blocks += 1
                    if commands & MOTION and set(parameters).intersection("XYZE"):
                        self.gcode_motion_blocks += 1
                if len(sample) < len(payload):
                    self.gcode.gap()

    def candidates(self, descriptors: dict[EndpointDescriptor, int], report_descriptors: list[dict]) -> list[dict]:
        results = []
        classes = {(item.usb_class, item.subclass, item.protocol) for item in descriptors}
        conflicting = len(classes) > 1
        for item, frame in descriptors.items():
            label = CLASS_NAMES.get(item.usb_class, f"USB interface class 0x{item.usb_class:02x}")
            evidence = [f"Endpoint descriptor in frame {frame}, configuration {item.configuration}, "
                        f"interface {item.interface}, alternate {item.alternate}; class 0x{item.usb_class:02x}"]
            limitations = ["Observed configurations or alternate settings declare different protocols."] if conflicting else []
            bot = item.usb_class == 8 and item.protocol == 0x50 and item.transfer_type == 2
            uas = item.usb_class == 8 and item.protocol == 0x62 and item.transfer_type == 2
            if bot:
                label = "USB Mass Storage BOT"
                evidence.append(f"Interface declares Bulk-Only Transport (protocol 0x50), subclass 0x{item.subclass:02x}.")
            elif uas:
                label = "USB Attached SCSI"
                if item.pipe_usage in (1, 2, 3, 4):
                    role = ("command", "status", "data IN", "data OUT")[item.pipe_usage - 1]
                    evidence.append(f"UAS Pipe Usage descriptor assigns the {role} role.")
            results.append(candidate(label, "possible" if conflicting else "confirmed",
                                     evidence, "uas" if uas else "bot" if bot
                                     else {3: "hid", 10: "serial"}.get(item.usb_class, "raw"),
                                     limitations))
            if item.usb_class == 3 and item.subclass == 1 and item.protocol in (1, 2):
                name = "keyboard" if item.protocol == 1 else "mouse"
                results.append(candidate(f"HID boot-capable {name}", "possible" if conflicting else "probable",
                                         evidence + ["Interface declares boot subclass and protocol."], name,
                                         limitations + ["Active report format was not determined."]))
        for descriptor in report_descriptors:
            for usage in descriptor["application_usages"]:
                if usage["page"] == 1 and usage["usage"] in (2, 6):
                    name = "mouse" if usage["usage"] == 2 else "keyboard"
                    results.append(candidate(f"HID {name} application", "possible", [
                        f"Report descriptor in frame {descriptor['frame']} declares a {name} "
                        f"application for interface {descriptor['interface']}.",
                    ], name, ["The decoder requires a boot-compatible report layout."]))
        if not descriptors or all(item.usb_class == 3 for item in descriptors):
            keyboard_confidence = "probable" if not conflicting and any(
                item["decoder"] == "keyboard" for item in results
            ) else "possible"
            for report_id, count in [(None, self.keyboard_shapes), *self.keyboard_report_ids.most_common(1)]:
                if self.samples < 3 or count * 10 < self.samples * 9:
                    continue
                prefix = f" begin with 0x{report_id:02x} and" if report_id is not None else ""
                results.append({
                    **candidate("HID boot-style keyboard", keyboard_confidence, [
                        "Interrupt IN stream",
                        f"{count}/{self.samples} sampled payloads{prefix} match the boot keyboard envelope",
                    ], "keyboard", ["No matching interface descriptor was observed."] if not descriptors else []),
                    "observed_boot_layout": True,
                    **({"report_id": report_id} if report_id is not None else {}),
                })
        if descriptors or report_descriptors:
            return results or [candidate("Unknown", "unknown", ["No supported signature matched."], "raw")]
        if self.bot_wrappers:
            name = "command" if self.direction == "out" else "status"
            results.append(candidate("USB Mass Storage BOT", "probable" if self.bot_wrappers >= 2 else "possible", [
                f"{self.bot_wrappers} sampled bulk {self.direction.upper()} payloads match BOT {name} wrapper structure",
            ], "bot", ["No matching Bulk-Only Transport interface descriptor was observed."]))

        if self.samples >= 3 and self.mouse_shapes * 10 >= self.samples * 9 and self.mouse_movement:
            evidence = ["Interrupt IN stream",
                        f"{self.mouse_shapes}/{self.samples} samples match a common mouse report shape",
                        f"{self.mouse_movement} samples have nonzero candidate X/Y fields"]
            if len(self.mouse_buttons) > 1:
                evidence.append("The candidate button bitfield varies.")
            results.append(candidate("HID relative mouse", "possible", evidence, "mouse",
                                     ["No matching interface descriptor was observed."]))
        if self.gcode_blocks >= 3 and self.gcode_motion_blocks >= 2:
            results.append(candidate("G-code", "probable", [
                f"{self.gcode_blocks} reconstructed blocks contain recognized G-code commands",
                f"{self.gcode_motion_blocks} blocks contain motion commands and numeric axis words",
            ], "gcode", ["The controller dialect and machine state are unknown."]))
        if self.samples >= 2 and self.text_records * 10 >= self.samples * 9 and self.line_breaks >= 2:
            results.append(candidate("Line-oriented bulk data", "possible", [
                f"{self.text_records}/{self.samples} sampled bulk payloads contain printable ASCII or line whitespace",
                f"{self.line_breaks} line feeds in sampled payload prefixes",
            ], "serial", ["Text framing alone does not establish a CDC transport."]))
        return results or [candidate("Unknown", "unknown", ["No supported signature or interface descriptor matched."], "raw")]


class DescriptorInventory:
    """Track interfaces and previously observed descriptor replies."""

    def __init__(self) -> None:
        self.endpoints: dict[tuple, dict[EndpointDescriptor, int]] = {}
        self.reports: dict[tuple, dict[bytes, tuple[int, ReportDescriptor | str]]] = {}
        self.active_boot: set[tuple] = set()
        self.active_configuration: dict[Device, int] = {}
        self.active_alternates: dict[Device, dict[int, int]] = {}

    def observe(self, transfer: Transfer) -> None:
        start, data = transfer.first, transfer.primary
        setup = start.setup
        if len(setup) != 8 or transfer.error or transfer.conflict:
            return
        if transfer.outcome == "paired":
            if setup[:2] == b"\x00\x09":
                self.active_configuration[start.device] = setup[2]
                self.active_alternates.pop(start.device, None)
            elif setup[:2] == b"\x01\x0b":
                self.active_alternates.setdefault(start.device, {})[setup[4]] = setup[2]
        if setup[:2] == b"\x21\x0b" and transfer.outcome == "paired":
            key = (start.device, int.from_bytes(setup[4:6], "little"))
            if setup[2:4] == b"\0\0":
                self.active_boot.add(key)
            elif setup[2:4] == b"\x01\0":
                self.active_boot.discard(key)
        if setup[:2] == b"\x80\x06" and setup[3] == 2:
            for item in configuration_endpoints(data.payload):
                self.endpoints.setdefault((start.device, item.address), {}).setdefault(item, data.frame)
        if (setup[:2] == b"\x81\x06" and setup[3] == 0x22 and data.payload
            and len(data.payload) >= int.from_bytes(setup[6:8], "little") and not transfer.truncated):
            interface = int.from_bytes(setup[4:6], "little")
            observed = self.reports.setdefault((start.device, interface), {})
            if data.payload not in observed and len(observed) < 2:
                try:
                    layout = parse_report_descriptor(data.payload)
                except ValueError as exc:
                    layout = str(exc)
                observed[data.payload] = (data.frame, layout)

    def for_endpoint(self, device: tuple, endpoint: int | None) -> list[tuple[int, int, ReportDescriptor | str]]:
        declared = self.endpoints.get((device, endpoint), {})
        interfaces = {item.interface for item in declared if item.usb_class == 3}
        return [
            (interface, frame, layout) for interface in sorted(interfaces)
            for frame, layout in self.reports.get((device, interface), {}).values()
        ]

    def input_layout(self, event: Event) -> tuple[int | None, ReportDescriptor | str | None]:
        declared = self.endpoints.get((event.device, event.endpoint), {})
        interfaces = {(item.interface, item.usb_class) for item in declared}
        reports = self.for_endpoint(event.device, event.endpoint)
        if not reports:
            return None, None
        if len(interfaces) != 1 or len(reports) > 1:
            return None, "ambiguous HID report descriptor"
        interface, frame, layout = reports[0]
        if (event.device, interface) in self.active_boot:
            return frame, "boot protocol was selected"
        return frame, layout

    def bot_peer(self, event: Event) -> tuple[int, int] | None:
        """Find an unambiguous Bulk-Only IN endpoint and interface number."""
        declared = self.endpoints.get((event.device, event.endpoint), {})
        paths = {
            (item.configuration, item.interface, item.alternate)
            for item in declared if item.usb_class == 8 and item.protocol == 0x50 and item.transfer_type == 2
        }
        # A given endpoint can be reused by an alternate setting for another protocol.
        if not paths or any(item.usb_class != 8 or item.protocol != 0x50 for item in declared):
            return None
        resolved = set()
        for path in paths:
            members = {(item.address, item.interface)
                       for (device, address), records in self.endpoints.items()
                       if device == event.device and address & 128
                       for item in records
                       if (item.configuration, item.interface, item.alternate) == path
                       and item.usb_class == 8 and item.protocol == 0x50 and item.transfer_type == 2}
            if len(members) != 1:
                return None
            resolved.update(members)
        return next(iter(resolved)) if len(resolved) == 1 else None

    def uas_interfaces(self, device: Device) -> dict[int, UasPipes]:
        """Resolve complete, unambiguous active UAS pipe layouts."""
        selected_config = self.active_configuration.get(device)
        selected_alts = self.active_alternates.get(device, {})
        paths: dict[tuple[int, int, int], set[EndpointDescriptor]] = {}
        for (source, _), records in self.endpoints.items():
            if source != device:
                continue
            for item in records:
                if selected_config is not None and item.configuration != selected_config:
                    continue
                selected_alt = selected_alts.get(item.interface, 0 if selected_config is not None else None)
                if selected_alt is not None and item.alternate != selected_alt:
                    continue
                paths.setdefault((item.configuration, item.interface, item.alternate), set()).add(item)

        candidates: dict[int, list[UasPipes | None]] = {}
        for (_, interface, _), items in paths.items():
            usage: dict[int, set[int]] = {}
            for item in items:
                if item.usb_class == 8 and item.protocol == 0x62 and item.transfer_type == 2 and item.pipe_usage:
                    usage.setdefault(item.pipe_usage, set()).add(item.address)
            layout = None
            if all(len(usage.get(role, ())) == 1 for role in (1, 2, 3, 4)):
                try:
                    layout = UasPipes(*(next(iter(usage[role])) for role in (1, 2, 3, 4)))
                except ValueError:
                    pass
            candidates.setdefault(interface, []).append(layout)
        return {interface: layouts[0] for interface, layouts in candidates.items()
                if layouts[0] is not None and len(set(layouts)) == 1}

    def uas_bot_alternates(self) -> Iterator[tuple[Device, int, int, list[int], int]]:
        """Find UAS-capable interfaces whose recorded active alternate is BOT."""
        bot: dict[tuple[Device, int], dict[int, int]] = {}
        uas: dict[tuple[Device, int], set[int]] = {}
        for (device, _), records in self.endpoints.items():
            active_config = self.active_configuration.get(device)
            for item, frame in records.items():
                if item.configuration != active_config or item.usb_class != 8 or item.transfer_type != 2:
                    continue
                key = (device, item.interface)
                if item.protocol == 0x50:
                    bot.setdefault(key, {}).setdefault(item.alternate, frame)
                elif item.protocol == 0x62 and item.pipe_usage in (1, 2, 3, 4):
                    uas.setdefault(key, set()).add(item.alternate)
        for (device, interface), alternatives in uas.items():
            selected = self.active_alternates.get(device, {}).get(interface, 0)
            frame = bot.get((device, interface), {}).get(selected)
            if frame is not None and selected not in alternatives:
                yield device, interface, selected, sorted(alternatives), frame


class Identification:
    """Collect protocol evidence without exporting sampled payload contents."""

    def __init__(self) -> None:
        self.streams: dict[tuple, Observations] = {}
        self.descriptors = DescriptorInventory()

    def stream(self, event: Event) -> Observations:
        key = (event.device, event.endpoint, event.direction, event.kind)
        if key not in self.streams:
            self.streams[key] = Observations(event.kind, event.direction)
        return self.streams[key]

    def observe_event(self, event: Event) -> None:
        self.stream(event).frames += 1

    def observe_transfer(self, transfer: Transfer) -> None:
        for event in transfer.data_events():
            self.stream(event).sample(event)
        self.descriptors.observe(transfer)

    def result(self) -> list[dict]:
        results = []
        for (device, endpoint, direction, kind), observed in self.streams.items():
            declared = self.descriptors.endpoints.get((device, endpoint), {})
            reports = [
                {"frame": frame, "interface": interface, **layout.metadata()}
                for interface, frame, layout in self.descriptors.for_endpoint(device, endpoint)
                if isinstance(layout, ReportDescriptor)
            ]
            results.append({
                **device_fields(device), "endpoint": endpoint, "direction": direction,
                "transfer_type": kind, "frames": observed.frames, "sampled_payloads": observed.samples,
                "sampled_lengths": dict(observed.lengths), "hid_report_descriptors": reports,
                "candidates": observed.candidates(declared, reports),
            })
        return results


def identify(events: Iterable[Event], pending_limit: int = 8192) -> list[dict]:
    analysis = Identification()
    consume_capture(events, analysis, pending_limit=pending_limit)
    return analysis.result()
