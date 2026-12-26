"""Build structured decoder records from normalized capture events."""

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Protocol

from .analysis import Correlator, Transfer, device_fields
from .bot import BotDecoder, CBW_SIGNATURE
from .decoders import DECODERS, Decoder, DecoderOptions, GCode, Hid
from .hid import MAX_DESCRIPTOR, ReportDescriptor, parse_report_descriptor
from .identify import DescriptorInventory
from .models import Event
from .uas import UasDecoder, UasPipes


@dataclass(frozen=True, slots=True)
class RecordOptions:
    capture: Path
    type: str
    endpoint: int | None = None
    direction: str | None = None
    first_frame: int | None = None
    last_frame: int | None = None
    bulk_out: int | None = None
    bulk_in: int | None = None
    uas_pipes: tuple[int, ...] | None = None
    uas_interface: int | None = None
    report_id: int | None = None
    include_keyboard_events: bool = False
    keyboard_layout: str | None = None
    hid_descriptor: Path | None = None

    def matches(self, event: Event) -> bool:
        return (
            (self.endpoint is None or event.endpoint == self.endpoint)
            and (self.first_frame is None or event.frame >= self.first_frame)
            and (self.last_frame is None or event.frame <= self.last_frame)
            and (self.direction is None or event.direction == self.direction)
        )


def record_location(event: Event, source: str) -> dict:
    return {
        "capture": source, **device_fields(event.device),
        "endpoint": event.endpoint, "direction": event.direction, "transfer_type": event.kind,
        "frame": event.frame, "timestamp": event.timestamp, "relative_seconds": event.relative,
    }


def decode_hid(decoder: Hid, event: Event, capture: DescriptorInventory,
               explicit: ReportDescriptor | None) -> dict:
    if explicit is not None:
        return decoder.decode_input(event, explicit)
    if event.kind == "interrupt" and event.direction == "in":
        frame, layout = capture.input_layout(event)
        if isinstance(layout, str):
            return {"status": "unsupported_hid_descriptor", "descriptor_frame": frame, "issue": layout}
        if layout is not None:
            return {"descriptor_frame": frame, **decoder.decode_input(event, layout)}
    return decoder.decode(event)


class RecordDecoder(Protocol):
    def feed(self, event: Event) -> Iterator[dict]: ...
    def finish(self) -> Iterator[dict]: ...


def decode_records(events: Iterable[Event], decoder: RecordDecoder) -> Iterator[dict]:
    for event in events:
        yield from decoder.feed(event)
    yield from decoder.finish()


class TransferRecords:
    def __init__(self, args: RecordOptions) -> None:
        self.args = args
        self.correlator = Correlator()
        self.options = DecoderOptions(args.report_id, args.include_keyboard_events, args.keyboard_layout)
        self.decoders: dict[tuple, Decoder] = {}
        self.source = str(args.capture.resolve())
        self.descriptors = DescriptorInventory()
        self.explicit = None
        if args.hid_descriptor is not None:
            with args.hid_descriptor.open("rb") as descriptor:
                self.explicit = parse_report_descriptor(descriptor.read(MAX_DESCRIPTOR + 1))

    def transfer_records(self, transfer: Transfer) -> Iterator[dict]:
        if self.args.type == "hid" and self.explicit is None:
            self.descriptors.observe(transfer)
        for event in transfer.data_events():
            if not self.args.matches(event):
                continue
            if not event.payload and not (event.truncated or event.issue or event.omitted_payload_bytes):
                continue
            key = (event.device, event.endpoint, event.direction, event.kind)
            if key not in self.decoders:
                self.decoders[key] = DECODERS[self.args.type](self.options)
            decoder = self.decoders[key]
            row = {
                **record_location(event, self.source), "first_frame": transfer.first.frame,
                "request_id": event.request_id, "transfer_outcome": transfer.outcome, "decoder": self.args.type,
            }
            if event.omitted_payload_bytes:
                row.update(status="payload_omitted_by_capture",
                           reported_omitted_payload_bytes=event.omitted_payload_bytes)
            elif transfer.conflict or event.issue or transfer.error:
                row["status"] = "conflicting_payload" if transfer.conflict else "capture_issue"
            elif isinstance(decoder, Hid):
                row.update(decode_hid(decoder, event, self.descriptors, self.explicit))
            else:
                row.update(decoder.decode(event))
            yield row

    def feed(self, event: Event) -> Iterator[dict]:
        for transfer in self.correlator.feed(event):
            yield from self.transfer_records(transfer)

    def finish(self) -> Iterator[dict]:
        for transfer in self.correlator.finish():
            yield from self.transfer_records(transfer)


class GCodeRecords:
    """Maintain line reconstruction state separately for each capture stream."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.streams: dict[tuple, tuple[dict, GCode]] = {}

    def feed(self, event: Event) -> Iterator[dict]:
        if event.kind != "bulk" or event.event not in ("submit", "complete", "error"):
            return
        if event.event != ("submit" if event.direction == "out" else "complete") and not event.error:
            return
        if not (event.payload or event.truncated or event.issue or event.error or event.omitted_payload_bytes):
            return
        key = (event.device, event.endpoint, event.direction)
        location = record_location(event, self.source)
        if key not in self.streams:
            self.streams[key] = (location, GCode(DecoderOptions()))
        _, decoder = self.streams[key]
        result = decoder.decode(event)
        if result["status"] != "ok":
            yield {**location, "decoder": "gcode", "status": result["status"]}
        for block in result.get("blocks", ()):
            yield {**location, "decoder": "gcode", **block}

    def finish(self) -> Iterator[dict]:
        for location, decoder in self.streams.values():
            yield {**location, "decoder": "gcode", "status": "summary", **decoder.stream.statistics()}


class BotRecords:
    def __init__(self, args: RecordOptions) -> None:
        self.args = args
        self.bot = BotDecoder(args.bulk_out, args.bulk_in)
        self.control = Correlator()
        self.descriptors = DescriptorInventory()
        self.source = str(args.capture.resolve())

    def feed(self, event: Event) -> Iterator[dict]:
        if event.kind == "control":
            for transfer in self.control.feed(event):
                self.descriptors.observe(transfer)
                setup = transfer.first.setup
                if (transfer.outcome == "paired" and not transfer.error and setup[:4] == b"\x21\xff\0\0"
                    and len(setup) == 8 and setup[6:] == b"\0\0" and self.args.matches(event)):
                    for row in self.bot.reset(event.device, int.from_bytes(setup[4:6], "little")):
                        yield {"capture": self.source, **row}
        elif self.args.matches(event):
            peer = self.descriptors.bot_peer(event) if event.payload.startswith(CBW_SIGNATURE) else None
            for row in self.bot.feed(event, peer):
                yield {"capture": self.source, **row}

    def finish(self) -> Iterator[dict]:
        for row in self.bot.finish():
            yield {"capture": self.source, **row}


class UasRecords:
    def __init__(self, args: RecordOptions) -> None:
        self.args = args
        self.control = Correlator()
        self.descriptors = DescriptorInventory()
        self.sessions: dict[tuple, UasDecoder] = {}
        self.source = str(args.capture.resolve())
        self.explicit = UasPipes(*args.uas_pipes) if args.uas_pipes else None
        self.layouts: dict[tuple, dict[int | None, UasPipes]] = {}
        self.seen_uas: set[tuple] = set()

    def tagged(self, row: dict, device: tuple, interface: int | None, pipes: UasPipes) -> dict:
        return {
            "capture": self.source, **device_fields(device), "interface_number": interface,
            "pipes": {"command_out": pipes.command, "status_in": pipes.status,
                      "data_in": pipes.data_in, "data_out": pipes.data_out},
            **row,
        }

    def feed(self, event: Event) -> Iterator[dict]:
        device = event.device
        if event.kind == "control":
            for transfer in self.control.feed(event):
                self.descriptors.observe(transfer)
                setup = transfer.first.setup
                changed = len(setup) == 8 and transfer.outcome == "paired" and not transfer.error and setup[:2] in (
                    b"\x00\x09", b"\x01\x0b",
                )
                if self.explicit is None:
                    self.layouts[device] = self.descriptors.uas_interfaces(device)
                for key in list(self.sessions):
                    if key[0] != device:
                        continue
                    _, interface, pipes = key
                    affected = changed and (
                        setup[:2] == b"\x00\x09" or setup[4] == interface
                    )
                    if affected or (self.explicit is None and self.layouts[device].get(interface) != pipes):
                        for row in self.sessions.pop(key).finish("interface_changed_before_status"):
                            yield self.tagged(row, device, interface, pipes)
            return
        if event.kind != "bulk" or not self.args.matches(event):
            return
        candidates = ({self.args.uas_interface: self.explicit} if self.explicit is not None else self.layouts.get(device, {}))
        matches = [(interface, pipes) for interface, pipes in candidates.items()
                   if pipes.contains(event.endpoint)
                   and (self.args.uas_interface is None or interface == self.args.uas_interface)]
        if len(matches) > 1:
            if event.payload:
                yield {"capture": self.source, **device_fields(device), "type": "diagnostic",
                       "frame": event.frame, "endpoint": event.endpoint, "issue": "ambiguous_uas_endpoint"}
        elif matches:
            interface, pipes = matches[0]
            key = (device, interface, pipes)
            if key not in self.sessions:
                self.sessions[key] = UasDecoder(pipes)
            if event.payload:
                self.seen_uas.add((device, interface))
            for row in self.sessions[key].feed(event):
                yield self.tagged(row, device, interface, pipes)

    def finish(self) -> Iterator[dict]:
        for (device, interface, pipes), decoder in self.sessions.items():
            for row in decoder.finish():
                yield self.tagged(row, device, interface, pipes)
        if self.explicit is None:
            for device, interface, active, candidates, descriptor_frame in self.descriptors.uas_bot_alternates():
                if (device, interface) not in self.seen_uas and self.args.uas_interface in (None, interface):
                    yield {
                        "capture": self.source, **device_fields(device), "type": "diagnostic",
                        "issue": "uas_advertised_bot_active", "interface_number": interface,
                        "active_alternate": active, "uas_alternates": candidates, "descriptor_frame": descriptor_frame,
                    }
