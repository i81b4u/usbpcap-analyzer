"""Online inventories and bounded URB correlation."""

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from decimal import Decimal
from hashlib import blake2b
from math import log2
from typing import Iterable, Iterator, Protocol

from .models import ADDRESS_FIELDS, DEVICE_START, Address, Device, Event

MAX_PENDING_BYTES = 64 * 1024 * 1024


def device_fields(device: Device) -> dict:
    return dict(zip((*ADDRESS_FIELDS, DEVICE_START), device))


def request_key(event: Event) -> tuple | None:
    if event.request_id is None or event.event == "unknown":
        return None
    endpoint = event.endpoint
    if endpoint is not None and (event.kind == "control" or event.usbpcap):
        endpoint &= 127
    return event.device, endpoint, event.kind, event.request_id, event.usbpcap


def track_device_scopes(events: Iterable[Event]) -> Iterator[Event]:
    """Scope default-address requests and honor observed address assignments."""
    assigned: dict[Address, int] = {}
    pending: OrderedDict[tuple, tuple[int | None, int | None]] = OrderedDict()
    for event in events:
        address = event.device
        if address[2] is None or address[3] is None:
            yield event
            continue
        default_control = address[3] == 0 and event.kind == "control"
        start = event.frame if default_control else assigned.get(address)
        key = request_key(event)
        if key is not None:
            if event.event == "submit":
                setup = event.setup
                target = None
                if (default_control and event.endpoint in (0, 0x80)
                    and not event.issue and not event.truncated
                    and len(setup) == 8 and setup[:2] == b"\x00\x05"
                    and 1 <= setup[2] <= 127 and setup[3:] == bytes(5)):
                    target = setup[2]
                pending.pop(key, None)
                pending[key] = (start, target)
                if len(pending) > 8192:
                    pending.popitem(last=False)
            else:
                # Completions can be recorded after a new device takes the address.
                # Route them using the scope of the outstanding submission.
                request = pending.get(key) if event.event == "data" else pending.pop(key, None)
                if request is not None:
                    start, target = request
                    if (target is not None and event.event == "complete" and event.status == 0
                        and not event.issue and not event.truncated):
                        assigned[(*address[:3], target)] = event.frame
        if start is not None:
            event.device = (*address, start)
        yield event


@dataclass(slots=True)
class Transfer:
    """A group of related capture events and its primary data observation."""

    first: Event
    primary: Event
    outcome: str = "missing_completion"
    conflict: bool = False
    truncated: bool = False
    error: bool = False
    opposite: Event | None = None

    def data_events(self) -> tuple[Event, ...]:
        """Return the representative frame for each observed data direction."""
        return (self.primary,) if self.opposite is None else (self.primary, self.opposite)

    def retained_bytes(self) -> int:
        events = (self.first,) if self.first is self.primary else (self.first, self.primary)
        return sum(len(event.payload) + len(event.setup) + len(event.unresolved) for event in events)

    def observe(self, event: Event) -> None:
        self.truncated |= event.truncated
        self.error |= event.error
        if self.first.usbpcap and self.first.kind != "control" and event.endpoint != self.first.endpoint:
            # Some USBPcap IRPs submit on OUT and return distinct data on IN.
            self.opposite = event
            return
        if not event.payload:
            if not self.primary.payload and event.omitted_payload_bytes > self.primary.omitted_payload_bytes:
                self.primary = event
            return
        previous = self.primary
        if previous.payload:
            if previous.payload == event.payload:
                return
            shorter, longer = sorted((previous, event), key=lambda record: len(record.payload))
            if shorter.truncated and longer.payload.startswith(shorter.payload):
                self.primary = longer
                return
            self.conflict = True
            preferred = "complete" if self.first.direction == "in" else "submit"
            if previous.event == preferred or event.event != preferred:
                return
        self.primary = event


class Correlator:
    """Pair repeated IDs only while a matching request is outstanding."""

    def __init__(self, limit: int = 8192, byte_limit: int = MAX_PENDING_BYTES):
        if limit < 1 or byte_limit < 1:
            raise ValueError("correlation limits must be positive")
        self.limit = limit
        self.byte_limit = byte_limit
        self.pending_bytes = 0
        self.pending: OrderedDict[tuple, Transfer] = OrderedDict()

    def _pop(self, key: tuple) -> Transfer | None:
        transfer = self.pending.pop(key, None)
        if transfer is not None:
            self.pending_bytes -= transfer.retained_bytes()
        return transfer

    def _store(self, key: tuple, transfer: Transfer) -> Iterator[Transfer]:
        self.pending[key] = transfer
        self.pending_bytes += transfer.retained_bytes()
        while len(self.pending) > self.limit or self.pending_bytes > self.byte_limit:
            _, oldest = self.pending.popitem(last=False)
            self.pending_bytes -= oldest.retained_bytes()
            oldest.outcome = "correlation_limit"
            yield oldest

    def feed(self, event: Event) -> Iterator[Transfer]:
        key = request_key(event)
        if key is None:
            yield Transfer(event, event, outcome="uncorrelated",
                           truncated=event.truncated, error=event.error)
            return
        if event.event == "submit":
            if previous := self._pop(key):
                previous.outcome = "request_id_reused"
                yield previous
            yield from self._store(key, Transfer(event, event, truncated=event.truncated, error=event.error))
        elif event.event == "data":
            if waiting := self.pending.get(key):
                self.pending_bytes -= waiting.retained_bytes()
                waiting.observe(event)
            else:
                waiting = Transfer(event, event, outcome="missing_submission",
                                   truncated=event.truncated, error=event.error)
            yield from self._store(key, waiting)
        else:
            waiting = self._pop(key)
            if waiting is None:
                yield Transfer(event, event, outcome="missing_submission",
                               truncated=event.truncated, error=event.error)
            else:
                waiting.observe(event)
                if waiting.first.event == "submit":
                    waiting.outcome = "paired"
                yield waiting

    def finish(self) -> Iterator[Transfer]:
        while self.pending:
            _, transfer = self.pending.popitem(last=False)
            self.pending_bytes -= transfer.retained_bytes()
            yield transfer


@dataclass
class Stream:
    frames: int = 0
    frame_payload_bytes: int = 0
    first_frame: int | None = None
    last_frame: int | None = None
    first_timestamp: str | None = None
    last_timestamp: str | None = None
    frame_issues: Counter = field(default_factory=Counter)
    lengths: Counter = field(default_factory=Counter)
    frequencies: Counter = field(default_factory=Counter)
    outcomes: Counter = field(default_factory=Counter)
    truncated_frames: int = 0
    unresolved_bytes: int = 0
    omitted_payload_frames: int = 0
    omitted_payload_bytes: int = 0
    errors: int = 0
    truncated_transfers: int = 0
    conflicting_transfers: int = 0
    interval_count: int = 0
    interval_sum: Decimal = Decimal(0)
    interval_min: Decimal | None = None
    interval_max: Decimal | None = None
    previous_time: Decimal | None = None
    pattern_sample: Counter[bytes] = field(default_factory=Counter)
    pattern_observations: int = 0

    def see_frame(self, event: Event) -> None:
        if self.first_frame is None:
            self.first_frame, self.first_timestamp = event.frame, event.timestamp
        self.last_frame, self.last_timestamp = event.frame, event.timestamp
        self.frames += 1
        self.frame_payload_bytes += len(event.payload)
        self.truncated_frames += event.truncated
        self.unresolved_bytes += len(event.unresolved)
        if event.omitted_payload_bytes:
            self.omitted_payload_frames += 1
            self.omitted_payload_bytes += event.omitted_payload_bytes
        if event.issue:
            self.frame_issues[event.issue] += 1
        if event.relative is not None:
            now = Decimal(event.relative)
            if self.previous_time is not None:
                interval = now - self.previous_time
                self.interval_count += 1
                self.interval_sum += interval
                self.interval_min = interval if self.interval_min is None else min(interval, self.interval_min)
                self.interval_max = interval if self.interval_max is None else max(interval, self.interval_max)
            self.previous_time = now
        else:
            self.previous_time = None

    def see_transfer(self, transfer: Transfer, *events: Event) -> None:
        self.lengths[sum(len(event.payload) for event in events)] += 1
        for event in events:
            self.frequencies.update(event.payload)
            if event.payload and self.pattern_observations < 256:
                # Retain fixed-size fingerprints instead of holding sampled payloads.
                self.pattern_sample[blake2b(event.payload, digest_size=16).digest()] += 1
                self.pattern_observations += 1
        self.outcomes[transfer.outcome] += 1
        self.errors += transfer.error
        self.truncated_transfers += transfer.truncated
        self.conflicting_transfers += transfer.conflict

    def result(self) -> dict:
        count = sum(self.lengths.values())
        size = sum(self.frequencies.values())
        bearing = count - self.lengths[0]
        return {
            "frames": self.frames,
            "first_frame": self.first_frame, "last_frame": self.last_frame,
            "first_timestamp": self.first_timestamp, "last_timestamp": self.last_timestamp,
            "frame_payload_bytes": self.frame_payload_bytes,
            "logical_transfers": count, "data_bearing_transfers": bearing,
            "captured_payload_bytes": size,
            "payload_length": {
                "min": min(self.lengths, default=None), "max": max(self.lengths, default=None),
                "mean": size / count if count else None,
                "distribution": dict(sorted(self.lengths.items())),
            },
            "frame_interval_seconds": {
                "count": self.interval_count,
                "min": str(self.interval_min) if self.interval_count else None,
                "max": str(self.interval_max) if self.interval_count else None,
                "mean": str(self.interval_sum / self.interval_count) if self.interval_count else None,
            },
            "byte_frequency": {f"{byte:02x}": total for byte, total in sorted(self.frequencies.items())},
            "entropy_bits_per_byte": max(0.0, -sum(
                (total / size) * log2(total / size) for total in self.frequencies.values()
            )) if size else None,
            "printable_ascii_ratio": sum(self.frequencies[i] for i in range(32, 127)) / size if size else None,
            "transfer_errors": self.errors, "truncated_frames": self.truncated_frames,
            "truncated_transfers": self.truncated_transfers, "transfer_outcomes": dict(self.outcomes),
            "conflicting_payload_transfers": self.conflicting_transfers,
            "unresolved_frame_bytes": self.unresolved_bytes, "frame_issues": dict(self.frame_issues),
            "omitted_payload_frames": self.omitted_payload_frames,
            "reported_omitted_payload_bytes": self.omitted_payload_bytes,
            "payload_repetition_sample": {
                "observations": self.pattern_observations, "distinct": len(self.pattern_sample),
                "repeated_observations": self.pattern_observations - len(self.pattern_sample),
                "most_frequent_count": max(self.pattern_sample.values(), default=0),
            },
        }


class CaptureObserver(Protocol):
    def observe_event(self, event: Event) -> None: ...
    def observe_transfer(self, transfer: Transfer) -> None: ...


def consume_capture(events: Iterable[Event], *observers: CaptureObserver, pending_limit: int = 8192) -> None:
    """Feed multiple analyses from one frame and correlation pass."""
    correlator = Correlator(pending_limit)
    for event in events:
        for observer in observers:
            observer.observe_event(event)
        for transfer in correlator.feed(event):
            for observer in observers:
                observer.observe_transfer(transfer)
    for transfer in correlator.finish():
        for observer in observers:
            observer.observe_transfer(transfer)


class Inventory:
    """Aggregate observed devices and endpoints in a single capture pass."""

    def __init__(self) -> None:
        self.devices: dict[Device, Stream] = {}
        self.endpoints: dict[tuple, Stream] = {}
        self.descriptors: dict[Device, dict[tuple, int]] = {}
        self.string_indices: dict[Device, tuple[int, int, int]] = {}
        self.strings: dict[Device, dict[tuple[int, str, int, str], int]] = {}

    def stream(self, event: Event) -> Stream:
        direction = event.direction
        address = event.endpoint
        if event.kind == "control" and address is not None:
            address = (address & 127) | (128 if direction == "in" else 0)
        key = (event.device, address, direction, event.kind)
        if key not in self.endpoints:
            self.endpoints[key] = Stream()
        return self.endpoints[key]

    def observe_transfer(self, transfer: Transfer) -> None:
        self.devices[transfer.first.device].see_transfer(transfer, *transfer.data_events())
        self.stream(transfer.first).see_transfer(transfer, transfer.primary)
        if transfer.opposite is not None:
            self.stream(transfer.opposite).see_transfer(transfer, transfer.opposite)
        if transfer.first.kind == "control":
            self.observe_descriptor_string(transfer)

    def observe_descriptor_string(self, transfer: Transfer) -> None:
        start, reply = transfer.first, transfer.primary
        setup, data = start.setup, reply.payload
        if (len(setup) != 8 or setup[:2] != b"\x80\x06" or transfer.error
            or transfer.conflict or transfer.truncated or transfer.outcome != "paired"):
            return
        if setup[3] == 1:
            self.string_indices.pop(start.device, None)
            if len(data) >= 18 and data[:2] == b"\x12\x01":
                self.string_indices[start.device] = (reply.frame, data[14], data[15])
        elif setup[3] == 3 and setup[2] and len(data) >= 2 and data[1] == 3:
            indices = self.string_indices.get(start.device)
            if indices is None or not 2 <= data[0] <= len(data) or data[0] % 2:
                return
            descriptor_frame, manufacturer, product = indices
            name = data[2:data[0]].decode("utf-16-le", errors="replace")
            value = "".join(char if char.isprintable() else " " for char in name).strip()
            language = int.from_bytes(setup[4:6], "little")
            if value:
                for field, index in (("manufacturer", manufacturer), ("product", product)):
                    if setup[2] == index:
                        names = self.strings.setdefault(start.device, {})
                        names.setdefault((descriptor_frame, field, language, value), reply.frame)

    def observe_event(self, event: Event) -> None:
        if event.device not in self.devices:
            self.devices[event.device] = Stream()
        self.devices[event.device].see_frame(event)
        self.stream(event).see_frame(event)
        if event.descriptor:
            observations = self.descriptors.setdefault(event.device, {})
            observations.setdefault(tuple(sorted(event.descriptor.items())), event.frame)

    def result(self) -> dict:
        device_rows = []
        for key, stats in self.devices.items():
            seen = self.descriptors.get(key, {})
            identities = {(dict(values).get("vid"), dict(values).get("pid")) for values in seen}
            complete = {identity for identity in identities if None not in identity}
            device_rows.append({
                **device_fields(key),
                "identity_status": "conflicting_observations" if len(complete) > 1
                else "observed" if seen else "unavailable",
                "device_descriptor_observations": [
                    {"frame": frame, **dict(values)} for values, frame in seen.items()
                ],
                "observed_strings": [
                    {"descriptor_frame": descriptor, "field": name, "language_id": language,
                     "value": value, "frame": frame}
                    for (descriptor, name, language, value), frame in self.strings.get(key, {}).items()
                ],
                **stats.result(),
            })
        return {
            "usb_frames": sum(row["frames"] for row in device_rows),
            "logical_transfers": sum(row["logical_transfers"] for row in device_rows),
            "captured_payload_bytes": sum(row["captured_payload_bytes"] for row in device_rows),
            "devices": device_rows,
            "endpoints": [
                {**device_fields(device), "endpoint": address, "direction": direction,
                 "transfer_type": kind, **stats.result()}
                for (device, address, direction, kind), stats in self.endpoints.items()
            ],
        }


def inventory(events: Iterable[Event], pending_limit: int = 8192) -> dict:
    analysis = Inventory()
    consume_capture(events, analysis, pending_limit=pending_limit)
    return analysis.result()
