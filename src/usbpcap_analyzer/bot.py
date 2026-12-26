"""Passive parsing and correlation of USB Mass Storage Bulk-Only Transport."""

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterator

from .analysis import device_fields
from .models import Device, Event
from .scsi import DataStage, decode_command, decode_response

CBW_SIGNATURE = b"USBC"
CSW_SIGNATURE = b"USBS"
MAX_OPEN_COMMANDS = 8192
MAX_KNOWN_PIPES = 8192


def little(data: bytes, start: int, end: int) -> int:
    return int.from_bytes(data[start:end], "little")


@dataclass(frozen=True, slots=True)
class CommandWrapper:
    tag: int
    length: int
    direction: str | None
    lun: int
    cdb: bytes


def parse_cbw(data: bytes) -> CommandWrapper | None:
    if (len(data) != 31 or not data.startswith(CBW_SIGNATURE) or data[12] & 0x7f
        or data[13] & 0xf0 or not 1 <= data[14] <= 16):
        return None
    length = little(data, 8, 12)
    return CommandWrapper(little(data, 4, 8), length, ("in" if data[12] & 128 else "out") if length else None,
                          data[13], data[15:15 + data[14]])


@dataclass(frozen=True, slots=True)
class StatusWrapper:
    tag: int
    residue: int
    code: int


def parse_csw(data: bytes) -> StatusWrapper | None:
    if len(data) != 13 or not data.startswith(CSW_SIGNATURE) or data[12] > 2:
        return None
    return StatusWrapper(little(data, 4, 8), little(data, 8, 12), data[12])


@dataclass(slots=True)
class Transaction:
    frame: int
    timestamp: str | None
    command: CommandWrapper
    peer: int | None
    peer_source: str | None
    interface: int | None
    usb_error: bool = False
    data: dict[int, DataStage] = field(default_factory=dict)

    def collect(self, event: Event) -> bool:
        if event.direction != self.command.direction:
            return False
        if event.direction == "in" and self.peer is not None and self.peer != event.endpoint:
            return False
        endpoint = event.endpoint
        if endpoint not in self.data:
            self.data[endpoint] = DataStage()
        capture_response = self.command.direction == "in" and self.command.cdb[0] in (3, 0x12, 0x25, 0x9e)
        self.data[endpoint].observe(event, capture_response)
        return True

    def result(self, outcome: str, endpoint: int, *, status: Event | None = None,
               csw: StatusWrapper | None = None) -> dict:
        target = endpoint if self.command.direction == "out" else self.peer
        if target is None and len(self.data) == 1:
            target = next(iter(self.data))
        stage = self.data.get(target, DataStage())
        command = decode_command(self.command.cdb)
        issues = []
        if command.get("issue"):
            issues.append("invalid_cdb_length")
        if outcome != "complete":
            issues.append(outcome)
        if stage.truncated:
            issues.append("truncated_data")
        if stage.omitted_payload_bytes:
            issues.append("payload_omitted_by_capture")
        if self.usb_error or stage.usb_error or (status is not None and status.error):
            issues.append("usb_transfer_error")
        if len(self.data) > 1:
            issues.append("data_on_multiple_candidate_pipes")
        if stage.bytes_captured > self.command.length:
            issues.append("captured_data_exceeds_command_length")
        if csw is not None and csw.code != 2:
            processed = self.command.length - csw.residue
            if processed < 0:
                issues.append("residue_exceeds_command_length")
            elif stage.accounted_bytes < processed:
                issues.append("short_data_with_usb_error" if stage.usb_error else "missing_data")
            elif self.command.direction == "in" and stage.accounted_bytes > processed:
                issues.append("data_exceeds_reported_processed_length")
        row = {
            "type": "transaction", "outcome": outcome, "command_frame": self.frame,
            "command_timestamp": self.timestamp,
            "status_frame": status.frame if status else None,
            "status_timestamp": status.timestamp if status else None,
            "tag": self.command.tag, "lun": self.command.lun, "interface_number": self.interface,
            "bulk_out": endpoint, "bulk_in": self.peer, "pipe_source": self.peer_source,
            "declared_data_bytes": self.command.length, "data_direction": self.command.direction,
            "data": stage.result(), "data_endpoint": target, "issues": issues, "scsi": command,
            "residue": csw.residue if csw else None,
            "command_status": ("passed", "failed", "phase_error")[csw.code] if csw else None,
        }
        if csw is not None and csw.code == 0 and not command.get("issue"):
            if response := decode_response(command, bytes(stage.response_prefix)):
                row["response"] = response
        return row


class BotDecoder:
    """Correlate one outstanding command per bulk OUT pipe and preserve frame provenance."""

    description = "USB Mass Storage Bulk-Only Transport and basic SCSI"

    def __init__(self, bulk_out: int | None = None, bulk_in: int | None = None):
        self.bulk_out = bulk_out
        self.bulk_in = bulk_in
        self.pending: OrderedDict[tuple[Device, int], Transaction] = OrderedDict()
        self.active_pipes: dict[Device, set[int]] = {}
        self.learned: OrderedDict[tuple[Device, int], int] = OrderedDict()

    def _finish(self, key: tuple[Device, int], outcome: str, **kwargs) -> dict:
        transfer = self.pending.pop(key)
        active = self.active_pipes[key[0]]
        active.remove(key[1])
        if not active:
            del self.active_pipes[key[0]]
        return {**device_fields(key[0]), **transfer.result(outcome, key[1], **kwargs)}

    def feed(self, event: Event, peer: tuple[int, int] | None = None) -> Iterator[dict]:
        """Accept bulk data-bearing stages in capture order and emit completed transactions."""
        if event.kind != "bulk" or event.endpoint is None:
            return
        expected_event = "submit" if event.direction == "out" else "complete"
        if event.event != expected_event or not (
            event.payload or event.truncated or event.error or event.omitted_payload_bytes
        ):
            if event.error and event.direction == "out":
                active = self.pending.get((event.device, event.endpoint))
                if active is not None:
                    active.usb_error = True
            return
        if event.direction == "out":
            if self.bulk_out is None or self.bulk_out == event.endpoint:
                yield from self._out(event, peer)
        elif self.bulk_in is None or event.endpoint == self.bulk_in:
            yield from self._in(event)

    def _out(self, event: Event, peer: tuple[int, int] | None) -> Iterator[dict]:
        key = (event.device, event.endpoint)
        pending = self.pending.get(key)
        command = parse_cbw(event.payload) if not event.truncated and not event.issue else None
        if command is not None:
            if pending is not None:
                # A bulk data block can itself match the CBW byte pattern.
                if (pending.command.direction == "out" and
                    pending.data.get(event.endpoint, DataStage()).accounted_bytes + len(event.payload)
                    <= pending.command.length):
                    pending.collect(event)
                    return
                yield self._finish(key, "missing_status")
            if self.bulk_in is not None:
                endpoint, source = self.bulk_in, "selected"
            elif peer is not None:
                endpoint, source = peer[0], "descriptor"
            else:
                endpoint = self.learned.get(key)
                source = "observed_status" if endpoint is not None else None
            self.pending[key] = Transaction(event.frame, event.timestamp, command, endpoint, source,
                                            peer[1] if peer else None)
            self.active_pipes.setdefault(event.device, set()).add(event.endpoint)
            if len(self.pending) > MAX_OPEN_COMMANDS:
                yield self._finish(next(iter(self.pending)), "correlation_limit")
        elif pending is not None and pending.collect(event):
            return
        elif event.payload.startswith(CBW_SIGNATURE):
            yield self._diagnostic(event, "invalid_cbw")

    def _in(self, event: Event) -> Iterator[dict]:
        matching_pipes = []
        for endpoint in self.active_pipes.get(event.device, ()):
            key = (event.device, endpoint)
            pending = self.pending[key]
            if pending.peer in (None, event.endpoint):
                matching_pipes.append((key, pending))
        status = parse_csw(event.payload) if not event.truncated and not event.issue else None
        if status is not None:
            matching_tags = [(key, pending) for key, pending in matching_pipes if pending.command.tag == status.tag]
            established = [(key, pending) for key, pending in matching_tags if pending.peer is not None]
            matching_tags = established or matching_tags
            if len(matching_tags) == 1:
                key, pending = matching_tags[0]
                if pending.peer is None:
                    pending.peer, pending.peer_source = event.endpoint, "matching_tag"
                    self.learned[key] = event.endpoint
                    self.learned.move_to_end(key)
                    if len(self.learned) > MAX_KNOWN_PIPES:
                        self.learned.popitem(last=False)
                yield self._finish(key, "complete", status=event, csw=status)
                return
            if len(matching_tags) > 1:
                yield self._diagnostic(event, "ambiguous_status", tag=status.tag)
                return
        accepting = [(key, pending) for key, pending in matching_pipes if pending.command.direction == "in"]
        # Prefer an established pipe over another command still seeking its peer.
        bound = [(key, pending) for key, pending in accepting if pending.peer is not None]
        candidates = bound or accepting
        if len(candidates) == 1:
            _, pending = candidates[0]
            accumulated = pending.data.get(event.endpoint, DataStage()).accounted_bytes
            if (status is None and event.payload.startswith(CSW_SIGNATURE)
                and (accumulated >= pending.command.length or
                     (event.truncated and len(event.payload) >= 8
                      and little(event.payload, 4, 8) == pending.command.tag))):
                yield self._diagnostic(event, "invalid_csw")
                return
            if status is None or accumulated + len(event.payload) <= pending.command.length:
                pending.collect(event)
                return
        if status is not None:
            yield self._diagnostic(event, "unmatched_status", tag=status.tag)
        elif event.payload.startswith(CSW_SIGNATURE):
            yield self._diagnostic(event, "invalid_csw")
        elif len(candidates) > 1:
            yield self._diagnostic(event, "ambiguous_data")

    def reset(self, device: Device, interface: int) -> Iterator[dict]:
        active = [key for key, value in self.pending.items() if key[0] == device and value.interface == interface]
        if not active:
            unknown = [key for key, value in self.pending.items() if key[0] == device and value.interface is None]
            active = unknown if len(unknown) == 1 else []
        for key in active:
            yield self._finish(key, "reset_before_status")

    def _diagnostic(self, event: Event, issue: str, **details) -> dict:
        return {**device_fields(event.device), "type": "diagnostic", "issue": issue,
                "frame": event.frame, "timestamp": event.timestamp, "endpoint": event.endpoint, **details}

    def finish(self) -> Iterator[dict]:
        while self.pending:
            yield self._finish(next(iter(self.pending)), "missing_status")
