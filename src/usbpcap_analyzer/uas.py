"""Passive USB Attached SCSI correlation for capture streams."""

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterator

from .models import Event
from .scsi import DataStage, big, decode_command, decode_response

MAX_PENDING = 8192
COMMAND, SENSE, RESPONSE, TASK, READ_READY, WRITE_READY = 1, 3, 4, 5, 6, 7
STATUS_NAMES = {0: "good", 2: "check_condition", 8: "busy", 0x18: "reservation_conflict",
                0x28: "task_set_full", 0x30: "aca_active", 0x40: "task_aborted"}
TASK_NAMES = {1: "ABORT TASK", 2: "ABORT TASK SET", 4: "CLEAR TASK SET",
              8: "LOGICAL UNIT RESET", 0x40: "QUERY TASK", 0x80: "QUERY TASK SET",
              0x81: "QUERY ASYNC EVENT"}


@dataclass(frozen=True, slots=True)
class UasPipes:
    command: int
    status: int
    data_in: int
    data_out: int

    def __post_init__(self) -> None:
        if (not 1 <= self.command <= 15 or not 1 <= self.data_out <= 15
            or not 0x81 <= self.status <= 0x8f or not 0x81 <= self.data_in <= 0x8f
            or self.command == self.data_out or self.status == self.data_in):
            raise ValueError("UAS requires distinct command and data OUT, and status and data IN endpoint addresses")

    def contains(self, endpoint: int | None) -> bool:
        return endpoint in (self.command, self.status, self.data_in, self.data_out)


@dataclass(slots=True)
class Task:
    frame: int
    timestamp: str | None
    lun: bytes
    command: dict | None
    priority: int | None = None
    task_attribute: int | None = None
    management: dict | None = None
    status: dict | None = None
    reads_pending: set[int] = field(default_factory=set)
    data: dict[str, DataStage] = field(default_factory=dict)
    ready_frames: dict[str, int] = field(default_factory=dict)
    data_links: set[str] = field(default_factory=set)
    issues: set[str] = field(default_factory=set)

    def needs_data(self) -> str | None:
        if self.command is None:
            return None
        name = self.command["name"]
        if self.command.get("blocks"):
            if name.startswith("READ"):
                return "in"
            if name.startswith("WRITE"):
                return "out"
        if name.startswith("READ CAPACITY") or self.command.get("allocation_length"):
            return "in"
        return None

    def result(self, tag: int, outcome: str) -> dict:
        if outcome != "complete":
            self.issues.add(outcome)
        if self.reads_pending:
            self.issues.add("missing_data_completion")
        if self.command and self.command.get("issue"):
            self.issues.add("invalid_cdb_length")
        direction = self.needs_data()
        if self.status and self.status.get("scsi_status") == 0 and direction and direction not in self.data:
            self.issues.add("data_unattributed_or_missing")
        for stage in self.data.values():
            if stage.truncated:
                self.issues.add("truncated_data")
            if stage.omitted_payload_bytes:
                self.issues.add("payload_omitted_by_capture")
            if stage.usb_error:
                self.issues.add("usb_transfer_error")
        row = {
            "type": "transaction", "outcome": outcome, "tag": tag, "lun_hex": self.lun.hex(),
            "command_frame": self.frame, "command_timestamp": self.timestamp,
            "scsi": self.command, "task_management": self.management, "status": self.status,
            "priority": self.priority, "task_attribute": self.task_attribute,
            "data": {direction: stage.result() for direction, stage in self.data.items()},
            "ready_frames": self.ready_frames, "data_association": sorted(self.data_links),
            "issues": sorted(self.issues),
        }
        if self.command and "in" in self.data and self.status and self.status.get("scsi_status") == 0:
            response = decode_response(self.command, bytes(self.data["in"].response_prefix))
            if response:
                row["response"] = response
        return row


class UasDecoder:
    """Track independent tags within one UAS interface without guessing untagged data."""

    description = "USB Attached SCSI commands, ready and status IUs"

    def __init__(self, pipes: UasPipes):
        self.pipes = pipes
        self.pending: OrderedDict[int, Task] = OrderedDict()
        self.requests: OrderedDict[int, int] = OrderedDict()
        self.ready: dict[str, int] = {}

    @staticmethod
    def _diagnostic(event: Event, issue: str, **fields) -> dict:
        return {"type": "diagnostic", "frame": event.frame, "timestamp": event.timestamp,
                "endpoint": event.endpoint, "issue": issue, **fields}

    def _close_window(self, tag: int) -> None:
        for direction in ("in", "out"):
            if self.ready.get(direction) == tag:
                del self.ready[direction]

    def _finish(self, tag: int, outcome: str) -> dict:
        task = self.pending.pop(tag)
        self._close_window(tag)
        for request in task.reads_pending:
            self.requests.pop(request, None)
        return task.result(tag, outcome)

    def _finish_if_ready(self, tag: int) -> Iterator[dict]:
        task = self.pending.get(tag)
        if task is not None and task.status is not None and not task.reads_pending:
            yield self._finish(tag, "complete")

    def feed(self, event: Event) -> Iterator[dict]:
        if event.kind != "bulk":
            return
        if event.endpoint == self.pipes.command and event.event == "submit" and event.payload:
            yield from self._command(event)
        elif event.endpoint == self.pipes.status and event.event == "complete" and event.payload:
            yield from self._status(event)
        elif event.endpoint == self.pipes.data_in and event.event in ("submit", "complete", "error"):
            yield from self._read(event)
        elif event.endpoint == self.pipes.data_out and event.event == "submit":
            yield from self._data(event, "out")

    def _command(self, event: Event) -> Iterator[dict]:
        data = event.payload
        if not event.truncated and not event.issue and len(data) >= 32 and data[0] == COMMAND:
            additional = data[6]
            cdb = data[16:]
            if not additional & 3 and len(cdb) == 16 + additional:
                task = Task(event.frame, event.timestamp, data[8:16], decode_command(cdb),
                            priority=(data[4] >> 3) & 15, task_attribute=data[4] & 7)
            else:
                yield self._diagnostic(event, "invalid_command_iu_length")
                return
        elif not event.truncated and not event.issue and len(data) == 16 and data[0] == TASK:
            function = data[4]
            task = Task(event.frame, event.timestamp, data[8:16], None, management={
                "function": function, "name": TASK_NAMES.get(function, "UNKNOWN TASK MANAGEMENT"),
                "managed_tag": big(data, 6, 8),
            })
        else:
            yield self._diagnostic(event, "invalid_command_iu")
            return
        tag = big(data, 2, 4)
        if data[1] or tag == 0:
            yield self._diagnostic(event, "invalid_iu_header", tag=tag)
            return
        if tag in self.pending:
            yield self._finish(tag, "tag_reused")
        self.pending[tag] = task
        if len(self.pending) > MAX_PENDING:
            yield self._finish(next(iter(self.pending)), "correlation_limit")

    def _status(self, event: Event) -> Iterator[dict]:
        data = event.payload
        if len(data) < 4 or data[1] or not (tag := big(data, 2, 4)):
            yield self._diagnostic(event, "invalid_iu_header")
            return
        task = self.pending.get(tag)
        if task is None:
            yield self._diagnostic(event, "unmatched_status_iu", tag=tag, iu_id=data[0])
            return
        if task.status is not None:
            yield self._diagnostic(event, "duplicate_status_iu", tag=tag, iu_id=data[0])
            return
        code = data[0]
        if code in (READ_READY, WRITE_READY) and len(data) == 4 and not (event.issue or event.truncated):
            direction = "in" if code == READ_READY else "out"
            if task.management is not None or task.needs_data() not in (None, direction):
                yield self._diagnostic(event, "unexpected_ready_iu", tag=tag, iu_id=code)
                return
            self.ready[direction] = tag
            task.ready_frames[direction] = event.frame
            return
        status = {"frame": event.frame, "timestamp": event.timestamp, "iu_id": code}
        if code == SENSE and len(data) >= 16:
            reported = big(data, 14, 16)
            status.update(scsi_status=data[6], name=STATUS_NAMES.get(data[6], "unknown_status"),
                          qualifier=big(data, 4, 6), declared_sense_bytes=reported)
            if reported > len(data) - 16 or event.truncated:
                task.issues.add("truncated_sense_iu")
            sense = decode_response({"name": "REQUEST SENSE"}, data[16:16 + reported])
            if sense is not None:
                status["sense"] = sense
        elif code == RESPONSE and len(data) >= 8:
            status.update(response_code=data[7], additional_info_hex=data[4:7].hex(), name="response")
        else:
            yield self._diagnostic(event, "unsupported_or_short_status_iu", tag=tag, iu_id=code)
            return
        if event.error or event.issue or event.truncated:
            task.issues.add("status_capture_issue")
        task.status = status
        self._close_window(tag)
        yield from self._finish_if_ready(tag)

    def _read(self, event: Event) -> Iterator[dict]:
        request = event.request_id
        if event.event == "submit":
            tag = event.stream_id if event.stream_id else self.ready.get("in")
            if request is not None and tag in self.pending and self.pending[tag].status is None:
                if request in self.requests:
                    previous = self.requests.pop(request)
                    self.pending[previous].reads_pending.discard(request)
                    self.pending[previous].issues.add("read_urb_id_reused")
                    if previous != tag:
                        yield from self._finish_if_ready(previous)
                self.requests[request] = tag
                self.pending[tag].reads_pending.add(request)
                if len(self.requests) > MAX_PENDING:
                    evicted_request, previous = self.requests.popitem(last=False)
                    self.pending[previous].reads_pending.discard(evicted_request)
                    self.pending[previous].issues.add("data_correlation_limit")
                    yield from self._finish_if_ready(previous)
            return
        tag = self.requests.pop(request, None) if request is not None else None
        if tag is not None:
            self.pending[tag].reads_pending.discard(request)
        if event.stream_id and tag is not None and event.stream_id != tag:
            self.pending[tag].issues.add("conflicting_stream_id")
            yield self._diagnostic(event, "conflicting_stream_id", tag=tag, stream_id=event.stream_id)
        else:
            yield from self._data(event, "in", bound_tag=tag)
        if tag is not None:
            yield from self._finish_if_ready(tag)

    def _data(self, event: Event, direction: str, *, bound_tag: int | None = None) -> Iterator[dict]:
        if not (event.payload or event.omitted_payload_bytes or event.truncated or event.error):
            return
        if event.stream_id:
            tag, association = event.stream_id, "stream_id"
        elif bound_tag is not None:
            tag, association = bound_tag, "read_urb_id"
        elif direction == "out":
            tag, association = self.ready.get(direction), "write_ready"
        else:
            tag, association = None, ""
        task = self.pending.get(tag) if tag is not None else None
        if task is None or (task.status is not None and bound_tag is None):
            yield self._diagnostic(event, "unattributed_data", direction=direction,
                                   captured_bytes=len(event.payload),
                                   reported_omitted_bytes=event.omitted_payload_bytes)
            return
        if direction not in task.data:
            task.data[direction] = DataStage()
        task.data[direction].observe(event, capture_response=direction == "in")
        task.data_links.add(association)

    def finish(self, outcome: str = "missing_status") -> Iterator[dict]:
        while self.pending:
            tag = next(iter(self.pending))
            yield self._finish(tag, "complete" if self.pending[tag].status is not None else outcome)
