"""Normalized records shared by the capture and analysis layers."""

from dataclasses import dataclass

Address = tuple[int | None, int | None, int | None, int | None]
Device = Address | tuple[int | None, int | None, int | None, int | None, int]
ADDRESS_FIELDS = ("section", "interface", "bus", "device")
DEVICE_START = "device_start_frame"
TRANSFER_TYPES = {0: "isochronous", 1: "interrupt", 2: "control", 3: "bulk"}


def device_key(row: dict) -> Device:
    address = tuple(row[name] for name in ADDRESS_FIELDS)
    if (start := row.get(DEVICE_START)) is not None:
        return (*address, start)
    return address


@dataclass(slots=True)
class Event:
    """One captured USB frame, with setup and data represented separately."""

    device: Device
    frame: int
    timestamp: str | None
    relative: str | None
    endpoint: int | None
    kind: str
    event: str
    request_id: int | None
    status: int | None
    declared_data_length: int | None
    protocols: str | None
    payload: bytes = b""
    setup: bytes = b""
    unresolved: bytes = b""
    issue: str | None = None
    truncated: bool = False
    descriptor: dict[str, int] | None = None
    stage: int | None = None
    usbpcap: bool = False
    omitted_payload_bytes: int = 0
    stream_id: int | None = None

    @property
    def direction(self) -> str | None:
        if self.setup:
            return "in" if self.setup[0] & 128 else "out"
        if self.endpoint is not None:
            return "in" if self.endpoint & 128 else "out"
        return None

    @property
    def error(self) -> bool:
        return self.event == "error" or (
            self.event == "complete" and self.status not in (0, None)
        )
