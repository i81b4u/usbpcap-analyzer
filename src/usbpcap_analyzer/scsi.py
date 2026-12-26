"""Read-only SCSI command and response summaries for USB storage."""

from dataclasses import dataclass, field

from .models import Event

MAX_DATA_REFERENCES = 64

BLOCK_COMMANDS = {
    0x08: ("READ(6)", 6), 0x0a: ("WRITE(6)", 6),
    0x28: ("READ(10)", 10), 0x2a: ("WRITE(10)", 10),
    0xa8: ("READ(12)", 12), 0xaa: ("WRITE(12)", 12),
    0x88: ("READ(16)", 16), 0x8a: ("WRITE(16)", 16),
}
COMMANDS = {
    **BLOCK_COMMANDS,
    0x00: ("TEST UNIT READY", 6), 0x03: ("REQUEST SENSE", 6),
    0x12: ("INQUIRY", 6), 0x1a: ("MODE SENSE(6)", 6),
    0x1b: ("START STOP UNIT", 6), 0x1e: ("PREVENT ALLOW MEDIUM REMOVAL", 6),
    0x25: ("READ CAPACITY(10)", 10), 0x35: ("SYNCHRONIZE CACHE(10)", 10),
    0x5a: ("MODE SENSE(10)", 10), 0x9e: ("SERVICE ACTION IN(16)", 16),
    0xa0: ("REPORT LUNS", 12),
}


def big(data: bytes, start: int, end: int) -> int:
    return int.from_bytes(data[start:end], "big")


def decode_command(cdb: bytes) -> dict:
    """Summarize common SCSI command descriptor blocks, keeping unknown bytes in hex."""
    opcode = cdb[0]
    name, minimum = COMMANDS.get(opcode, ("UNKNOWN", 1))
    row = {"opcode": opcode, "name": name, "cdb_hex": cdb.hex()}
    if len(cdb) < minimum:
        return {**row, "issue": f"expected at least {minimum} CDB bytes"}
    if opcode in BLOCK_COMMANDS:
        if minimum == 6:
            address, blocks = big(cdb, 1, 4) & 0x1fffff, cdb[4] or 256
        elif minimum == 10:
            address, blocks = big(cdb, 2, 6), big(cdb, 7, 9)
        elif minimum == 12:
            address, blocks = big(cdb, 2, 6), big(cdb, 6, 10)
        else:
            address, blocks = big(cdb, 2, 10), big(cdb, 10, 14)
        row.update(lba=address, blocks=blocks)
    elif opcode == 0x12:
        row.update(evpd=bool(cdb[1] & 1), page_code=cdb[2], allocation_length=big(cdb, 3, 5))
    elif opcode == 0x03:
        row.update(descriptor_format=bool(cdb[1] & 1), allocation_length=cdb[4])
    elif opcode == 0x9e:
        row["service_action"] = cdb[1] & 31
        if row["service_action"] == 0x10:
            row.update(name="READ CAPACITY(16)", allocation_length=big(cdb, 10, 14))
    return row


def decode_response(command: dict, data: bytes) -> dict | None:
    """Decode bounded prefixes of selected response types."""
    name = command["name"]
    if name == "INQUIRY" and not command.get("evpd") and len(data) >= 5:
        fields = {"peripheral_type": data[0] & 31, "removable": bool(data[1] & 128)}
        for label, start, end in (("vendor", 8, 16), ("product", 16, 32), ("revision", 32, 36)):
            if len(data) >= end and data[4] + 5 >= end:
                fields[label] = data[start:end].decode("ascii", "replace").rstrip(" \0")
        return fields
    if name == "READ CAPACITY(10)" and len(data) >= 8:
        lba, size = big(data, 0, 4), big(data, 4, 8)
        return {"last_lba": lba, "block_size": size,
                "capacity_bytes": (lba + 1) * size if lba != 0xffffffff else None}
    if name == "READ CAPACITY(16)" and len(data) >= 12:
        lba, size = big(data, 0, 8), big(data, 8, 12)
        return {"last_lba": lba, "block_size": size, "capacity_bytes": (lba + 1) * size}
    if name == "REQUEST SENSE" and data:
        code = data[0] & 127
        if code in (0x70, 0x71) and len(data) >= 3:
            return {"response_code": code, "sense_key": data[2] & 15,
                    "asc": data[12] if len(data) >= 13 and data[7] >= 5 else None,
                    "ascq": data[13] if len(data) >= 14 and data[7] >= 6 else None}
        if code in (0x72, 0x73) and len(data) >= 4:
            return {"response_code": code, "sense_key": data[1] & 15, "asc": data[2], "ascq": data[3]}
    return None


@dataclass(slots=True)
class DataStage:
    bytes_captured: int = 0
    omitted_payload_bytes: int = 0
    frames: int = 0
    first_frame: int | None = None
    last_frame: int | None = None
    references: list[int] = field(default_factory=list)
    response_prefix: bytearray = field(default_factory=bytearray)
    truncated: bool = False
    usb_error: bool = False

    def observe(self, event: Event, capture_response: bool) -> None:
        if self.first_frame is None:
            self.first_frame = event.frame
        self.last_frame = event.frame
        self.frames += 1
        self.bytes_captured += len(event.payload)
        if len(self.references) < MAX_DATA_REFERENCES:
            self.references.append(event.frame)
        if capture_response and not (self.truncated or self.omitted_payload_bytes):
            self.response_prefix.extend(event.payload[:96 - len(self.response_prefix)])
        self.omitted_payload_bytes += event.omitted_payload_bytes
        self.truncated |= event.truncated or event.issue is not None
        self.usb_error |= event.error

    def result(self) -> dict:
        return {
            "captured_bytes": self.bytes_captured, "frame_count": self.frames,
            "reported_omitted_bytes": self.omitted_payload_bytes,
            "first_frame": self.first_frame, "last_frame": self.last_frame,
            "frames": self.references, "frame_references_limited": self.frames > len(self.references),
            "truncated": self.truncated, "usb_error": self.usb_error,
        }

    @property
    def accounted_bytes(self) -> int:
        return self.bytes_captured + self.omitted_payload_bytes
