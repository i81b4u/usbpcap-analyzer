"""Stream normalized events from TShark's newline-delimited EK output."""

import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any, Iterator

from .analysis import track_device_scopes
from .models import Event, TRANSFER_TYPES

LOG = logging.getLogger(__name__)
# Wireshark wiretap encapsulations, distinct from PCAP linktype numbers.
USBMON, USBMON_MMAP, USBPCAP = 95, 115, 152
CAPTURE_MAGIC = {
    bytes.fromhex(value) for value in
    ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")
}
DESCRIPTOR_FIELDS = {
    "idVendor": "vid", "idProduct": "pid", "bcdUSB": "bcd_usb",
    "bDeviceClass": "class", "bDeviceSubClass": "subclass",
    "bDeviceProtocol": "protocol",
}
DESCRIPTOR_NAMES = set(DESCRIPTOR_FIELDS)


class CaptureError(Exception):
    """The input or TShark backend could not be processed."""


def check_capture_unchanged(path: Path, before: os.stat_result, operation: str) -> os.stat_result:
    message = f"The capture changed during {operation}."
    try:
        after = path.stat()
    except FileNotFoundError as exc:
        raise CaptureError(message) from exc
    if (not os.path.samestat(before, after)
        or (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
        raise CaptureError(message)
    return after


def integer(value: object) -> int | None:
    if isinstance(value, list):
        value = next(iter(value), None)
    if value is None or isinstance(value, (dict, bool)):
        return None
    return int(str(value), 16 if str(value).lower().startswith("0x") else 10)


def find_fields(tree: dict[str, Any], prefix: str, selected: set[str]) -> dict[str, Any]:
    """Find selected fields across EK subtrees, including descriptor trees."""
    result = {}
    stack = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for name, value in node.items():
                if name.startswith(prefix) and name[len(prefix):] in selected:
                    result.setdefault(name[len(prefix):], value)
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(reversed(node))
    return result


def normalize(layers: dict[str, Any]) -> Event:
    frame_fields = layers.get("frame") or {}
    usb = layers.get("usb") or {}
    if isinstance(usb, list):
        usb = usb[0]
    def frame(name: str) -> Any:
        return frame_fields.get("frame_frame_" + name)

    def field(name: str) -> Any:
        return usb.get("usb_usb_" + name)

    data = bytes.fromhex(layers["frame_raw"])
    encap = integer(frame("encap_type"))
    kind = TRANSFER_TYPES.get(integer(field("transfer_type")), "unknown")
    length = integer(field("data_len"))
    stage = integer(field("control_stage"))
    event = {"'S'": "submit", "'C'": "complete", "'E'": "error"}.get(
        field("urb_type"), "unknown"
    )
    setup = b""
    payload = b""
    unresolved = b""
    issue = None
    omitted_payload_bytes = 0
    expected = length or 0
    valid_length = length is not None and length >= 0
    if encap == USBPCAP:
        flow = integer(field("irp_info_direction"))
        event = {0: "submit", 1: "complete"}.get(flow, "unknown")
        if kind == "control":
            event = {0: "submit", 1: "data", 2: "complete", 3: "complete"}.get(stage, event)
        offset = int.from_bytes(data[:2], "little")
        # A USBPcap control pseudoheader adds the stage byte to the base header.
        header_length = 28 if kind == "control" else 27
        if header_length <= offset <= len(data) and valid_length:
            body = data[offset:offset + length]
            if kind == "control" and stage == 0:
                setup, payload = body[:8], body[8:]
                if len(setup) < 8:
                    issue = "incomplete control setup"
            else:
                payload = body
            unresolved = data[offset + length:]
        else:
            issue = "missing or invalid USBPcap payload boundary"
            unresolved = data
    elif encap in (USBMON, USBMON_MMAP):
        offset = 64 if encap == USBMON_MMAP else 48
        if kind == "isochronous":
            descriptors = integer(field("iso_numdesc"))
            if descriptors is not None and descriptors >= 0:
                offset += 16 * descriptors
            else:
                offset = len(data) + 1
        if kind == "control" and len(data) >= 48 and data[14] == 0:
            setup = data[40:48]
        if offset <= len(data) and valid_length:
            # usbmon ISO data represents the captured buffer, including gaps.
            payload = data[offset:] if kind == "isochronous" else data[offset:offset + length]
            unresolved = data[offset + len(payload):]
        else:
            issue = "missing or invalid usbmon payload boundary"
            unresolved = data
        # usbmon reports the URB length even when a DMA-only buffer cannot be copied.
        if offset <= len(data) and data[15] == ord("D") and kind != "isochronous":
            omitted_payload_bytes = max(0, (integer(field("urb_len")) or 0) - len(payload))
    else:
        issue = "unsupported USB encapsulation"
        unresolved = data

    if unresolved and issue is None:
        issue = "bytes outside the declared payload"
    descriptors = find_fields(layers, "usb_usb_", DESCRIPTOR_NAMES) if kind == "control" else {}
    descriptor = {
        DESCRIPTOR_FIELDS[name]: number for name, value in descriptors.items()
        if (number := integer(value)) is not None
    }
    status = integer(field("usbd_status" if encap == USBPCAP else "urb_status"))
    frame_number = integer(frame("number"))
    if frame_number is None:
        raise ValueError("TShark omitted the original frame number")
    return Event(
        device=(integer(frame("section_number")), integer(frame("interface_id")),
                integer(field("bus_id")), integer(field("device_address"))),
        frame=frame_number, timestamp=frame("time_epoch"), relative=frame("time_relative"),
        endpoint=integer(field("endpoint_address")), kind=kind, event=event,
        request_id=integer(field("irp_id" if encap == USBPCAP else "urb_id")),
        status=status, declared_data_length=length, protocols=frame("protocols"),
        payload=payload, setup=setup, unresolved=unresolved, issue=issue,
        truncated=integer(frame("cap_len")) != integer(frame("len"))
        or len(payload) + (len(setup) if encap == USBPCAP else 0) < expected,
        descriptor=descriptor or None, stage=stage, usbpcap=encap == USBPCAP,
        omitted_payload_bytes=omitted_payload_bytes,
    )


class Tshark:
    """Read PCAP or PCAPNG files without starting a live capture."""

    def __init__(self, executable: str = "tshark"):
        self.executable = shutil.which(executable)
        if self.executable is None:
            raise CaptureError(f"TShark executable {executable!r} was not found. Install Wireshark CLI tools or use --tshark.")

    def events(self, path: Path) -> Iterator[Event]:
        try:
            if not path.is_file():
                raise CaptureError(f"Expected a local capture file, got {str(path)!r}")
            with path.open("rb") as source:
                if source.read(4) not in CAPTURE_MAGIC:
                    raise CaptureError("Expected an uncompressed PCAP or PCAPNG file.")
            yield from track_device_scopes(self._read(path.resolve()))
        except OSError as exc:
            raise CaptureError(str(exc)) from exc

    def _read(self, path: Path) -> Iterator[Event]:
        # A file keeps stderr from blocking the stdout reader on noisy captures.
        with tempfile.TemporaryFile() as diagnostics, subprocess.Popen(
            [self.executable, "-n", "-r", str(path), "-Y",
             "usb || frame.encap_type == 95 || frame.encap_type == 115 || frame.encap_type == 152",
             "-T", "ek", "-x"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=diagnostics,
            text=True, encoding="utf-8", errors="replace",
        ) as process:
            try:
                for line in process.stdout:
                    try:
                        document = json.loads(line)
                        if "layers" in document:
                            yield normalize(document["layers"])
                    except (ValueError, KeyError, TypeError, AttributeError) as exc:
                        raise CaptureError(f"Invalid TShark EK output: {exc}") from exc
                code = process.wait()
                diagnostics.seek(0)
                message = diagnostics.read(8192).decode("utf-8", "replace").strip()
                if code:
                    raise CaptureError(f"TShark exited with status {code}: {message}")
                if message:
                    LOG.warning("%r", message)
            finally:
                if process.poll() is None:
                    process.kill()
