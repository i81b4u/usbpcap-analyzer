"""Generated fixtures exercise the real CLI and TShark without private data."""

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from usbpcap_analyzer.analysis import inventory
from usbpcap_analyzer.capture import CaptureError, Tshark
from usbpcap_analyzer.models import Event


def usbmon(event, data=b"", *, request=1, endpoint=0x81, bus=2, device=2,
           kind=1, setup=b"", status=0, mmap=True):
    header = struct.pack("<QBBBBHBBqiiII8s", request, ord(event), kind, endpoint,
                         device, bus, 0 if setup else 45, 0 if data else 60,
                         1, 0, status, len(data), len(data), setup)
    return header + (bytes(16) if mmap else b"") + data


def usbpcap(data=b"", *, complete=False, kind=3, endpoint=0x81, stage=None):
    control = b"" if stage is None else bytes([stage])
    return struct.pack("<HQIHBHHBBI", 27 + len(control), 1, 0, 9, complete,
                       2, 2, endpoint, kind, len(data)) + control + data


def pcap(linktype, packets):
    return struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype) + b"".join(
        struct.pack("<IIII", 1, number, len(data), original) + data
        for number, (data, original) in enumerate(packets)
    )


def block(kind, body):
    length = 12 + len(body)
    return struct.pack("<II", kind, length) + body + struct.pack("<I", length)


def pcapng(links, packets):
    section = block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
    interfaces = b"".join(block(1, struct.pack("<HHI", link, 0, 65535)) for link in links)
    frames = b"".join(
        block(6, struct.pack("<IIIII", interface, 0, number, len(data), len(data))
              + data + bytes(-len(data) % 4))
        for number, (interface, data) in enumerate(packets)
    )
    return section + interfaces + frames


def complete_pcap(link, *packets):
    return pcap(link, [(data, len(data)) for data in packets])


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class CaptureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.capture = Path(directory.name) / "fixture"

    def load(self, data):
        self.capture.write_bytes(data)
        return list(Tshark().events(self.capture))

    def test_linux_pairs_payload_and_reused_urb_id(self):
        data = complete_pcap(220, usbmon("S", b"alpha"), usbmon("C", b"alpha"),
                             usbmon("S"), usbmon("E", status=-5))
        events = self.load(data)
        self.assertEqual([frame.frame for frame in events], [1, 2, 3, 4])
        result = inventory(events)["endpoints"][0]
        self.assertEqual(result["logical_transfers"], 2)
        self.assertEqual(result["frame_payload_bytes"], 10)
        self.assertEqual(result["captured_payload_bytes"], 5)
        self.assertEqual(result["transfer_errors"], 1)

    def test_linux_legacy_truncated_completion_and_missing_submit(self):
        full = usbmon("C", b"123456", mmap=False)
        events = self.load(pcap(189, [(full[:-2], len(full))]))
        self.assertEqual(events[0].payload, b"1234")
        self.assertTrue(events[0].truncated)
        self.assertEqual(inventory(events)["endpoints"][0]["transfer_outcomes"],
                         {"missing_submission": 1})

    def test_linux_isochronous_descriptors_are_outside_payload(self):
        for linktype, mmap, offset in ((189, False, 48), (220, True, 64)):
            with self.subTest(linktype=linktype):
                packet = bytearray(usbmon("C", b"ab", kind=0, mmap=mmap))
                struct.pack_into("<II", packet, 40, 0, 1)
                if mmap:
                    struct.pack_into("<I", packet, 60, 1)
                packet[offset:offset] = struct.pack("<iIII", 0, 0, 2, 0)
                event, = self.load(complete_pcap(linktype, bytes(packet)))
                self.assertEqual(event.kind, "isochronous")
                self.assertEqual(event.payload, b"ab")
                self.assertIsNone(event.issue)

    def test_windows_pcapng_mixed_and_multiple_interfaces(self):
        submission, completion = usbpcap(), usbpcap(b"abc", complete=True)
        data = pcapng((1, 249, 249), ((0, bytes(60)), (1, submission), (2, completion),
                                    (1, completion)))
        events = self.load(data)
        self.assertEqual([frame.frame for frame in events], [2, 3, 4])
        self.assertEqual([frame.device[1] for frame in events], [1, 2, 1])
        self.assertEqual([frame.event for frame in events], ["submit", "complete", "complete"])
        self.assertEqual([frame.payload for frame in events], [b"", b"abc", b"abc"])
        results = inventory(events)["endpoints"]
        self.assertEqual(results[0]["transfer_outcomes"], {"paired": 1})
        self.assertEqual(results[1]["transfer_outcomes"], {"missing_submission": 1})

    def test_windows_legacy_control_data_stage(self):
        setup = bytes.fromhex("c001000000000300")
        events = self.load(complete_pcap(
            249, usbpcap(setup, kind=2, endpoint=0x80, stage=0),
            usbpcap(b"abc", complete=True, kind=2, endpoint=0x80, stage=1),
            usbpcap(complete=True, kind=2, endpoint=0x80, stage=2),
        ))
        self.assertEqual(events[0].setup, setup)
        self.assertEqual(events[0].payload, b"")
        self.assertEqual([event.event for event in events], ["submit", "data", "complete"])
        self.assertEqual(inventory(events)["endpoints"][0]["transfer_outcomes"], {"paired": 1})
        self.assertEqual(inventory(events)["captured_payload_bytes"], 3)

    def test_windows_bulk_irp_with_payloads_in_both_directions(self):
        events = self.load(complete_pcap(
            249, usbpcap(b"request", endpoint=0x04),
            usbpcap(b"reply", complete=True, endpoint=0x84),
            usbpcap(b"later reply", complete=True, endpoint=0x84),
        ))
        result = inventory(events)
        device, = result["devices"]
        self.assertEqual(device["transfer_outcomes"], {"paired": 1, "missing_submission": 1})
        self.assertEqual(result["logical_transfers"], 2)
        self.assertEqual(result["captured_payload_bytes"], 23)
        endpoints = {row["endpoint"]: row for row in result["endpoints"]}
        self.assertEqual(endpoints[0x04]["captured_payload_bytes"], 7)
        self.assertEqual(endpoints[0x84]["captured_payload_bytes"], 16)

        cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(self.capture),
               "--type", "serial", "--endpoint", "0x84", "--format", "jsonl"]
        rows = [json.loads(line) for line in subprocess.check_output(cli, text=True).splitlines()]
        self.assertEqual([(row["first_frame"], row["frame"], row["transfer_outcome"]) for row in rows],
                         [(1, 2, "paired"), (3, 3, "missing_submission")])

    def test_device_descriptor_and_dissection_payload(self):
        setup = bytes.fromhex("8006000100001200")
        descriptor = bytes.fromhex("120100020000004034127856000101020301")
        events = self.load(complete_pcap(
            220, usbmon("S", kind=2, endpoint=0x80, setup=setup),
            usbmon("C", descriptor, kind=2, endpoint=0x80),
        ))
        self.assertEqual(events[1].payload, descriptor)
        result = inventory(events)["devices"][0]
        self.assertEqual(result["identity_status"], "observed")
        self.assertEqual(result["device_descriptor_observations"][0]["vid"], 0x1234)
        self.assertEqual(result["device_descriptor_observations"][0]["pid"], 0x5678)

    def test_no_usb_and_invalid_capture(self):
        self.assertEqual(self.load(complete_pcap(1, bytes(60))), [])
        with self.assertRaisesRegex(CaptureError, "PCAP"):
            self.load(b"not a capture")
        with self.assertRaisesRegex(CaptureError, "TShark exited"):
            self.load(bytes.fromhex("d4c3b2a1"))

    def test_pcapng_sections_keep_reused_interface_ids_separate(self):
        section = pcapng((220,), ((0, usbmon("C", b"ABC")),))
        events = self.load(section + section)
        self.assertEqual([event.device[:2] for event in events], [(1, 0), (2, 0)])
        self.assertEqual(len(inventory(events)["devices"]), 2)

    def test_cli_json_and_binary(self):
        self.load(complete_pcap(220, usbmon("C", b"ABC")))
        cli = [sys.executable, "-m", "usbpcap_analyzer"]
        scan = subprocess.check_output([*cli, "scan", str(self.capture), "--format", "json"])
        self.assertEqual(json.loads(scan)["usb_frames"], 1)
        raw = subprocess.check_output([*cli, "decode", str(self.capture), "--format", "raw",
                                       "--endpoint", "0x81"])
        self.assertEqual(raw, b"ABC")


class InventoryTests(unittest.TestCase):
    def test_missing_executable(self):
        with self.assertRaisesRegex(CaptureError, "was not found"):
            Tshark("/invalid/path/to/tshark")

    def test_pending_limit_and_unresolved_data(self):
        def event(frame, request):
            return Event((1, 2, 3, 4), frame, None, None, 2, "bulk", "submit",
                         request, None, 0, None, unresolved=b"?", issue="unresolved")

        row = inventory((event(1, 1), event(2, 2)), pending_limit=1)["endpoints"][0]
        self.assertEqual(row["transfer_outcomes"], {"correlation_limit": 1, "missing_completion": 1})
        self.assertEqual(row["unresolved_frame_bytes"], 2)


@unittest.skipUnless(os.environ.get("USBPCAP_ANALYZER_REFERENCE"), "optional local capture")
class ReferenceCaptureTests(unittest.TestCase):
    def test_printer_challenge_inventory(self):
        source = Path(os.environ["USBPCAP_ANALYZER_REFERENCE"])
        result = inventory(Tshark().events(source))
        self.assertEqual(result["usb_frames"], 304117)
        device, = result["devices"]
        self.assertEqual((device["bus"], device["device"]), (2, 2))
        self.assertEqual(device["identity_status"], "unavailable")
        self.assertEqual({row["endpoint"]: row["frames"] for row in result["endpoints"]},
                         {0x86: 124932, 0x02: 123904, 0x85: 55029, 0x81: 240,
                          0x8a: 6, 0x00: 6})


@unittest.skipUnless(os.environ.get("USBPCAP_ANALYZER_SAMPLE_DIR"), "optional local Wireshark samples")
class WiresharkSampleTests(unittest.TestCase):
    def test_usb3_vision_camera(self):
        source = Path(os.environ["USBPCAP_ANALYZER_SAMPLE_DIR"]) / "usb_u3v_sample.pcapng"
        result = inventory(Tshark().events(source))
        self.assertEqual(result["usb_frames"], 110)
        self.assertEqual(result["logical_transfers"], 66)
        self.assertEqual(result["captured_payload_bytes"], 9159)
        device, = result["devices"]
        self.assertEqual(device["transfer_outcomes"],
                         {"paired": 38, "missing_submission": 25, "missing_completion": 3})

    def test_xrite_i1profiler_color_sensor(self):
        source = Path(os.environ["USBPCAP_ANALYZER_SAMPLE_DIR"]) / "xrite-i1displaypro-i1profiler.pcap"
        result = inventory(Tshark().events(source))
        self.assertEqual(result["usb_frames"], 15455)
        device, = result["devices"]
        self.assertEqual(device["device_descriptor_observations"][0]["vid"], 0x0765)
        self.assertEqual(device["device_descriptor_observations"][0]["pid"], 0x5020)
