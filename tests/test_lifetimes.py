"""Capture evidence for default-address exchanges and assigned-address reuse."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_analyzer import complete_pcap, usbmon
from usbpcap_analyzer.analysis import inventory
from usbpcap_analyzer.capture import Tshark


def device_descriptor(identity, request, device=5):
    data = bytes.fromhex("1201000200000040") + identity + bytes.fromhex("000100000001")
    return (
        usbmon("S", request=request, device=device, endpoint=0x80, kind=2,
               setup=bytes.fromhex("8006000100001200")),
        usbmon("C", data, request=request, device=device, endpoint=0x80, kind=2),
    )


def set_address(status=0):
    return (
        usbmon("S", request=4, device=0, endpoint=0, kind=2, setup=bytes.fromhex("0005050000000000")),
        usbmon("C", request=4, device=0, endpoint=0, kind=2, status=status),
    )


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class LifetimeTests(unittest.TestCase):
    def test_assignment_splits_inventory_and_keyboard_state_and_keeps_late_completion(self):
        key = bytes([0, 0, 4, 0, 0, 0, 0, 0])
        packets = (
            *device_descriptor(bytes.fromhex("34120100"), 1),
            usbmon("C", key, request=2, device=5),
            usbmon("S", request=3, device=5),
            *set_address(),
            *device_descriptor(bytes.fromhex("34120200"), 1),
            usbmon("C", key, request=5, device=5),
            usbmon("C", bytes(8), request=3, device=5),
        )
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "address-reuse.pcap"
            path.write_bytes(complete_pcap(220, *packets))
            result = inventory(Tshark().events(path))
            first, second = [row for row in result["devices"] if row["device"] == 5]
            self.assertNotIn("device_start_frame", first)
            self.assertEqual(second["device_start_frame"], 6)
            self.assertEqual(first["last_frame"], 10)
            self.assertEqual([row["device_descriptor_observations"][0]["pid"] for row in (first, second)], [1, 2])
            self.assertEqual([row["identity_status"] for row in (first, second)], ["observed", "observed"])

            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(path),
                   "--device", "5", "--endpoint", "0x81", "--type", "keyboard",
                   "--include-keyboard-events", "--keyboard-layout", "us"]
            rows = [json.loads(line) for line in subprocess.check_output(
                [*cli, "--format", "jsonl"],
            ).splitlines()]
            self.assertEqual([(row["frame"], row["first_frame"], row.get("device_start_frame")) for row in rows],
                             [(3, 3, None), (9, 9, 6), (10, 4, None)])
            self.assertIsNone(rows[1]["pressed_usages"])
            self.assertEqual(rows[2]["released_usages"], [4])
            text = subprocess.run([*cli, "--format", "keystrokes"], capture_output=True)
            self.assertNotEqual(text.returncode, 0)
            self.assertIn(b"requires one stream", text.stderr)
            self.assertEqual(subprocess.check_output(
                [*cli, "--device-start-frame", "6", "--format", "keystrokes"],
            ), b"a\n")

    def test_missing_or_failed_assignment_preserves_conflicting_evidence(self):
        for assignment in ((), set_address(status=-32)):
            with self.subTest(observed_failed_request=bool(assignment)), tempfile.TemporaryDirectory() as work:
                path = Path(work) / "uncertain-reuse.pcap"
                path.write_bytes(complete_pcap(
                    220, *device_descriptor(bytes.fromhex("34120100"), 1),
                    *assignment, *device_descriptor(bytes.fromhex("34120200"), 2),
                ))
                row, = [row for row in inventory(Tshark().events(path))["devices"] if row["device"] == 5]
                self.assertNotIn("device_start_frame", row)
                self.assertEqual(row["identity_status"], "conflicting_observations")

    def test_walk_extracts_reused_endpoint_into_separate_artifacts(self):
        def movement(first_request, dx):
            return tuple(usbmon("C", bytes([button, dx, 1]), device=5, request=first_request + index)
                         for index, button in enumerate((0, 1, 0)))

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "mouse-reuse.pcap"
            destination = Path(work) / "walked"
            path.write_bytes(complete_pcap(220, *movement(1, 2), *set_address(), *movement(5, 3)))
            manifest = json.loads(subprocess.check_output([
                sys.executable, "-m", "usbpcap_analyzer", "walk", str(path),
                "--device", "5", "--min-confidence", "possible", "--extract", str(destination),
                "--human", "--format", "json",
            ]))
            first, second = manifest["endpoints"]
            self.assertNotIn("device_start_frame", first)
            self.assertEqual(second["device_start_frame"], 5)
            self.assertTrue(set(first["artifacts"]).isdisjoint(second["artifacts"]))
            for entry, dx in ((first, 2), (second, 3)):
                self.assertEqual(entry["decision"], "extracted")
                self.assertTrue(any(name.endswith("-drag.svg") for name in entry["artifacts"]))
                records = next(name for name in entry["artifacts"] if name.endswith(".jsonl"))
                rows = [json.loads(line) for line in (destination / records).read_text().splitlines()]
                self.assertEqual([row["dx"] for row in rows], [dx] * 3)

    @unittest.skipUnless(os.environ.get("USBPCAP_ANALYZER_LIFETIME_SAMPLE"), "optional local reconnect capture")
    def test_local_reconnect_default_address_exchanges(self):
        path = Path(os.environ["USBPCAP_ANALYZER_LIFETIME_SAMPLE"])
        rows = inventory(Tshark().events(path))["devices"]
        default = [row for row in rows if row["bus"] == 6 and row["device"] == 0]
        self.assertEqual([row["device_start_frame"] for row in default], [66, 258, 7474, 8316, 11230])
        observed = []
        for row in default:
            observation, = row["device_descriptor_observations"]
            self.assertEqual(row["identity_status"], "observed")
            observed.append((observation["vid"], observation["pid"]))
        self.assertEqual(observed, [(0x1050, 0x0407), (0x090c, 0x1000), (0x046d, 0xc52b),
                                    (0x1050, 0x0407), (0x046d, 0xc52b)])
