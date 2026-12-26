"""Controlled report and protocol-identification cases."""

from dataclasses import replace
import csv
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from xml.etree import ElementTree

from test_analyzer import complete_pcap, usbmon
from usbpcap_analyzer.capture import Tshark
from usbpcap_analyzer.decoders import DecoderOptions, Keyboard, Mouse
from usbpcap_analyzer.hid import parse_report_descriptor
from usbpcap_analyzer.identify import configuration_endpoints, identify
from usbpcap_analyzer.models import Event


def report(payload, *, frame=1, endpoint=0x81, kind="interrupt"):
    return Event((1, 0, 2, 2), frame, None, None, endpoint, kind,
                 "complete", frame, 0, len(payload), None, payload)


class DecoderTests(unittest.TestCase):
    def test_mouse_signed_movement_buttons_scroll_and_report_id(self):
        mouse = Mouse(DecoderOptions(report_id=7))
        self.assertEqual(mouse.decode(report(b"\x08\x00\x00\x00"))["status"], "unexpected_report_id")
        first = mouse.decode(report(bytes([7, 0, 255, 2])))
        self.assertEqual((first["relative_x"], first["relative_y"]), (-1, 2))
        self.assertIsNone(first["pressed_buttons"])
        second = mouse.decode(report(bytes([7, 1, 2, 253, 255, 3])))
        self.assertEqual((second["relative_x"], second["relative_y"]), (1, -1))
        self.assertEqual((second["vertical_scroll"], second["horizontal_scroll"]), (-1, 3))
        self.assertEqual(second["pressed_buttons"], [1])
        self.assertEqual(mouse.decode(report(bytes([7, 0, 0, 0])))["released_buttons"], [1])

    def test_keyboard_transitions_opt_in_and_rollover(self):
        idle = report(bytes(8))
        shifted = report(bytes([2, 0, 4, 30, 0, 0, 0, 0]))
        safe = Keyboard(DecoderOptions())
        self.assertEqual(safe.decode(shifted),
                         {"report_id": None, "status": "ok", "keyboard_events_redacted": True})
        keyboard = Keyboard(DecoderOptions(keyboard_events=True, keyboard_layout="us"))
        self.assertIsNone(keyboard.decode(idle)["pressed_usages"])
        press = keyboard.decode(shifted)
        self.assertEqual(press["pressed_usages"], [4, 30, 0xe1])
        self.assertEqual(press["inferred_pressed_labels"], ["A", "!"])
        self.assertTrue(keyboard.decode(shifted)["repeated_report"])
        self.assertEqual(keyboard.decode(idle)["released_usages"], [4, 30, 0xe1])
        self.assertEqual(keyboard.decode(report(bytes([0, 0, 1, 1, 1, 1, 1, 1])))["status"],
                         "keyboard_state_unavailable")
        self.assertIsNone(keyboard.decode(shifted)["pressed_usages"])
        self.assertEqual(keyboard.decode(report(b"!"))["status"], "malformed_boot_report")
        self.assertEqual(keyboard.decode(replace(shifted, truncated=True))["status"], "truncated")


class IdentificationTests(unittest.TestCase):
    def test_prefixed_boot_keyboard_suggests_report_id(self):
        events = [report(bytes([1, 0, 0, key, 0, 0, 0, 0, 0]), frame=index)
                  for index, key in enumerate((0, 4, 0, 5), 1)]
        row, = identify(events)
        match = row["candidates"][0]
        self.assertEqual((match["decoder"], match["report_id"], match["confidence"]),
                         ("keyboard", 1, "possible"))

    def test_hid_application_usage_and_report_id(self):
        metadata = parse_report_descriptor(bytes.fromhex("05010902a1018507c0")).metadata()
        self.assertEqual(metadata, {"report_ids": [7], "application_usages": [{"page": 1, "usage": 2}]})

    def test_composite_descriptor_association(self):
        config = bytes.fromhex("0902290002010080320904000001030102000705810308000a"
                               "09040100010a00000007050202400000")
        self.assertEqual(len(list(configuration_endpoints(config))), 2)
        response = replace(report(config, frame=2, endpoint=0x80, kind="control"), request_id=1)
        request = replace(report(b"", endpoint=0x80, kind="control"), event="submit",
                          setup=bytes.fromhex("8006000200002900"))
        hid_request = replace(report(b"", frame=3, endpoint=0x80, kind="control"), event="submit",
                              setup=bytes.fromhex("8106002200000900"))
        hid_reply = replace(report(bytes.fromhex("05010902a1018507c0"), frame=4,
                                   endpoint=0x80, kind="control"), request_id=3)
        events = [request, response, hid_request, hid_reply, report(b"\0\1\1", frame=5),
                  report(b"ok\n", frame=6, endpoint=2, kind="bulk")]
        results = {row["endpoint"]: row for row in identify(events)}
        self.assertEqual([item["decoder"] for item in results[0x81]["candidates"]], ["hid", "mouse", "mouse"])
        self.assertEqual(results[0x81]["hid_report_descriptors"][0]["report_ids"], [7])
        self.assertEqual(results[2]["candidates"][0]["protocol"], "CDC data")
        self.assertEqual(results[2]["candidates"][0]["confidence"], "confirmed")
        self.assertEqual(list(configuration_endpoints(config[:9] + b"\0\4")), [])

    def test_heuristics_require_more_than_length(self):
        mouse = [report(bytes([button, 2, 255]), frame=frame)
                 for frame, button in enumerate((0, 1, 0), 1)]
        row, = identify(mouse)
        self.assertEqual(row["candidates"][0]["confidence"], "possible")
        self.assertEqual(row["candidates"][0]["decoder"], "mouse")
        opaque = [report(bytes([255, 2, 255]), frame=frame) for frame in range(1, 4)]
        self.assertEqual(identify(opaque)[0]["candidates"][0]["confidence"], "unknown")


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class Phase2CliTests(unittest.TestCase):
    def test_identification_highlight_preserves_plain_and_json_output(self):
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "reports.pcap"
            capture.write_bytes(complete_pcap(
                220, *(usbmon("C", bytes([button, 2, 255])) for button in (0, 1, 0)),
            ))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "identify", str(capture)]
            plain = subprocess.check_output(cli, text=True)
            self.assertIn("endpoint=0x81  in interrupt", plain)
            self.assertIn("possible: HID relative mouse (decoder mouse)", plain)
            self.assertNotIn("\x1b", plain)
            styled = subprocess.check_output([*cli, "--color", "always"], text=True)
            self.assertIn("\x1b[1;36mendpoint=0x81\x1b[0m", styled)
            self.assertIn("\x1b[1;33mpossible\x1b[0m", styled)
            json_output = subprocess.check_output([*cli, "--color", "always", "--format", "json"], text=True)
            self.assertNotIn("\x1b", json_output)
            self.assertEqual(json.loads(json_output)["endpoints"][0]["candidates"][0]["decoder"], "mouse")

    def test_mouse_csv_and_keyboard_redaction(self):
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "reports.pcap"
            capture.write_bytes(complete_pcap(
                220, usbmon("C", bytes([0, 255, 1])),
                usbmon("C", bytes([0, 0, 4, 0, 0, 0, 0, 0]), endpoint=0x82),
            ))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(capture)]
            out = subprocess.check_output([*cli, "--type", "mouse", "--endpoint", "0x81",
                                           "--format", "csv"], text=True)
            row, = csv.DictReader(io.StringIO(out))
            self.assertEqual(row["relative_x"], "-1")
            out = subprocess.check_output([*cli, "--type", "keyboard", "--endpoint", "0x82",
                                           "--format", "jsonl"], text=True)
            row = json.loads(out)
            self.assertTrue(row["keyboard_events_redacted"])
            self.assertNotIn("observed_usages", row)
            self.assertNotIn("payload_hex", row)

    def test_serial_keeps_directions_and_transfer_boundaries(self):
        events = (
            usbmon("S", b"he", endpoint=2, kind=3), usbmon("C", endpoint=2, kind=3),
            usbmon("S", b"llo\n", endpoint=2, kind=3), usbmon("C", endpoint=2, kind=3),
            usbmon("C", b"ok\n", endpoint=0x82, kind=3),
        )
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "serial.pcap"
            capture.write_bytes(complete_pcap(220, *events))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(capture),
                   "--type", "serial", "--format", "jsonl"]
            out = subprocess.check_output(cli, text=True)
            rows = [json.loads(line) for line in out.splitlines()]
            self.assertEqual([(row["frame"], row["direction"], row["payload_hex"]) for row in rows],
                             [(1, "out", "6865"), (3, "out", "6c6c6f0a"), (5, "in", "6f6b0a")])

    def test_bulk_out_submission_order_differs_from_correlation_order(self):
        packets = (
            usbmon("S", b"G1 X", request=10, endpoint=2, kind=3),
            usbmon("S", b"12 Y2\n", request=11, endpoint=2, kind=3),
            usbmon("C", request=11, endpoint=2, kind=3),
            usbmon("C", request=10, endpoint=2, kind=3),
        )
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "overlapping-bulk-out.pcap"
            capture.write_bytes(complete_pcap(220, *packets))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(capture), "--endpoint", "2"]
            frames = subprocess.check_output([*cli, "--type", "serial", "--format", "raw"])
            self.assertEqual(frames, b"G1 X12 Y2\n")
            output = subprocess.check_output([*cli, "--type", "serial", "--format", "jsonl"])
            rows = [json.loads(line) for line in output.splitlines()]
            self.assertEqual([(row["request_id"], row["frame"], row["transfer_outcome"]) for row in rows],
                             [(11, 2, "paired"), (10, 1, "paired")])
            output = subprocess.check_output([*cli, "--type", "gcode", "--format", "jsonl"])
            block, summary = [json.loads(line) for line in output.splitlines()]
            self.assertEqual((block["text"], block["line_first_frame"], block["frame"]),
                             ("G1 X12 Y2", 1, 2))
            self.assertEqual(summary["parsed_blocks"], 1)

    def test_keyboard_uses_in_payload_order_when_requests_complete_in_reverse(self):
        packets = (
            usbmon("C", bytes(8), request=9),
            usbmon("S", request=10),
            usbmon("S", request=11),
            usbmon("C", bytes([0, 0, 5, 0, 0, 0, 0, 0]), request=11),
            usbmon("C", bytes([0, 0, 4, 0, 0, 0, 0, 0]), request=10),
        )
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "overlapping-interrupt-in.pcap"
            capture.write_bytes(complete_pcap(220, *packets))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(capture), "--endpoint", "0x81",
                   "--type", "keyboard", "--include-keyboard-events", "--keyboard-layout", "us"]
            output = subprocess.check_output([*cli, "--format", "jsonl"])
            _, second_request, first_request = [json.loads(line) for line in output.splitlines()]
            self.assertEqual((second_request["first_frame"], second_request["frame"],
                              second_request["pressed_usages"]), (3, 4, [5]))
            self.assertEqual((first_request["first_frame"], first_request["frame"],
                              first_request["pressed_usages"], first_request["released_usages"]),
                             (2, 5, [4], [5]))
            self.assertEqual(subprocess.check_output([*cli, "--format", "keystrokes"]), b"ba\n")

    def test_mouse_drag_plot_preserves_separate_strokes_and_relative_positions(self):
        samples = ((0, 10), (1, 3), (0, 20), (1, 7), (0, 4))
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "mouse.pcap"
            capture.write_bytes(complete_pcap(
                220, *(usbmon("C", bytes([buttons, dx, 0])) for buttons, dx in samples),
            ))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(capture),
                   "--endpoint", "0x81", "--type", "mouse", "--plot", "--left-button-only"]
            root = ElementTree.fromstring(subprocess.check_output(cli))
            path = root.find("{http://www.w3.org/2000/svg}path")
            self.assertEqual(path.attrib["d"].split(),
                             ["M50.00,90.00L140.00,90.00", "M740.00,90.00L950.00,90.00"])

    def test_typed_text_requires_opt_in_and_renders_synthetic_key_events(self):
        samples = ((0, 19), (2, 11), (2, 11), (0, 0), (0, 12), (0, 0), (2, 30), (0, 0),
                   (0, 27), (0, 0), (0, 42), (0, 0), (1, 6), (0, 0), (0, 40), (0, 0),
                   (0, 57), (0, 0), (0, 4), (0, 0), (2, 5), (0, 0), (0, 43), (0, 0), (0, 54))
        with tempfile.TemporaryDirectory() as work:
            capture = Path(work) / "keyboard.pcap"
            capture.write_bytes(complete_pcap(
                220, *(usbmon("C", bytes([modifiers, 0, usage, 0, 0, 0, 0, 0]))
                       for modifiers, usage in samples),
            ))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(capture),
                   "--endpoint", "0x81", "--type", "keyboard"]
            blocked = subprocess.run([*cli, "--format", "typed"], capture_output=True)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertEqual(blocked.stdout, b"")
            self.assertIn(b"--include-keyboard-events", blocked.stderr)
            cli += ["--include-keyboard-events", "--keyboard-layout", "us"]
            result = subprocess.check_output([*cli, "--format", "typed"])
            self.assertEqual(result, b"pHi!\nAb\t,")
            compact = subprocess.check_output([*cli, "--format", "keystrokes"])
            self.assertEqual(compact, b"pHi!x[BACKSPACE][ENTER]\n[CAPSLOCK]Ab[TAB],\n")
            spaced = subprocess.check_output([*cli, "--format", "keystrokes", "--spaced"])
            self.assertEqual(spaced, b"p H i ! x [BACKSPACE] [ENTER]\n[CAPSLOCK] A b [TAB] ,\n")


@unittest.skipUnless(os.environ.get("USBPCAP_ANALYZER_REFERENCE"), "optional local capture")
class ReferenceIdentificationTests(unittest.TestCase):
    def test_descriptorless_candidates(self):
        source = Path(os.environ["USBPCAP_ANALYZER_REFERENCE"])
        rows = identify(Tshark().events(source))
        found = {row["endpoint"]: (row["candidates"][0]["confidence"], row["candidates"][0]["decoder"])
                 for row in rows}
        self.assertEqual(found, {0x85: ("possible", "mouse"), 0x81: ("possible", "keyboard"),
                                 0x86: ("possible", "serial"), 0x02: ("probable", "gcode"),
                                 0x8a: ("unknown", "raw"), 0x00: ("unknown", "raw")})
