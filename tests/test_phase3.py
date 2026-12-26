"""HID layouts, offline G-code reconstruction, and portable exports."""

from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import get_type_hints
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from test_analyzer import complete_pcap, usbmon, usbpcap
from usbpcap_analyzer.analysis import Correlator
from usbpcap_analyzer.capture import CaptureError
from usbpcap_analyzer.cli import confirm_replacement, main
from usbpcap_analyzer.export import storage_lines
from usbpcap_analyzer.gcode import GCodeStream, parse_line
from usbpcap_analyzer.hid import parse_report_descriptor
from usbpcap_analyzer.models import Event
from usbpcap_analyzer.report import confirm_report_output
from usbpcap_analyzer.usb_ids import add_usb_id_names


class ReportOptionsTests(unittest.TestCase):
    def test_storage_formatter_annotations_resolve(self):
        self.assertIn("return", get_type_hints(storage_lines))

    def test_prompt_defaults_to_keep_and_accepts_yes(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "report.html"
            capture = Path(work) / "source.pcap"
            path.touch()
            capture.touch()
            with self.assertRaisesRegex(CaptureError, "Use --overwrite"):
                confirm_report_output(path, capture.stat(), False)
            with patch("sys.stderr", io.StringIO()), patch("sys.stdin", Terminal("\n")):
                with self.assertRaisesRegex(CaptureError, "cancelled"):
                    confirm_report_output(path, capture.stat(), False, confirm=confirm_replacement)
            with patch("sys.stderr", io.StringIO()), patch("sys.stdin", Terminal("yes\n")):
                self.assertEqual(confirm_report_output(path, capture.stat(), False, confirm=confirm_replacement),
                                 path.stat())
            with self.assertRaisesRegex(CaptureError, "source capture"):
                confirm_report_output(capture, capture.stat(), True)

    def test_local_usb_catalog_only_enriches_observed_ids(self):
        with tempfile.TemporaryDirectory() as work:
            database = Path(work) / "usb.ids"
            database.write_text("1234  Example Vendor\n\t5678  Test Device\n\t\t0001  Interface\nC 01  Audio\n"
                                "\t0001  Class Subtype\n", encoding="utf-8")
            observed = {"vid": 0x1234, "pid": 0x5678}
            blank = {}
            result = {"devices": [{"device_descriptor_observations": [observed, blank]}]}
            add_usb_id_names(result, database)
            self.assertEqual(observed["usb_ids"], {"source": str(database), "vendor": "Example Vendor",
                                                  "product": "Test Device"})
            self.assertEqual(blank, {})

MOUSE_DESCRIPTOR = bytes.fromhex("05010902a1018507093009311600f826ff07750c95028106c0")
MOUSE_DATA = bytes([7]) + ((5 << 12) | 4092).to_bytes(3, "little")
KEYBOARD_DESCRIPTOR = bytes.fromhex("05010906a10105071900296515002565750895028100c0")


class HidLayoutTests(unittest.TestCase):
    def test_signed_non_byte_aligned_relative_fields(self):
        layout = parse_report_descriptor(MOUSE_DESCRIPTOR)
        fields = layout.decode(MOUSE_DATA, False)["fields"]
        self.assertEqual([(f["bit_offset"], f["usage"], f["value"], f["relative"]) for f in fields],
                         [(0, 0x30, -4, True), (12, 0x31, 5, True)])
        self.assertEqual(layout.decode(MOUSE_DATA[:-1], False)["status"], "report_length_mismatch")
        self.assertEqual(layout.decode(MOUSE_DATA, False, 8)["status"], "unexpected_report_id")
        self.assertEqual(layout.decode(bytes([8]) + MOUSE_DATA[1:], False)["status"], "unknown_input_report")

    def test_keyboard_arrays_are_redacted(self):
        layout = parse_report_descriptor(KEYBOARD_DESCRIPTOR)
        self.assertEqual(layout.decode(b"\x04\x00", False)["redacted_fields"], 2)
        self.assertEqual(layout.decode(b"\x04\x00", False)["fields"], [])
        fields = layout.decode(b"\x04\x00", True)["fields"]
        self.assertEqual([(field["usage_page"], field["usage"], field["array"]) for field in fields],
                         [(7, 4, True), (7, 0, True)])

    def test_invalid_layouts_fail(self):
        for descriptor in (MOUSE_DESCRIPTOR[:-1], bytes.fromhex("8500"), bytes.fromhex("fe0400"),
                           bytes.fromhex("75ff97ffffffff8102")):
            with self.subTest(descriptor=descriptor.hex()), self.assertRaises(ValueError):
                parse_report_descriptor(descriptor)


class GCodeTests(unittest.TestCase):
    def test_reconstruct_and_track_linear_geometry(self):
        stream = GCodeStream()
        self.assertEqual(list(stream.feed(b"G90\nG21\nG0 X0 Y0\nG1 X", 10))[-1]["commands"], ["G0"])
        blocks = list(stream.feed(b"5Y2\r\nG91\nG1X-1Y3\nG2X1Y1I1J0\nG92X0Y0\nG90\nG1X2Y2\n", 11))
        self.assertEqual(blocks[0]["line_first_frame"], 10)
        self.assertEqual(blocks[0]["xy_segment_mm"], [0, 0, 5, 2])
        self.assertEqual(blocks[2]["xy_segment_mm"], [5, 2, 4, 5])
        self.assertNotIn("xy_segment_mm", blocks[3])
        self.assertNotIn("xy_segment_mm", blocks[-1])
        self.assertEqual(stream.statistics()["unplotted_arcs"], 1)

    def test_comments_numbering_gap_and_bounded_lines(self):
        self.assertEqual(parse_line(b"N45 G01 (move) X2.5Y3 *17 ;comment")["commands"], ["G1"])
        self.assertIsNone(parse_line(b"ok T:17"))
        self.assertIsNone(parse_line(b"G1 X\xff"))
        stream = GCodeStream()
        self.assertEqual(list(stream.feed(b"G1 X", 1)), [])
        stream.gap()
        rows = list(stream.feed(b"2Y3\nG1 X4 Y4\nG1 X", 2))
        self.assertEqual(len(rows), 1)
        self.assertNotIn("xy_segment_mm", rows[0])
        self.assertEqual(stream.statistics()["unterminated_bytes"], 4)
        limit, = stream.feed(b"1" * 9000 + b"\n", 3)
        self.assertEqual(limit["status"], "line_too_long")

    def test_layer_height_and_extrusion_survive_e_reset(self):
        stream = GCodeStream()
        rows = list(stream.feed(
            b"G90\nM82\nG0 X0 Y0 Z0.2\nG92 E0\nG1 X1 E0.3\n"
            b"G1 X2 E0.2\nG91\nG0 Z0.2\nM83\nG1 X1 E0.1\n", 1,
        ))
        moves = [row for row in rows if "xy_segment_mm" in row]
        self.assertEqual([row["z_end_mm"] for row in moves], [0.2, 0.2, 0.4])
        self.assertEqual([round(row["extrusion_delta_mm"], 4) for row in moves], [0.3, -0.1, 0.1])
        self.assertEqual(moves[0]["xy_segment_mm"], [0, 0, 1, 0])


class AnalysisLimitsTests(unittest.TestCase):
    def test_pending_byte_budget_preserves_evicted_payload(self):
        correlator = Correlator(byte_limit=5)

        def submission(frame):
            return Event((1, 0, 2, 2), frame, None, None, 2, "bulk", "submit",
                         frame, 0, 3, None, b"abc")

        self.assertEqual(list(correlator.feed(submission(1))), [])
        evicted, = correlator.feed(submission(2))
        self.assertEqual((evicted.outcome, evicted.primary.payload), ("correlation_limit", b"abc"))
        remaining, = correlator.finish()
        self.assertEqual(remaining.first.frame, 2)
        self.assertEqual(correlator.pending_bytes, 0)


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class Phase3CliTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cli = [sys.executable, "-m", "usbpcap_analyzer"]

    def test_device_lookup_requires_an_explicit_option(self):
        source = self.root / "device.pcap"
        device = bytes.fromhex("120100020000004034127856000101020301")

        def string_reply(value):
            body = value.encode("utf-16-le")
            return bytes((len(body) + 2, 3)) + body

        source.write_bytes(complete_pcap(
            220, usbmon("S", endpoint=0x80, kind=2, setup=bytes.fromhex("8006000100001200")),
            usbmon("C", device, endpoint=0x80, kind=2),
            usbmon("S", endpoint=0x80, kind=2, setup=bytes.fromhex("800601030904ff00")),
            usbmon("C", string_reply("Captured Vendor"), endpoint=0x80, kind=2),
            usbmon("S", endpoint=0x80, kind=2, setup=bytes.fromhex("800602030904ff00")),
            usbmon("C", string_reply("<Captured Model>"), endpoint=0x80, kind=2),
            usbmon("S", endpoint=0x80, kind=2, setup=bytes.fromhex("800603030904ff00")),
            usbmon("C", string_reply("Test Serial"), endpoint=0x80, kind=2),
        ))
        catalog = self.root / "usb.ids"
        catalog.write_text("1234  Example Vendor\n\t5678  Example Product\n", encoding="utf-8")
        with patch("usbpcap_analyzer.usb_ids.SYSTEM_DATABASES", (catalog,)):
            for options in ([], ["--lookup-usb-ids"], ["--usb-ids", str(catalog)]):
                with self.subTest(options=options), patch("sys.stdout", io.StringIO()) as output:
                    self.assertEqual(main(["devices", str(source), "--format", "json", *options]), 0)
                    row, = json.loads(output.getvalue())["devices"]
                    descriptor, = row["device_descriptor_observations"]
                    self.assertEqual(descriptor["vid"], 0x1234)
                    self.assertEqual("usb_ids" in descriptor, bool(options))
                    self.assertEqual([(item["field"], item["value"], item["frame"], item["descriptor_frame"])
                                      for item in row["observed_strings"]],
                                     [("manufacturer", "Captured Vendor", 4, 2),
                                      ("product", "<Captured Model>", 6, 2)])
                    if options:
                        self.assertEqual(descriptor["usb_ids"]["product"], "Example Product")
        report = self.root / "captured-names.html"
        subprocess.run([*self.cli, "report", str(source), "--output", str(report)], check=True)
        html = report.read_text()
        self.assertIn("&lt;Captured Model&gt; (frame 6)", html)
        self.assertNotIn("Example Product", html)

    def test_descriptor_reply_used_to_decode_interrupt_report(self):
        config = bytes.fromhex("0902190001010080320904000001030102000705810308000a")
        capture = self.root / "hid.pcap"
        capture.write_bytes(complete_pcap(
            220,
            usbmon("S", endpoint=0x80, kind=2, setup=bytes.fromhex("8006000200001900")),
            usbmon("C", config, endpoint=0x80, kind=2),
            usbmon("S", endpoint=0x80, kind=2, request=2,
                   setup=bytes.fromhex("810600220000") + len(MOUSE_DESCRIPTOR).to_bytes(2, "little")),
            usbmon("C", MOUSE_DESCRIPTOR, endpoint=0x80, kind=2, request=2),
            usbmon("C", MOUSE_DATA, endpoint=0x81, request=3),
        ))
        command = [*self.cli, "decode", str(capture), "--type", "hid", "--endpoint", "0x81", "--format", "jsonl"]
        row = json.loads(subprocess.check_output(command))
        self.assertEqual(row["descriptor_frame"], 4)
        self.assertEqual(row["fields"][0]["value"], -4)
        descriptor = self.root / "report.bin"
        descriptor.write_bytes(MOUSE_DESCRIPTOR)
        row = json.loads(subprocess.check_output([*command, "--hid-descriptor", str(descriptor)]))
        self.assertNotIn("descriptor_frame", row)
        self.assertEqual(row["fields"][1]["value"], 5)

    def test_cross_platform_gcode_exports_and_svg(self):
        packets = (b"G90\nG21\nG0 X0 Y0\nG1X", b"2Y3\nG1X4Y5\n")
        for linktype in (220, 249):
            with self.subTest(linktype=linktype):
                capture = self.root / f"{linktype}.pcap"
                wrapped = (usbmon("S", payload, endpoint=2, kind=3, request=index)
                           if linktype == 220 else usbpcap(payload, endpoint=2)
                           for index, payload in enumerate(packets))
                capture.write_bytes(complete_pcap(linktype, *wrapped))
                command = [*self.cli, "decode", str(capture), "--type", "gcode", "--endpoint", "2"]
                data = subprocess.check_output([*command, "--format", "gcode"])
                self.assertEqual(data, b"".join(packets))
                svg = ElementTree.fromstring(subprocess.check_output([*command, "--plot"]))
                self.assertIsNotNone(svg.find(".//{http://www.w3.org/2000/svg}path"))
                output = subprocess.check_output([*command, "--format", "jsonl"])
                rows = [json.loads(line) for line in output.splitlines()]
                self.assertEqual(rows[-1]["parsed_blocks"], 5)
                self.assertEqual(rows[-1]["xy_segments"], 2)
                self.assertEqual(rows[-3]["line_first_frame"], 1)

    def test_toolpath_has_selectable_z_and_travel_layers(self):
        data = (b"G90\nM82\nG0 X0 Y0 Z0.2\nG92 E0\nG1 X1 E1\n"
                b"G0 X2\nG0 Z0.4\nG1 X3 E2\n")
        capture = self.root / "layers.pcap"
        capture.write_bytes(complete_pcap(220, usbmon("S", data, endpoint=2, kind=3)))
        output = subprocess.check_output(
            [*self.cli, "decode", str(capture), "--type", "gcode", "--endpoint", "2", "--plot"],
        )
        svg = ElementTree.fromstring(output)
        namespaces = {"svg": "http://www.w3.org/2000/svg",
                      "inkscape": "http://www.inkscape.org/namespaces/inkscape"}
        label = "{" + namespaces["inkscape"] + "}label"
        mode = "{" + namespaces["inkscape"] + "}groupmode"
        layers = {group.get(label): group for group in svg.findall("svg:g", namespaces)}
        self.assertEqual(set(layers), {"Z = 0.2 mm", "Z = 0.4 mm"})
        self.assertTrue(all(group.get(mode) == "layer" for group in layers.values()))
        sublayers = {group.get(label): group for group in layers["Z = 0.2 mm"].findall("svg:g", namespaces)}
        self.assertEqual(sublayers["Travel"].get("style"), "display:none")
        self.assertIsNone(sublayers["Extrusion"].get("style"))
        self.assertEqual(sum(path.get("d").count("L") for path in svg.findall(".//svg:path", namespaces)), 3)

    def test_mouse_svg_and_html_provenance(self):
        capture = self.root / "<capture>.pcap"
        capture.write_bytes(complete_pcap(220, usbmon("C", bytes([0, 7, 251]))))
        mouse = subprocess.check_output([*self.cli, "decode", str(capture), "--type", "mouse", "--plot"])
        self.assertIn(b"Mouse relative movement", mouse)
        ElementTree.fromstring(mouse)
        report = self.root / "report.html"
        command = [*self.cli, "report", str(capture), "--output", str(report), "--gcode"]
        subprocess.run(command, check=True)
        html = report.read_text()
        self.assertIn("&lt;capture&gt;.pcap", html)
        self.assertIn(sha256(capture.read_bytes()).hexdigest(), html)
        self.assertNotIn("<script", html)
        self.assertIn("Protocol candidates", html)
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        self.assertEqual(report.read_text(), html)
        report.write_text("Old report")
        subprocess.run([*command, "--overwrite"], check=True)
        self.assertEqual(report.read_text(), html)


@unittest.skipUnless(shutil.which("tshark") and os.environ.get("USBPCAP_ANALYZER_HID_SAMPLE"),
                     "optional local USB-C keyboard capture requires TShark")
class KeyboardReferenceTests(unittest.TestCase):
    def run_cli(self, command, *options):
        source = os.environ["USBPCAP_ANALYZER_HID_SAMPLE"]
        return subprocess.check_output([
            sys.executable, "-m", "usbpcap_analyzer", command, source, "--bus", "1", "--device", "3", *options,
        ], text=True)

    def test_enumerated_identity_and_descriptor_driven_input(self):
        device, = json.loads(self.run_cli("devices", "--format", "json"))["devices"]
        self.assertEqual(device["identity_status"], "observed")
        identity, = device["device_descriptor_observations"]
        self.assertEqual((identity["vid"], identity["pid"], identity["frame"]), (0x3434, 0x1260, 135))
        self.assertEqual(
            {(item["field"], item["value"], item["frame"], item["descriptor_frame"])
             for item in device["observed_strings"]},
            {("product", "Keychron Q6 Ultra 8K", 143, 135), ("manufacturer", "Keychron", 145, 135)},
        )

        endpoints = json.loads(self.run_cli("identify", "--format", "json"))["endpoints"]
        endpoint, = [row for row in endpoints if row["endpoint"] == 0x81 and row["direction"] == "in"]
        descriptor, = endpoint["hid_report_descriptors"]
        self.assertEqual((descriptor["interface"], descriptor["frame"], descriptor["report_ids"]),
                         (0, 155, [1, 2, 3, 4]))
        self.assertIn({"page": 1, "usage": 6}, descriptor["application_usages"])
        self.assertTrue(any(candidate["decoder"] == "keyboard" and candidate.get("report_id") == 1
                            for candidate in endpoint["candidates"]))

        records = [json.loads(line) for line in self.run_cli(
            "decode", "--type", "hid", "--endpoint", "0x81", "--report-id", "1", "--format", "jsonl",
        ).splitlines()]
        self.assertEqual(len(records), 70)
        for record in records:
            with self.subTest(frame=record["frame"]):
                self.assertEqual((record["status"], record["format"], record["descriptor_frame"], record["report_id"]),
                                 ("ok", "descriptor_input", 155, 1))
                self.assertEqual(record["fields"], [])
                self.assertEqual(record["redacted_fields"], 14)
                self.assertNotIn("payload_hex", record)

    def test_keystroke_and_edited_text_exports(self):
        keyboard_options = ("--include-keyboard-events", "--keyboard-layout", "us")
        decode_options = ("--type", "keyboard", "--endpoint", "0x81", "--report-id", "1", *keyboard_options)
        expected = ("Y [BACKSPACE] T E S T [SPACE] T E S T [SPACE] T E S T [SPACE] "
                    "H e l l p [BACKSPACE] o [SPACE] ; - )\n")
        self.assertEqual(self.run_cli("decode", *decode_options, "--format", "keystrokes", "--spaced"), expected)
        self.assertEqual(self.run_cli("decode", *decode_options, "--format", "typed"), "TEST TEST TEST Hello ;-)")

        preview = json.loads(self.run_cli("walk", "--format", "json"))
        keyboard, = [row for row in preview["endpoints"] if row["endpoint"] == 0x81]
        self.assertEqual(keyboard["decision"], "manual_keyboard")
        with tempfile.TemporaryDirectory() as work:
            destination = Path(work) / "exports"
            manifest = json.loads(self.run_cli("walk", "--format", "json", "--extract", str(destination),
                                               "--human", *keyboard_options, "--spaced"))
            keyboard, = [row for row in manifest["endpoints"] if row["endpoint"] == 0x81]
            self.assertEqual((keyboard["decision"], keyboard["report_id"]), ("extracted", 1))
            artifact, = [Path(name) for name in keyboard["artifacts"] if name.endswith("-keystrokes.txt")]
            self.assertEqual(artifact.parent, Path("human"))
            self.assertEqual((destination / artifact).read_text(encoding="utf-8"), expected)
