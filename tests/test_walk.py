"""Automatic decoder selection and local export."""

import json
import io
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_analyzer import complete_pcap, usbmon
from usbpcap_analyzer.capture import CaptureError
from usbpcap_analyzer.cli import confirm_replacement
from usbpcap_analyzer.models import Event
from usbpcap_analyzer.walk import (
    MAX_CONCURRENT_GROUPS, WalkOptions, confirm_walk_output, extraction_groups,
    plan_walk, publish_walk_output, walk_capture,
)


def endpoint(number, candidates, direction="in"):
    return {"section": 1, "interface": 0, "bus": 1, "device": 2, "endpoint": number,
            "direction": direction, "transfer_type": "bulk", "hid_report_descriptors": [],
            "candidates": [{"decoder": decoder, "confidence": confidence} for decoder, confidence in candidates]}


class WalkPlanTests(unittest.TestCase):
    def test_workflow_requires_the_us_layout_for_keyboard_exports(self):
        options = WalkOptions(capture=Path("unused.pcap"), extract=Path("unused-output"),
                              human=True, include_keyboard_events=True, keyboard_layout="de")
        with self.assertRaisesRegex(CaptureError, "requires --human and --keyboard-layout us"):
            walk_capture(SimpleNamespace(), options)

    def test_storage_pipes_share_one_decoder_pass(self):
        decisions = plan_walk([
            endpoint(2, [("bot", "confirmed")], "out"),
            endpoint(0x81, [("bot", "confirmed")]),
            endpoint(0x82, [("bot", "possible"), ("uas", "possible")]),
        ], "possible")
        self.assertEqual([item["decision"] for item in decisions], ["selected", "selected", "ambiguous"])
        self.assertEqual(extraction_groups(decisions), [decisions[:2]])

    def test_selected_streams_share_reads_in_bounded_batches(self):
        for count, expected_reads in ((2, 2), (MAX_CONCURRENT_GROUPS + 1, 3)):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                source = root / "source.pcap"
                source.touch()
                destination = root / "output"
                reads = []

                def events(path):
                    reads.append(path)
                    for device in range(1, count + 1):
                        for offset, payload in enumerate((
                            b"G90\n", f"G1 X{device} Y2\n".encode(), b"G1 X9 Y3\n",
                        ), 1):
                            frame = (device - 1) * 3 + offset
                            yield Event((1, 0, 1, device), frame, None, None, 2, "bulk",
                                        "submit", frame, 0, len(payload), None, payload)

                options = WalkOptions(capture=source, extract=destination)
                manifest = walk_capture(SimpleNamespace(events=events), options)
                self.assertEqual(reads, [source] * expected_reads)
                endpoints = manifest["endpoints"]
                self.assertEqual([row["device"] for row in endpoints], list(range(1, count + 1)))
                for row in endpoints:
                    self.assertEqual(row["decision"], "extracted")
                    artifact, = [name for name in row["artifacts"] if name.endswith(".gcode")]
                    self.assertEqual((destination / artifact).read_text(),
                                     f"G90\nG1 X{row['device']} Y2\nG1 X9 Y3\n")

    def test_existing_directory_confirmation_and_capture_protection(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.pcap"
            source.touch()
            destination = root / "output"
            destination.mkdir()
            with self.assertRaisesRegex(CaptureError, "Use --overwrite"):
                confirm_walk_output(destination, source, False)
            with patch("sys.stderr", io.StringIO()) as stderr, patch("sys.stdin", Terminal("\n")):
                with self.assertRaisesRegex(CaptureError, "cancelled"):
                    confirm_walk_output(destination, source, False, confirm=confirm_replacement)
                self.assertIn("all its contents", stderr.getvalue())
            with patch("sys.stderr", io.StringIO()), patch("sys.stdin", Terminal("yes\n")):
                self.assertEqual(confirm_walk_output(destination, source, False, confirm=confirm_replacement),
                                 destination.stat())
            with self.assertRaisesRegex(CaptureError, "source capture"):
                confirm_walk_output(root, source, True)
            self.assertTrue(source.is_file())

    def test_failed_publication_restores_previous_output(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            destination = root / "destination"
            staged = root / "staged"
            previous = root / "previous"
            destination.mkdir()
            staged.mkdir()
            (destination / "old.txt").write_text("old")
            original_rename = Path.rename

            def rename(path, target):
                if path == staged:
                    raise OSError("replacement unavailable")
                return original_rename(path, target)

            with patch.object(Path, "rename", rename), self.assertRaisesRegex(OSError, "replacement unavailable"):
                publish_walk_output(staged, destination, destination.stat(), previous)
            self.assertEqual((destination / "old.txt").read_text(), "old")
            self.assertFalse(previous.exists())

    def test_capture_changes_abort_walk_without_publishing(self):
        for changed_pass, change, existing in (
            (1, "append", False), (2, "replace", True), (2, "remove", False),
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                source = root / "source.pcap"
                source.write_bytes(b"capture")
                destination = root / "output"
                if existing:
                    destination.mkdir()
                    (destination / "old.txt").write_text("old")

                passes = []

                def events(path):
                    passes.append(path)
                    for frame, payload in enumerate((b"G90\n", b"G1 X1 Y2\n", b"G1 X2 Y3\n"), 1):
                        yield Event((1, 0, 1, 2), frame, None, None, 2, "bulk",
                                    "submit", frame, 0, len(payload), None, payload)
                    if len(passes) == changed_pass:
                        if change == "append":
                            with path.open("ab") as output:
                                output.write(b"more frames")
                        elif change == "replace":
                            replacement = root / "replacement"
                            replacement.write_bytes(b"capture")
                            replacement.replace(path)
                        else:
                            path.unlink()

                options = WalkOptions(capture=source, extract=destination, overwrite=True)
                with self.assertRaisesRegex(CaptureError, "capture changed during walk"):
                    walk_capture(SimpleNamespace(events=events), options)
                self.assertEqual(passes, [source] * changed_pass)
                self.assertEqual(list(root.glob(".usbwalk-*")), [])
                if existing:
                    self.assertEqual(list(destination.iterdir()), [destination / "old.txt"])
                    self.assertEqual((destination / "old.txt").read_text(), "old")
                else:
                    self.assertFalse(destination.exists())


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class WalkCliTests(unittest.TestCase):
    def test_walk_confidence_and_extract_artifacts(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "mixed.pcap"
            destination = Path(work) / "artifacts"
            packets = [usbmon("S", line, endpoint=2, kind=3) for line in
                       (b"G90\n", b"G1 X1 Y2\n", b"G1 X2 Y3\n")]
            for button in (0, 1, 0):
                packets.append(usbmon("C", bytes([button, 2, 1]), endpoint=0x81))
            for usage in (0, 4, 0):
                packets.append(usbmon("C", bytes([7, 0, 0, usage, 0, 0, 0, 0, 0]), endpoint=0x82))
            source.write_bytes(complete_pcap(220, *packets))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "walk", str(source), "--format", "json"]
            preview = json.loads(subprocess.check_output(cli))
            plan = {row["endpoint"]: row for row in preview["endpoints"]}
            self.assertEqual(plan[2]["decoder"], "gcode")
            self.assertEqual(plan[0x81]["decision"], "no_eligible_decoder")
            self.assertEqual(plan[0x82]["decision"], "manual_keyboard")
            self.assertFalse(destination.exists())
            command = [*cli, "--extract", str(destination), "--min-confidence", "possible"]
            result = json.loads(subprocess.check_output(command))
            self.assertEqual(result, json.loads((destination / "manifest.json").read_text()))
            rows = {row["endpoint"]: row for row in result["endpoints"]}
            gcode = next(name for name in rows[2]["artifacts"] if name.endswith(".gcode"))
            self.assertIn("G1 X2 Y3", (destination / gcode).read_text())
            self.assertTrue(any(name.endswith(".svg") for name in rows[0x81]["artifacts"]))
            self.assertNotIn("artifacts", rows[0x82])
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            human = Path(work) / "human"
            command = [*cli, "--extract", str(human), "--human", "--min-confidence", "possible"]
            result = json.loads(subprocess.check_output(command))
            rows = {row["endpoint"]: row for row in result["endpoints"]}
            self.assertTrue(any(name.endswith("-toolpath.svg") for name in rows[2]["artifacts"]))
            self.assertTrue(any(name.endswith("-drag.svg") for name in rows[0x81]["artifacts"]))
            for name in rows[2]["artifacts"] + rows[0x81]["artifacts"]:
                self.assertEqual(Path(name).parent, Path(".") if name.endswith(".jsonl") else Path("human"))
                self.assertTrue((human / name).is_file())
            self.assertNotIn("artifacts", rows[0x82])
            stale = human / "human" / "old.txt"
            stale.write_text("obsolete")
            self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
            self.assertTrue(stale.is_file())
            subprocess.run([*command, "--overwrite"], capture_output=True, check=True)
            self.assertFalse(stale.exists())
            self.assertTrue((human / "manifest.json").is_file())
            opted_in = Path(work) / "with-keyboard"
            result = json.loads(subprocess.check_output(
                [*command, "--extract", str(opted_in), "--include-keyboard-events", "--keyboard-layout", "us"],
            ))
            keyboard = next(row for row in result["endpoints"] if row["endpoint"] == 0x82)
            self.assertEqual(keyboard["report_id"], 7)
            text = next(name for name in keyboard["artifacts"] if name.endswith("-keystrokes.txt"))
            self.assertEqual((opted_in / text).read_text(), "a\n")
