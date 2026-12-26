"""Controlled USB Mass Storage BOT and SCSI tests."""

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from test_analyzer import complete_pcap, usbmon, usbpcap
from usbpcap_analyzer.bot import BotDecoder, parse_cbw, parse_csw
from usbpcap_analyzer.identify import identify
from usbpcap_analyzer.models import Event
from usbpcap_analyzer.scsi import decode_command, decode_response


def cbw(tag, length, cdb, *, direction="in", lun=0):
    return struct.pack("<4sIIBBB16s", b"USBC", tag, length, 128 if direction == "in" else 0,
                       lun, len(cdb), cdb)


def csw(tag, *, residue=0, status=0):
    return struct.pack("<4sIIB", b"USBS", tag, residue, status)


def evt(frame, endpoint, payload, *, device=2, truncated=False):
    return Event((1, 0, 2, device), frame, None, None, endpoint, "bulk",
                 "complete" if endpoint & 128 else "submit", frame, 0, len(payload),
                 "usb", payload, truncated=truncated)


def decode(events, **kwargs):
    bot = BotDecoder(**kwargs)
    rows = [row for event in events for row in bot.feed(event)]
    return rows + list(bot.finish())


class BotTests(unittest.TestCase):
    def test_inquiry_and_read_capacity_responses(self):
        inquiry = bytes.fromhex("000080021f000000") + b"USBVEND " + b"Test Mass Store " + b"1.0 "
        events = [
            evt(1, 2, cbw(1, 36, bytes.fromhex("120000002400"))),
            evt(2, 0x81, inquiry[:16]), evt(3, 0x81, inquiry[16:]),
            evt(4, 0x81, csw(1)), evt(5, 2, cbw(2, 8, bytes.fromhex("25000000000000000000"))),
            evt(6, 0x81, struct.pack(">II", 1023, 512)), evt(7, 0x81, csw(2)),
        ]
        first, second = decode(events)
        self.assertEqual((first["command_frame"], first["status_frame"]), (1, 4))
        self.assertEqual(first["response"], {"peripheral_type": 0, "removable": False,
                                            "vendor": "USBVEND", "product": "Test Mass Store", "revision": "1.0"})
        self.assertEqual(first["data"]["frames"], [2, 3])
        self.assertEqual(first["issues"], [])
        self.assertEqual(second["response"]["capacity_bytes"], 524288)
        self.assertEqual(second["pipe_source"], "observed_status")

    def test_write_data_that_looks_like_cbw(self):
        command = bytes.fromhex("2a000001020300000100")
        embedded = cbw(23, 0, bytes(6))
        row, = decode([evt(1, 2, cbw(1, len(embedded), command, direction="out", lun=3)),
                       evt(2, 2, embedded), evt(3, 0x81, csw(1))])
        self.assertEqual((row["scsi"]["lba"], row["scsi"]["blocks"]), (0x10203, 1))
        self.assertEqual(row["lun"], 3)
        self.assertEqual(row["data"]["frames"], [2])
        self.assertEqual(row["issues"], [])
        self.assertNotIn("response", row)

    def test_status_tag_residue_errors_and_missing_capture_stages(self):
        read = bytes.fromhex("28000000000400000100")
        events = [evt(1, 0x81, csw(99)),
                  evt(2, 2, cbw(1, 512, read)), evt(3, 0x81, bytes(32), truncated=True),
                  evt(4, 0x81, csw(1, residue=32, status=1)),
                  evt(5, 2, cbw(2, 0, bytes(6))),
                  evt(6, 2, cbw(3, 0, bytes(6))), evt(7, 0x81, csw(3, residue=1))]
        unmatched, short, interrupted, bad_residue = decode(events, bulk_in=0x81)
        self.assertEqual(unmatched["issue"], "unmatched_status")
        self.assertEqual(short["command_status"], "failed")
        self.assertEqual(short["scsi"]["name"], "READ(10)")
        self.assertIn("missing_data", short["issues"])
        self.assertIn("truncated_data", short["issues"])
        self.assertEqual(interrupted["outcome"], "missing_status")
        self.assertIn("residue_exceeds_command_length", bad_residue["issues"])

    def test_identical_tags_are_scoped_by_device_and_known_pipe(self):
        rows = decode([
            evt(1, 2, cbw(1, 0, bytes(6))), evt(2, 2, cbw(1, 0, bytes(6)), device=3),
            evt(3, 0x81, csw(1), device=3), evt(4, 0x81, csw(1)),
        ])
        self.assertEqual([(row["device"], row["command_frame"]) for row in rows], [(3, 2), (2, 1)])
        bot = BotDecoder()
        list(bot.feed(evt(1, 2, cbw(1, 0, bytes(6))), (0x81, 1)))
        list(bot.feed(evt(2, 3, cbw(1, 0, bytes(6))), (0x82, 2)))
        wrong, = bot.feed(evt(3, 0x83, csw(1)))
        self.assertEqual(wrong["issue"], "unmatched_status")
        second, = bot.feed(evt(4, 0x82, csw(1)))
        self.assertEqual(second["interface_number"], 2)
        first, = bot.reset((1, 0, 2, 2), 1)
        self.assertEqual(first["outcome"], "reset_before_status")

    def test_bounded_data_references_and_status_residue(self):
        row, = decode([evt(1, 2, cbw(1, 256, bytes.fromhex("28000000000000000100"))),
                       *(evt(number, 0x81, bytes(1)) for number in range(2, 102)),
                       evt(102, 0x81, csw(1, residue=156))])
        stage = row["data"]
        self.assertEqual((stage["first_frame"], stage["last_frame"], stage["frame_count"]), (2, 101, 100))
        self.assertTrue(stage["frame_references_limited"])
        self.assertEqual(len(stage["frames"]), 64)
        self.assertEqual(row["issues"], [])

    def test_wrapper_validation_and_scsi_lengths(self):
        self.assertIsNone(parse_cbw(cbw(1, 0, bytes(6))[:-1]))
        self.assertIsNone(parse_cbw(cbw(1, 0, b"")))
        self.assertIsNone(parse_csw(csw(1, status=3)))
        self.assertIn("issue", decode_command(bytes([0x28])))
        self.assertEqual(decode_command(bytes([0xff]))["name"], "UNKNOWN")
        self.assertEqual(decode_command(bytes.fromhex("080102030000"))["blocks"], 256)
        self.assertEqual(decode_response({"name": "REQUEST SENSE"}, bytes.fromhex("72052000"))["asc"], 32)
        row = decode_response({"name": "READ CAPACITY(10)"}, bytes.fromhex("ffffffff00000200"))
        self.assertIsNone(row["capacity_bytes"])

    def test_heuristic_identification_uses_wrapper_structure(self):
        rows = identify([evt(1, 2, cbw(1, 0, bytes(6))), evt(2, 0x81, csw(1)),
                         evt(3, 2, b"USBC" + bytes(6))])
        self.assertEqual([row["candidates"][0]["decoder"] for row in rows], ["bot", "bot"])
        row, = identify([evt(1, 2, b"USBC" + bytes(6))])
        self.assertEqual(row["candidates"][0]["confidence"], "unknown")


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class BotCliTests(unittest.TestCase):
    def test_linux_dma_payload_omissions_are_observed_data_frames(self):
        command = cbw(1, 8192, bytes.fromhex("28000000000000001000"))
        omitted = bytearray(usbmon("C", endpoint=0x81, kind=3))
        omitted[15] = ord("D")
        struct.pack_into("<I", omitted, 32, 8192)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "usbmon-dma.pcap"
            path.write_bytes(complete_pcap(
                220, usbmon("S", command, endpoint=2, kind=3),
                usbmon("S", endpoint=0x81, kind=3),
                bytes(omitted), usbmon("C", csw(1), endpoint=0x81, kind=3),
            ))
            cli = [sys.executable, "-m", "usbpcap_analyzer"]
            out = subprocess.check_output([*cli, "decode", str(path), "--type", "bot", "--format", "jsonl"])
            row = json.loads(out)
            self.assertEqual(row["issues"], ["payload_omitted_by_capture"])
            self.assertEqual(row["data"]["frames"], [3])
            self.assertEqual(row["data"]["captured_bytes"], 0)
            self.assertEqual(row["data"]["reported_omitted_bytes"], 8192)
            scan = json.loads(subprocess.check_output([*cli, "scan", str(path), "--format", "json"]))
            device, = scan["devices"]
            self.assertEqual(device["reported_omitted_payload_bytes"], 8192)
            self.assertEqual(device["captured_payload_bytes"], len(command) + len(csw(1)))
            serial = subprocess.check_output(
                [*cli, "decode", str(path), "--type", "serial", "--endpoint", "0x81", "--format", "jsonl"],
            )
            frame = json.loads(serial.splitlines()[0])
            self.assertEqual((frame["frame"], frame["status"]), (3, "payload_omitted_by_capture"))

    def test_linux_descriptor_discovery_and_windows_bot(self):
        configuration = bytes.fromhex("0902200001010080320904000002080650000705020240000007058102400000")
        setup = bytes.fromhex("8006000200002000")
        command = cbw(12, 8, bytes.fromhex("25000000000000000000"))
        capacity = struct.pack(">II", 255, 512)
        with tempfile.TemporaryDirectory() as work:
            for linktype in (220, 249):
                with self.subTest(linktype=linktype):
                    path = Path(work) / f"{linktype}.pcap"
                    if linktype == 220:
                        packets = (
                            usbmon("S", endpoint=0x80, kind=2, setup=setup),
                            usbmon("C", configuration, endpoint=0x80, kind=2),
                            usbmon("S", command, endpoint=2, kind=3),
                            usbmon("C", command, endpoint=2, kind=3),
                            usbmon("S", capacity, endpoint=0x81, kind=3),
                            usbmon("C", capacity, endpoint=0x81, kind=3),
                            usbmon("C", csw(12), endpoint=0x81, kind=3),
                        )
                    else:
                        packets = (usbpcap(command, endpoint=2), usbpcap(capacity, complete=True, endpoint=0x81),
                                   usbpcap(csw(12), complete=True, endpoint=0x81))
                    path.write_bytes(complete_pcap(linktype, *packets))
                    cli = [sys.executable, "-m", "usbpcap_analyzer"]
                    record, = subprocess.check_output(
                        [*cli, "decode", str(path), "--type", "bot", "--format", "jsonl"],
                        text=True,
                    ).splitlines()
                    row = json.loads(record)
                    self.assertEqual(row["response"]["capacity_bytes"], 131072)
                    self.assertEqual(row["pipe_source"], "descriptor" if linktype == 220 else "matching_tag")
                    self.assertEqual(row["data"]["frame_count"], 1)
                    if linktype == 220:
                        endpoints = json.loads(subprocess.check_output(
                            [*cli, "identify", str(path), "--format", "json"],
                        ))["endpoints"]
                        match = next(item for item in endpoints if item["endpoint"] == 2)["candidates"][0]
                        self.assertEqual((match["decoder"], match["confidence"]), ("bot", "confirmed"))


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class BotReferenceTests(unittest.TestCase):
    def assert_frames_match_tshark(self, source, missing_status):
        rows = [json.loads(line) for line in subprocess.check_output(
            [sys.executable, "-m", "usbpcap_analyzer", "decode", source, "--type", "bot", "--format", "jsonl"],
            text=True,
        ).splitlines()]

        def tshark_frames(field):
            return {int(line) for line in subprocess.check_output(
                ["tshark", "-n", "-r", source, "-Y", field, "-T", "fields", "-e", "frame.number"], text=True,
            ).splitlines()}

        transactions = [row for row in rows if row["type"] == "transaction"]
        self.assertEqual({row["command_frame"] for row in transactions}, tshark_frames("usbms.dCBWSignature"))
        self.assertEqual({row["status_frame"] for row in transactions if row["status_frame"] is not None},
                         tshark_frames("usbms.dCSWSignature"))
        self.assertEqual([row["command_frame"] for row in transactions if row["outcome"] == "missing_status"],
                         missing_status)

    @unittest.skipUnless(os.environ.get("USBPCAP_ANALYZER_BOT_SAMPLE"), "optional Linux BOT sample")
    def test_linux_command_and_status_frames_match_tshark(self):
        self.assert_frames_match_tshark(os.environ["USBPCAP_ANALYZER_BOT_SAMPLE"], [1001])

    @unittest.skipUnless(os.environ.get("USBPCAP_ANALYZER_WINDOWS_BOT_SAMPLE"), "optional Windows BOT sample")
    def test_windows_command_and_status_frames_match_tshark(self):
        self.assert_frames_match_tshark(os.environ["USBPCAP_ANALYZER_WINDOWS_BOT_SAMPLE"], [])
