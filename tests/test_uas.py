"""Controlled traces exercise UAS transport correlation across four pipes."""

from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from test_analyzer import complete_pcap, usbmon, usbpcap
from usbpcap_analyzer.models import Event
from usbpcap_analyzer.uas import UasDecoder, UasPipes

PIPES = UasPipes(2, 0x81, 0x83, 4)
READ = bytes.fromhex("28000000000400000100")
WRITE = bytes.fromhex("2a000000000500000100")
CAPACITY = bytes.fromhex("25000000000000000000")
TUR = bytes(6)


def header(kind, tag):
    return bytes([kind, 0]) + tag.to_bytes(2, "big")


def command(tag, cdb=READ):
    return header(1, tag) + bytes(12) + cdb.ljust(16, bytes(1))


def status(tag, code=0, sense=b""):
    return header(3, tag) + bytes([0, 0, code]) + bytes(7) + len(sense).to_bytes(2, "big") + sense


def evt(frame, endpoint, payload=b"", *, submit=False, request_id=None, stream=None):
    return Event((1, 0, 6, 2), frame, None, None, endpoint, "bulk",
                 "submit" if submit or endpoint < 128 else "complete", request_id, 0, len(payload),
                 "usb", payload, stream_id=stream)


def decode(events):
    uas = UasDecoder(PIPES)
    rows = [row for event in events for row in uas.feed(event)]
    return rows + list(uas.finish())


def overlapping_reads():
    return [
        evt(1, 2, command(1)),
        evt(2, 2, command(2, CAPACITY)),
        evt(3, 0x81, header(6, 1)),
        evt(4, 0x83, submit=True, request_id=41),
        evt(5, 0x81, header(6, 2)),
        evt(6, 0x83, submit=True, request_id=42),
        evt(7, 0x83, bytes.fromhex("000000ff00000200"), request_id=42),
        evt(8, 0x81, status(2)),
        evt(9, 0x81, status(1)),
        evt(10, 0x83, b"read data", request_id=41),
    ]


def descriptors(*, bot_alternate=False):
    pipe = bytes.fromhex("0705020200020004240100 0705810200020004240200"
                        "0705830200020004240300 0705040200020004240400")
    bot = bytes.fromhex("0904000002080650000705020200020007058102000200") if bot_alternate else bytes()
    uas = bytes.fromhex("090400010408066200" if bot_alternate else "090400000408066200") + pipe
    total = (9 + len(uas) + len(bot)).to_bytes(2, "little")
    return bytes([9, 2]) + total + bytes.fromhex("0101008032") + bot + uas


class UasTests(unittest.TestCase):
    def test_interleaved_read_urbs_and_out_of_order_status(self):
        second, first = decode(overlapping_reads())
        self.assertEqual((second["tag"], second["status"]["frame"]), (2, 8))
        self.assertEqual(second["data"]["in"]["frames"], [7])
        self.assertEqual(second["response"]["capacity_bytes"], 131072)
        self.assertEqual((first["tag"], first["status"]["frame"]), (1, 9))
        self.assertEqual(first["data"]["in"]["frames"], [10])
        self.assertEqual(first["data_association"], ["read_urb_id"])
        self.assertEqual(first["issues"], [])

    def test_unknown_stream_is_not_assigned_during_overlap(self):
        diagnostic, second, first = decode([
            evt(1, 2, command(1)), evt(2, 2, command(2)), evt(3, 0x83, b"untagged"),
            evt(4, 0x83, b"tagged", stream=2), evt(5, 0x81, status(2)), evt(6, 0x81, status(1)),
        ])
        self.assertEqual((diagnostic["issue"], diagnostic["frame"]), ("unattributed_data", 3))
        self.assertEqual(second["data"]["in"]["frames"], [4])
        self.assertEqual(second["data_association"], ["stream_id"])
        self.assertEqual(first["data"], {})
        self.assertIn("data_unattributed_or_missing", first["issues"])

    def test_write_ready_sense_and_task_management(self):
        sense_data = bytes.fromhex("72052000")
        management = header(5, 3) + bytes([1, 0, 0, 2]) + bytes(8)
        write, response, read = decode([
            evt(1, 2, command(1, WRITE)), evt(2, 2, command(2)), evt(3, 0x81, header(7, 1)),
            evt(4, 4, b"write data"), evt(5, 0x81, status(1)), evt(6, 2, management),
            evt(7, 0x81, header(4, 3) + bytes(4)), evt(8, 0x81, status(2, 2, sense_data)),
        ])
        self.assertEqual(write["data"]["out"]["frames"], [4])
        self.assertEqual(write["data_association"], ["write_ready"])
        self.assertEqual(response["task_management"]["managed_tag"], 2)
        self.assertEqual(response["status"]["response_code"], 0)
        self.assertEqual(read["status"]["name"], "check_condition")
        self.assertEqual(read["status"]["sense"]["asc"], 32)

    def test_incomplete_urbs_malformed_ius_and_tag_reuse(self):
        reused, malformed, missing, complete = decode([
            evt(1, 2, command(1)), evt(2, 2, command(1)), evt(3, 2, command(2)[:-1]),
            evt(4, 2, command(2)), evt(5, 0x81, header(6, 2)),
            evt(6, 0x83, submit=True, request_id=7), evt(7, 0x81, status(2)),
        ])
        self.assertEqual(reused["outcome"], "tag_reused")
        self.assertEqual(malformed["issue"], "invalid_command_iu")
        self.assertEqual(missing["outcome"], "missing_status")
        self.assertIn("missing_data_completion", complete["issues"])


@unittest.skipUnless(shutil.which("tshark"), "integration tests require TShark")
class UasCliTests(unittest.TestCase):
    def test_uas_alternate_advertised_with_bot_selected(self):
        config = descriptors(bot_alternate=True)
        setup = bytes.fromhex("800600020000") + len(config).to_bytes(2, "little")
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "bot-with-uas-alternate.pcap"
            path.write_bytes(complete_pcap(
                220, usbmon("S", endpoint=0x80, kind=2, setup=setup),
                usbmon("C", config, endpoint=0x80, kind=2),
                usbmon("S", endpoint=0, kind=2, setup=bytes.fromhex("0009010000000000"), request=2),
                usbmon("C", endpoint=0, kind=2, request=2),
            ))
            cli = [sys.executable, "-m", "usbpcap_analyzer", "decode", str(path),
                   "--type", "uas", "--format", "jsonl"]
            row = json.loads(subprocess.check_output(cli))
            self.assertEqual(row["issue"], "uas_advertised_bot_active")
            self.assertEqual(row["active_alternate"], 0)
            self.assertEqual(row["uas_alternates"], [1])
            self.assertEqual(row["descriptor_frame"], 2)

    def test_linux_descriptors_and_explicit_windows_pipes(self):
        config = descriptors(bot_alternate=True)
        setup = bytes.fromhex("800600020000") + len(config).to_bytes(2, "little")
        with tempfile.TemporaryDirectory() as work:
            for linktype in (220, 249):
                with self.subTest(linktype=linktype):
                    path = Path(work) / f"{linktype}.pcap"
                    frames = overlapping_reads()
                    opts = []
                    if linktype == 220:
                        packets = (
                            usbmon("S", endpoint=0x80, kind=2, setup=setup),
                            usbmon("C", config, endpoint=0x80, kind=2),
                            usbmon("S", endpoint=0, kind=2, setup=bytes.fromhex("010b010000000000"), request=2),
                            usbmon("C", endpoint=0, kind=2, request=2),
                        ) + tuple(usbmon("S" if event.event == "submit" else "C", event.payload,
                                         endpoint=event.endpoint, kind=3, request=event.request_id or 99)
                                  for event in frames)
                    else:
                        # Exercise captured data completions whose submissions are absent.
                        opts = ["--uas-pipes", "0x02", "0x81", "0x83", "0x04"]
                        packets = tuple(usbpcap(event.payload, endpoint=event.endpoint,
                                                complete=event.event == "complete")
                                        for event in frames if event.endpoint != 0x83 or event.event == "complete")
                    path.write_bytes(complete_pcap(linktype, *packets))
                    cli = [sys.executable, "-m", "usbpcap_analyzer"]
                    raw = subprocess.check_output(
                        [*cli, "decode", str(path), "--type", "uas", *opts, "--format", "jsonl"],
                        text=True,
                    )
                    rows = list(map(json.loads, raw.splitlines()))
                    second, first = (row for row in rows if row["type"] == "transaction")
                    self.assertEqual((second["tag"], first["tag"]), (2, 1))
                    if linktype == 220:
                        self.assertEqual(first["data"]["in"]["frames"], [14])
                        self.assertEqual(second["response"]["capacity_bytes"], 131072)
                        self.assertEqual(first["interface_number"], 0)
                        rows = json.loads(subprocess.check_output([*cli, "identify", str(path), "--format", "json"]))
                        command_pipe = next(row for row in rows["endpoints"] if row["endpoint"] == 2)
                        self.assertIn("uas", [item["decoder"] for item in command_pipe["candidates"]])
                    else:
                        self.assertEqual(first["data"], {})
                        self.assertIn("data_unattributed_or_missing", first["issues"])
                        diagnostics = [row for row in rows if row["type"] == "diagnostic"]
                        self.assertEqual([row["issue"] for row in diagnostics], ["unattributed_data"] * 2)


@unittest.skipUnless(shutil.which("tshark") and os.environ.get("USBPCAP_ANALYZER_UAS_SAMPLE"),
                     "optional real UAS capture with overlapping commands")
class UasReferenceTests(unittest.TestCase):
    def test_command_status_pairs_match_tshark_under_overlap(self):
        source = os.environ["USBPCAP_ANALYZER_UAS_SAMPLE"]
        rows = [json.loads(line) for line in subprocess.check_output(
            [sys.executable, "-m", "usbpcap_analyzer", "decode", source, "--type", "uas", "--format", "jsonl"],
            text=True,
        ).splitlines()]
        transactions = [row for row in rows if row["type"] == "transaction" and row["scsi"]]
        fields = subprocess.check_output(
            ["tshark", "-n", "-r", source, "-Y", "uasp.iu_id == 3 && uasp.tag_started_frame",
             "-T", "fields", "-e", "uasp.tag_started_frame", "-e", "frame.number",
             "-e", "uasp.tag", "-e", "uasp.sense.status"],
            text=True,
        )
        expected = {tuple(int(value, 0) for value in line.split("\t")) for line in fields.splitlines()}
        observed = {
            (row["command_frame"], row["status"]["frame"], row["tag"], row["status"]["scsi_status"])
            for row in transactions if row["status"] and row["status"]["iu_id"] == 3
        }
        self.assertTrue(expected)
        self.assertEqual(observed, expected)
        pending = peak = 0
        for _, change in sorted(
            [(command, 1) for command, _, _, _ in observed]
            + [(status_frame, -1) for _, status_frame, _, _ in observed]
        ):
            pending += change
            peak = max(peak, pending)
        self.assertGreater(peak, 1)
