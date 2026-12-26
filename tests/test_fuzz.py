"""Reproducible mutations for capture, descriptor, and protocol parsers."""

import json
from pathlib import Path
from random import Random
import shutil
import tempfile
import unittest

from test_analyzer import pcap, usbmon, usbpcap
from test_phase3 import KEYBOARD_DESCRIPTOR, MOUSE_DESCRIPTOR
from test_uas import PIPES, command, descriptors, evt, status
from usbpcap_analyzer.capture import Tshark, USBMON, USBMON_MMAP, USBPCAP, normalize
from usbpcap_analyzer.hid import MAX_FIELDS, MAX_REPORT_BITS, parse_report_descriptor
from usbpcap_analyzer.identify import configuration_endpoints
from usbpcap_analyzer.uas import UasDecoder


def mutations(seed):
    """Include every truncation, boundary byte values, and seeded mixed edits."""
    for offset in range(len(seed)):
        yield seed[:offset]
        for value in (0, 0xff):
            if seed[offset] != value:
                yield seed[:offset] + bytes([value]) + seed[offset + 1:]
    random = Random(23)
    for _ in range(64):
        edited = bytearray(seed)
        for _ in range(random.randint(1, 4)):
            offset = random.randrange(len(edited) + 1)
            end = min(offset + random.randint(0, 3), len(edited))
            edited[offset:end] = bytes(random.randrange(256) for _ in range(random.randint(0, 3)))
        yield bytes(edited)


def layers(data, encap, *, length, transfer=3, **fields):
    return {
        "frame_raw": data.hex(),
        "frame": {"frame_frame_number": 1, "frame_frame_encap_type": encap,
                  "frame_frame_len": len(data), "frame_frame_cap_len": len(data)},
        "usb": {f"usb_usb_{name}": value for name, value in
                dict(data_len=length, transfer_type=transfer, **fields).items()},
    }


class PseudoheaderMutationTests(unittest.TestCase):
    def test_invalid_lengths_do_not_produce_payload(self):
        setup = bytes.fromhex("8006000100001200")
        for description, data, encap, fields in (
            ("negative USBPcap length", usbpcap(b"abc"), USBPCAP, dict(length=-1)),
            ("negative usbmon length", usbmon("C", b"abc"), USBMON_MMAP, dict(length=-1)),
            ("negative ISO descriptor count", bytes(48), USBMON, dict(length=1, transfer=0, iso_numdesc=-1)),
            ("USBPcap control offset points to its stage byte",
             b"\x1b\0" + usbpcap(setup, kind=2, stage=0)[2:],
             USBPCAP, dict(length=len(setup), transfer=2, control_stage=0)),
        ):
            with self.subTest(case=description):
                event = normalize(layers(data, encap, **fields))
                self.assertEqual((event.payload, event.setup), (b"", b""))
                self.assertEqual(event.unresolved, data)
                self.assertIsNotNone(event.issue)

    def test_pseudoheader_mutations_keep_payload_inside_the_capture(self):
        payload = b"fixture"
        for encap, header, packet in (
            (USBMON, 48, usbmon("C", payload, mmap=False)),
            (USBMON_MMAP, 64, usbmon("C", payload)),
            (USBPCAP, 27, usbpcap(payload)),
        ):
            for case, data in enumerate(mutations(packet)):
                offset = int.from_bytes(data[:2], "little") if encap == USBPCAP else header
                for length in (0, len(payload), len(packet) + 1):
                    with self.subTest(encap=encap, case=case, length=length):
                        event = normalize(layers(data, encap, length=length))
                        if header <= offset <= len(data):
                            self.assertEqual(event.payload, data[offset:offset + length])
                            self.assertEqual(event.unresolved, data[offset + length:])
                            self.assertEqual(event.truncated, length > len(data) - offset)
                        else:
                            self.assertEqual(event.payload, b"")
                            self.assertEqual(event.unresolved, data)
                            self.assertIsNotNone(event.issue)

    @unittest.skipUnless(shutil.which("tshark"), "integration test requires TShark")
    def test_truncated_pcap_records_leave_later_frames_readable(self):
        for linktype, header, wrap in (
            (189, 48, lambda payload: usbmon("C", payload, mmap=False)),
            (220, 64, lambda payload: usbmon("C", payload)),
            (249, 27, lambda payload: usbpcap(payload, complete=True)),
        ):
            with self.subTest(linktype=linktype), tempfile.TemporaryDirectory() as work:
                file = Path(work) / "truncated.pcap"
                first, last = wrap(b"original"), wrap(b"next")
                file.write_bytes(pcap(linktype, [(first[:header - 1], len(first)),
                                                 (first[:header + 2], len(first)), (last, len(last))]))
                short_header, short_payload, next_frame = Tshark().events(file)
                self.assertEqual(short_header.payload, b"")
                self.assertTrue(short_header.truncated)
                self.assertEqual(short_payload.payload, b"or")
                self.assertTrue(short_payload.truncated)
                self.assertEqual((next_frame.frame, next_frame.payload, next_frame.truncated), (3, b"next", False))


class DescriptorMutationTests(unittest.TestCase):
    def test_configuration_descriptor_mutations_keep_endpoints_in_complete_records(self):
        seed = descriptors(bot_alternate=True)
        for case, data in enumerate(mutations(seed)):
            with self.subTest(case=case):
                endpoints = list(configuration_endpoints(data))
                limit = min(len(data), int.from_bytes(data[2:4], "little"))
                if len(data) < 9 or data[0] < 9 or data[1] != 2:
                    self.assertEqual(endpoints, [])
                elif endpoints:
                    self.assertLessEqual(len(endpoints) * 7, limit - data[0])
                    for endpoint in endpoints:
                        self.assertEqual(endpoint.configuration, data[5])
                        self.assertIn(endpoint.transfer_type, range(4))

    def test_hid_descriptor_and_report_mutations_stay_bounded(self):
        for seed in (MOUSE_DESCRIPTOR, KEYBOARD_DESCRIPTOR):
            for case, data in enumerate(mutations(seed)):
                with self.subTest(seed=seed.hex(), case=case):
                    try:
                        layout = parse_report_descriptor(data)
                    except ValueError:
                        continue
                    self.assertLessEqual(sum(map(len, layout.fields.values())), MAX_FIELDS)
                    for identifier, width in layout.widths.items():
                        self.assertIn(width, range(MAX_REPORT_BITS + 1))
                        size = (width + 7) // 8
                        prefix = bytes([identifier]) if layout.report_ids else b""
                        fields = layout.fields.get(identifier, ())
                        for item in fields:
                            self.assertIn(item.width, range(1, 33))
                            self.assertLessEqual(item.offset + item.width, width)
                        for report in (prefix + bytes(size), prefix + b"\xff" * size):
                            visible = layout.decode(report, include_keyboard=False)
                            full = layout.decode(report, include_keyboard=True)
                            self.assertEqual(full["status"], "ok")
                            self.assertEqual(len(full["fields"]), len(fields))
                            self.assertEqual(visible["fields"], [value for field, value in zip(fields, full["fields"])
                                                                 if not field.sensitive])
                            self.assertEqual(visible["redacted_fields"], sum(field.sensitive for field in fields))
                            self.assertTrue(all(value["usage_page"] != 7 for value in visible["fields"]))
                        report = prefix + bytes(size)
                        variants = mutations(report) if len(report) <= 16 else (report[:-1],)
                        for mutated in variants:
                            decoded = layout.decode(mutated, include_keyboard=False)
                            self.assertIn(decoded["status"], {"ok", "missing_report_id", "unknown_input_report",
                                                              "report_length_mismatch"})
                            if decoded["status"] != "ok":
                                self.assertNotIn("fields", decoded)


class ProtocolMutationTests(unittest.TestCase):
    def test_uas_mutated_command_or_status_keeps_frame_provenance(self):
        command_packet, status_packet = command(1), status(1)
        for endpoint, seed in ((PIPES.command, command_packet), (PIPES.status, status_packet)):
            for case, data in enumerate(mutations(seed)):
                with self.subTest(endpoint=endpoint, case=case):
                    decoder = UasDecoder(PIPES)
                    rows = list(decoder.feed(evt(1, PIPES.command, data if endpoint == PIPES.command else command_packet)))
                    rows.extend(decoder.feed(evt(2, PIPES.status, data if endpoint == PIPES.status else status_packet)))
                    rows.extend(decoder.finish())
                    json.dumps(rows, allow_nan=False)
                    for row in rows:
                        if row["type"] == "transaction":
                            self.assertEqual(row["command_frame"], 1)
                            if row["status"] is not None:
                                self.assertEqual(row["status"]["frame"], 2)
                        else:
                            self.assertIn(row["frame"], (1, 2))
