"""Command-line entry point for offline capture analysis."""

import argparse
import csv
import json
import logging
import os
from pathlib import Path
import sys
from typing import Iterable

from .analysis import device_fields, inventory
from .bot import BotDecoder
from .capture import CaptureError, Tshark
from .decoders import DECODERS
from .export import plot_svg, storage_lines, write_keyboard_text
from .identify import identify
from .models import ADDRESS_FIELDS, DEVICE_START, Event, device_key
from .records import BotRecords, GCodeRecords, RecordOptions, TransferRecords, UasRecords, decode_records
from .report import ReportOptions, generate_report
from .uas import UasDecoder, UasPipes
from .usb_ids import add_usb_id_names
from .walk import WalkOptions, walk_capture


def usb_number(value: str) -> int:
    try:
        number = int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a decimal or hexadecimal integer") from exc
    if number < 0:
        raise argparse.ArgumentTypeError("expected a nonnegative integer")
    return number


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="usbpcap-analyzer", description=__doc__)
    root.add_argument("--version", action="version", version="%(prog)s 0.1.0")
    commands = root.add_subparsers(dest="command", required=True)
    for name, description in (
        ("scan", "Summarize USB devices, endpoints and transfers"),
        ("devices", "List observed USB devices"),
        ("endpoints", "List observed USB endpoint streams"),
        ("identify", "Find candidate protocols for endpoint streams"),
        ("decode", "Inspect raw frame payloads or decode selected report formats"),
        ("report", "Write a self-contained HTML capture report"),
        ("walk", "Preview or extract automatically selected protocol decodes"),
    ):
        command = commands.add_parser(name, help=description, description=description)
        command.add_argument("capture", type=Path)
        command.add_argument("--tshark", default="tshark", metavar="EXECUTABLE")
        command.add_argument("--debug", action="store_true", help="include diagnostic tracebacks")
        for option in ADDRESS_FIELDS:
            command.add_argument("--" + option, type=usb_number)
        command.add_argument("--device-start-frame", type=usb_number,
                             help="select the device scope with this start frame")
        if name == "identify":
            command.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                                 help="highlight text output (default: auto)")
        if name == "walk":
            command.add_argument("--extract", type=Path, metavar="DIRECTORY",
                                 help="write decoded artifacts and a manifest to a directory")
            command.add_argument("--overwrite", action="store_true",
                                 help="replace an existing extraction directory and all its contents")
            command.add_argument("--min-confidence", choices=("possible", "probable", "confirmed"),
                                 default="probable", help="minimum extraction confidence (default: probable)")
            command.add_argument("--human", action="store_true", help="add human-readable extracts and plots")
            command.add_argument("--include-keyboard-events", action="store_true",
                                 help="permit automatic keystroke export with --human")
            command.add_argument("--keyboard-layout", choices=("us",), help="layout for keystroke export")
            command.add_argument("--spaced", action="store_true", help="separate exported keystroke tokens")
        if name in ("scan", "devices", "report"):
            catalog = command.add_mutually_exclusive_group()
            catalog.add_argument("--usb-ids", type=Path, help="look up names in the specified usb.ids file")
            catalog.add_argument("--lookup-usb-ids", action="store_true", help="look up names in the system usb.ids catalog")
        formats = ("text", "json")
        if name == "decode":
            formats += ("jsonl", "raw", "hex", "csv", "svg", "gcode", "typed", "keystrokes")
            command.add_argument("--type", choices=(*DECODERS, "bot", "uas"), default="raw")
            command.add_argument("--endpoint", type=usb_number, help="observed address, e.g. 0x85")
            command.add_argument("--bulk-out", type=usb_number, help="BOT command endpoint address")
            command.add_argument("--bulk-in", type=usb_number, help="BOT response endpoint address")
            command.add_argument("--uas-pipes", nargs=4, type=usb_number,
                                 metavar=("CMD_OUT", "STATUS_IN", "DATA_IN", "DATA_OUT"),
                                 help="UAS endpoint addresses when pipe descriptors are unavailable")
            command.add_argument("--uas-interface", type=usb_number, help="USB interface number for UAS")
            command.add_argument("--first-frame", type=usb_number)
            command.add_argument("--last-frame", type=usb_number)
            command.add_argument("--direction", choices=("in", "out"))
            command.add_argument("--report-id", type=usb_number, help="expected leading HID report ID")
            command.add_argument("--hid-descriptor", type=Path, help="binary HID report descriptor file")
            command.add_argument("--include-keyboard-events", action="store_true",
                                 help="include keyboard usages and transitions in output")
            command.add_argument("--keyboard-layout", choices=("us",),
                                 help="add inferred key labels for the specified layout")
            command.add_argument("--spaced", action="store_true",
                                 help="separate each token in --format keystrokes with a space")
            command.add_argument("--left-button-only", action="store_true",
                                 help="plot mouse movement while the left button is held")
        else:
            command.add_argument("--pending-limit", type=usb_number, default=8192,
                                 help="maximum retained outstanding requests (default 8192)")
        if name == "report":
            command.add_argument("--output", type=Path, required=True, help="HTML report path")
            command.add_argument("--overwrite", action="store_true", help="replace an existing report without prompting")
            command.add_argument("--gcode", action="store_true", help="include G-code stream statistics")
        else:
            command.add_argument("--format", choices=formats, default="text")
            if name == "decode":
                command.add_argument("--plot", dest="format", action="store_const", const="svg",
                                     help="export a standalone SVG plot")
    commands.add_parser("decoders", help="List available decoders")
    return root


def matches(event: Event, args: argparse.Namespace) -> bool:
    fields = device_fields(event.device)
    for name in (*ADDRESS_FIELDS, DEVICE_START):
        selected = getattr(args, name)
        if selected is not None and fields.get(name) != selected:
            return False
    return True


def raw_record(event: Event) -> dict:
    return {
        **device_fields(event.device), "frame": event.frame, "timestamp": event.timestamp,
        "relative_seconds": event.relative, "endpoint": event.endpoint, "direction": event.direction,
        "transfer_type": event.kind, "event": event.event, "request_id": event.request_id,
        "status": event.status, "declared_data_length": event.declared_data_length,
        "captured_payload_bytes": len(event.payload), "truncated": event.truncated,
        "reported_omitted_payload_bytes": event.omitted_payload_bytes,
        "setup_hex": event.setup.hex(), "payload_hex": event.payload.hex(),
        "payload_ascii": "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in event.payload),
        "unresolved_frame_bytes_hex": event.unresolved.hex(), "issue": event.issue,
        "protocols": event.protocols, "device_descriptor": event.descriptor,
    }


def write_raw(events: Iterable[Event], output: str, source: Path) -> None:
    if output == "json":
        print('{"capture": ' + json.dumps(str(source)) + ', "frames": [', end="")
    separator = ""
    binary_stream = None
    omitted_frames = omitted_bytes = 0
    for event in events:
        if output in ("json", "jsonl"):
            row = raw_record(event)
            if output == "json":
                print(separator + json.dumps(row), end="")
                separator = ","
            else:
                print(json.dumps({"capture": str(source), **row}))
        elif output == "raw":
            stream = (event.device, event.endpoint, event.direction, event.kind)
            if binary_stream is None:
                binary_stream = stream
            elif stream != binary_stream:
                raise CaptureError("Binary export matched multiple streams. Narrow the device or interface filters.")
            if event.unresolved:
                logging.warning("Frame %d has unresolved bytes. See JSON or text output.", event.frame)
            if event.omitted_payload_bytes:
                omitted_frames += 1
                omitted_bytes += event.omitted_payload_bytes
            sys.stdout.buffer.write(event.payload)
        else:
            row = raw_record(event)
            line = (f"{event.frame} {event.timestamp or '?'} {event.device} "
                    f"ep={event.endpoint!r} {event.event} {row['payload_hex']}")
            if output == "text":
                line += f"  |{row['payload_ascii']}|"
            if event.setup:
                line += f" setup={row['setup_hex']}"
            if event.issue:
                line += f" issue={event.issue} unresolved={row['unresolved_frame_bytes_hex']}"
            if event.truncated:
                line += " truncated"
            if event.omitted_payload_bytes:
                line += f" capture_omitted_bytes={event.omitted_payload_bytes}"
            print(line)
    if output == "json":
        print("]}")
    if omitted_frames:
        logging.warning("Capture omitted %d reported payload bytes across %d selected frames.",
                        omitted_bytes, omitted_frames)


def write_inventory(result: dict, args: argparse.Namespace) -> None:
    if args.format == "json":
        if args.command != "scan":
            result = {"capture": result["capture"], args.command: result[args.command]}
        print(json.dumps(result, indent=2))
        return
    if args.command == "scan":
        print(f"{result['usb_frames']} USB frames, {result['logical_transfers']} logical transfers, "
              f"{result['captured_payload_bytes']} captured payload bytes")
    for category in ("devices", "endpoints"):
        if args.command not in ("scan", category):
            continue
        if not result[category]:
            print(f"No matching USB {category}.")
        for row in result[category]:
            location = " ".join(f"{key}={row[key] if row[key] is not None else '?'}"
                                for key in ADDRESS_FIELDS)
            if DEVICE_START in row:
                location += f" start_frame={row[DEVICE_START]}"
            if category == "endpoints":
                address = f"0x{row['endpoint']:02x}" if row["endpoint"] is not None else "?"
                location += f" endpoint={address} {row['direction'] or '?'} {row['transfer_type']}"
            else:
                location += f" identity={row['identity_status']}"
                for observation in row["device_descriptor_observations"]:
                    if "vid" in observation and "pid" in observation:
                        location += f" {observation['vid']:04x}:{observation['pid']:04x}"
                    if names := observation.get("usb_ids"):
                        label = " / ".join(name for name in (names["vendor"], names["product"]) if name)
                        location += f" [{label}]"
            print(f"{location}  frames={row['frames']} transfers={row['logical_transfers']} "
                  f"bytes={row['captured_payload_bytes']} errors={row['transfer_errors']}")
            if category == "devices":
                for item in row["observed_strings"]:
                    print(f"  {item['field']}={item['value']} (captured frame {item['frame']})")
            if row["unresolved_frame_bytes"] or row["conflicting_payload_transfers"]:
                print(f"  unresolved bytes={row['unresolved_frame_bytes']} "
                      f"conflicting transfers={row['conflicting_payload_transfers']}")
            if row["omitted_payload_frames"]:
                print(f"  capture omitted {row['reported_omitted_payload_bytes']} reported payload bytes "
                      f"across {row['omitted_payload_frames']} frames")


def write_decoded(events: Iterable[Event], args: argparse.Namespace, options: RecordOptions) -> None:
    if args.type == "bot":
        rows = decode_records(events, BotRecords(options))
    elif args.type == "uas":
        rows = decode_records(events, UasRecords(options))
    elif args.type == "gcode":
        rows = decode_records((event for event in events if options.matches(event)),
                              GCodeRecords(str(args.capture.resolve())))
    else:
        rows = decode_records(events, TransferRecords(options))
    if args.format == "svg":
        plot_svg(rows, args.type, sys.stdout, left_button_only=args.left_button_only)
        return
    if args.format in ("typed", "keystrokes"):
        write_keyboard_text(rows, sys.stdout, keystrokes=args.format == "keystrokes", spaced=args.spaced)
        return
    if args.format == "gcode":
        stream = None
        exported = 0
        for row in rows:
            key = (device_key(row), row["endpoint"], row["direction"])
            if stream is None:
                stream = key
            elif stream != key:
                raise CaptureError("G-code export requires a single stream. Narrow the device or interface filters.")
            if row["status"] == "ok":
                print(row["text"])
                exported += 1
            elif row["status"] == "summary":
                logging.info("G-code statistics: %s", {k: row[k] for k in (
                    "parsed_blocks", "complete_lines", "unterminated_bytes") if k in row})
            else:
                logging.warning("Frame %s: %s", row["frame"], row["status"])
        if not exported:
            raise CaptureError("No complete G-code blocks matched the selected stream.")
        return
    if args.format == "csv":
        columns = (
            "capture", *ADDRESS_FIELDS, DEVICE_START, "endpoint", "direction",
            "transfer_type", "frame", "first_frame", "timestamp", "relative_seconds",
            "request_id", "transfer_outcome", "decoder", "status", "report_id", "format",
            "dx", "dy", "relative_x", "relative_y", "buttons", "pressed_buttons",
            "released_buttons", "vertical_scroll", "horizontal_scroll",
        )
        writer = csv.DictWriter(sys.stdout, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)
        return
    separator = ""
    if args.format == "json":
        print('{"capture": ' + json.dumps(str(args.capture)) + ', "records": [', end="")
    had_records = False
    for row in rows:
        had_records = True
        if args.format == "json":
            print(separator + json.dumps(row), end="")
            separator = ","
        elif args.format == "jsonl":
            print(json.dumps(row))
        elif args.type in ("bot", "uas"):
            print(*storage_lines(row, args.type), sep="\n")
        else:
            print(f"frame={row['frame']} endpoint=0x{row['endpoint']:02x} {json.dumps(row)}"
                  if row["endpoint"] is not None else json.dumps(row))
    if args.format == "json":
        print("]}")
    elif args.type == "bot" and args.format == "text" and not had_records:
        print("No Bulk-Only Transport wrappers in the selected frames.")
    elif args.type == "uas" and args.format == "text" and not had_records:
        print("No UAS records in the selected frames. Supply --uas-pipes if descriptors are unavailable.")


def write_identification(events: Iterable[Event], args: argparse.Namespace) -> None:
    rows = identify(events, args.pending_limit)
    if args.format == "json":
        print(json.dumps({"capture": str(args.capture), "endpoints": rows}, indent=2))
        return
    if not rows:
        print("No matching USB endpoints.")
    highlight = args.color == "always" or (
        args.color == "auto" and sys.stdout.isatty()
        and not os.getenv("NO_COLOR") and os.getenv("TERM") != "dumb"
    )
    confidence_styles = {"confirmed": "1;32", "probable": "1;34", "possible": "1;33"}

    def emphasize(value: str, style: str = "1") -> str:
        return f"\x1b[{style}m{value}\x1b[0m" if highlight else value

    for index, row in enumerate(rows):
        if index:
            print()
        address = f"0x{row['endpoint']:02x}" if row["endpoint"] is not None else "?"
        location = " ".join(
            f"{key}={row[key] if row[key] is not None else '?'}"
            for key in ("bus", "device", "section", "interface")
        )
        if DEVICE_START in row:
            location += f" start_frame={row[DEVICE_START]}"
        endpoint = emphasize(f"endpoint={address}", "1;36")
        traffic = emphasize(f"{row['direction'] or '?'} {row['transfer_type']}")
        print(f"{endpoint}  {traffic}  {location}")
        for item in row["candidates"]:
            confidence = emphasize(item["confidence"], confidence_styles.get(item["confidence"], "1"))
            protocol = emphasize(item["protocol"])
            decoder = emphasize(item["decoder"])
            print(f"  {confidence}: {protocol} (decoder {decoder})")
            if "report_id" in item:
                print(f"    Suggested option: --report-id {item['report_id']}")
            for evidence in item["evidence"]:
                print(f"    {evidence}")
            for limitation in item["contradictions"]:
                print(f"    {emphasize('Limit:')} {limitation}")
        for descriptor in row["hid_report_descriptors"]:
            print(f"  HID report descriptor frame={descriptor['frame']} "
                  f"report_ids={descriptor['report_ids']} applications={descriptor['application_usages']}")


def decode(events: Iterable[Event], args: argparse.Namespace) -> None:
    options = RecordOptions(
        capture=args.capture, type=args.type, endpoint=args.endpoint, direction=args.direction,
        first_frame=args.first_frame, last_frame=args.last_frame, bulk_out=args.bulk_out, bulk_in=args.bulk_in,
        uas_pipes=tuple(args.uas_pipes) if args.uas_pipes else None, uas_interface=args.uas_interface,
        report_id=args.report_id, include_keyboard_events=args.include_keyboard_events,
        keyboard_layout=args.keyboard_layout, hid_descriptor=args.hid_descriptor,
    )
    if args.type == "raw":
        write_raw((event for event in events if options.matches(event)), args.format, args.capture)
    elif args.type == "serial" and args.format in ("raw", "hex"):
        selected = (event for event in events if event.kind == "bulk" and options.matches(event))
        write_raw(selected, args.format, args.capture)
    else:
        write_decoded(events, args, options)


def write_walk(backend: Tshark, args: argparse.Namespace) -> None:
    options = WalkOptions(
        capture=args.capture, extract=args.extract, min_confidence=args.min_confidence,
        pending_limit=args.pending_limit, overwrite=args.overwrite, human=args.human,
        include_keyboard_events=args.include_keyboard_events, keyboard_layout=args.keyboard_layout, spaced=args.spaced,
    )
    result = walk_capture(backend, options, select=lambda event: matches(event, args), confirm=confirm_replacement)
    if args.format == "json":
        print(json.dumps(result, indent=2))
        return
    labels = {"selected": "ready", "extracted": "extracted", "manual_keyboard": "use explicit keyboard decoding",
              "ambiguous": "competing decoder candidates", "no_eligible_decoder": "no eligible decoder",
              "no_records": "no decoded records"}
    for item in result["endpoints"]:
        address = f"0x{item['endpoint']:02x}" if item["endpoint"] is not None else "?"
        line = f"bus={item['bus']} device={item['device']}"
        if DEVICE_START in item:
            line += f" start_frame={item[DEVICE_START]}"
        line += f" endpoint={address} {labels[item['decision']]}"
        if item["decoder"]:
            line += f"  {item['decoder']} ({item['confidence']})"
        elif item["candidates"][0]["confidence"] != "unknown":
            candidate = item["candidates"][0]
            line += f"  {candidate['protocol']} ({candidate['confidence']})"
        if item.get("artifacts"):
            line += f"  {', '.join(item['artifacts'])}"
        print(line)
    if args.extract is not None:
        print(f"Manifest written to {args.extract / 'manifest.json'}")


def confirm_replacement(path: Path, kind: str, prompt: str) -> None:
    if not sys.stdin.isatty():
        raise CaptureError(f"{kind.capitalize()} already exists: {str(path)!r}. Use --overwrite to replace it.")
    print(f"{prompt} {str(path)!r}? [y/N] ", end="", file=sys.stderr, flush=True)
    if sys.stdin.readline().strip().lower() not in ("y", "yes"):
        raise CaptureError(f"{kind.capitalize()} replacement cancelled.")


def main(argv: list[str] | None = None) -> int:
    root = parser()
    args = root.parse_args(argv)
    if args.command == "decoders":
        for name, decoder in DECODERS.items():
            print(f"{name:<8} {decoder.description}")
        print(f"{'bot':<8} {BotDecoder.description}")
        print(f"{'uas':<8} {UasDecoder.description}")
        return 0
    logging.basicConfig(level=logging.DEBUG if args.debug else logging.WARNING,
                        format="%(levelname)s %(message)s")
    try:
        if args.command == "decode" and args.format == "raw" and args.endpoint is None:
            raise CaptureError("Binary export requires --endpoint. Use device and interface filters to narrow the selection.")
        if args.command == "decode":
            if args.type == "uas":
                if args.endpoint is not None or args.direction is not None:
                    raise CaptureError("UAS spans four pipes. Use --uas-pipes to select their endpoint addresses.")
                if args.uas_pipes:
                    UasPipes(*args.uas_pipes)
                if args.uas_interface is not None and args.uas_interface > 255:
                    raise CaptureError("--uas-interface requires an interface number from 0 to 255.")
            elif args.uas_pipes is not None or args.uas_interface is not None:
                raise CaptureError("--uas-pipes and --uas-interface require --type uas.")
            if args.type == "bot":
                if args.endpoint is not None or args.direction is not None:
                    raise CaptureError("BOT spans both directions. Use --bulk-out and --bulk-in to select pipes.")
                if args.bulk_out is not None and not 1 <= args.bulk_out <= 0x0f:
                    raise CaptureError("--bulk-out requires an endpoint address from 0x01 to 0x0f.")
                if args.bulk_in is not None and not 0x81 <= args.bulk_in <= 0x8f:
                    raise CaptureError("--bulk-in requires an endpoint address from 0x81 to 0x8f.")
            elif args.bulk_out is not None or args.bulk_in is not None:
                raise CaptureError("--bulk-out and --bulk-in require --type bot.")
            if args.format in ("raw", "hex") and args.type not in ("raw", "serial"):
                raise CaptureError("Raw and hex frame exports support the raw and serial decoders.")
            if args.format == "csv" and args.type != "mouse":
                raise CaptureError("CSV export is available for the mouse decoder.")
            if args.report_id is not None and (args.type not in ("hid", "keyboard", "mouse")
                                               or not 1 <= args.report_id <= 255):
                raise CaptureError("--report-id requires a HID decoder and a value from 1 to 255.")
            if args.include_keyboard_events and args.type not in ("keyboard", "hid"):
                raise CaptureError("--include-keyboard-events requires the keyboard or HID decoder.")
            if args.keyboard_layout and args.type != "keyboard":
                raise CaptureError("--keyboard-layout requires --type keyboard.")
            if args.keyboard_layout and not args.include_keyboard_events:
                raise CaptureError("Layout interpretation requires --include-keyboard-events.")
            if args.hid_descriptor is not None and args.type != "hid":
                raise CaptureError("--hid-descriptor requires --type hid.")
            if args.format == "svg" and args.type not in ("mouse", "gcode"):
                raise CaptureError("SVG export is available for the mouse and G-code decoders.")
            if args.left_button_only and (args.type != "mouse" or args.format != "svg"):
                raise CaptureError("--left-button-only requires --type mouse and --plot or --format svg.")
            if args.spaced and args.format != "keystrokes":
                raise CaptureError("--spaced requires --format keystrokes.")
            if args.format in ("typed", "keystrokes"):
                if args.type != "keyboard" or args.endpoint is None:
                    raise CaptureError("Keyboard text export requires --type keyboard and --endpoint.")
                if not args.include_keyboard_events or args.keyboard_layout != "us":
                    raise CaptureError("Keyboard text export requires --include-keyboard-events and --keyboard-layout us.")
            if args.format == "gcode" and (args.type != "gcode" or args.endpoint is None):
                raise CaptureError("G-code text export requires --type gcode and --endpoint.")
        if args.command == "decode" and (
            args.first_frame is not None and args.last_frame is not None
            and args.first_frame > args.last_frame
        ):
            raise CaptureError("--first-frame must be at most --last-frame.")
        path = args.capture
        backend = Tshark(args.tshark)
        if args.command == "report":
            options = ReportOptions(
                capture=path, output=args.output, pending_limit=args.pending_limit, overwrite=args.overwrite,
                gcode=args.gcode, lookup_usb_ids=args.lookup_usb_ids, usb_ids=args.usb_ids,
            )
            generate_report(backend, options, select=lambda event: matches(event, args), confirm=confirm_replacement)
            return 0
        if args.command == "walk":
            write_walk(backend, args)
            return 0
        with_events = backend.events(path)
        try:
            events = (event for event in with_events if matches(event, args))
            if args.command == "decode":
                decode(events, args)
            elif args.command == "identify":
                write_identification(events, args)
            else:
                result = inventory(events, args.pending_limit)
                if args.command in ("scan", "devices") and (args.lookup_usb_ids or args.usb_ids is not None):
                    add_usb_id_names(result, args.usb_ids)
                result["capture"] = str(path)
                write_inventory(result, args)
        finally:
            with_events.close()
    except BrokenPipeError:
        sys.stdout.close()
        return 1
    except (CaptureError, OSError, ValueError) as exc:
        logging.error("%s", exc, exc_info=args.debug)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
