"""Plan and run automatic USB capture extraction."""

from contextlib import ExitStack, closing
from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import stat
from tempfile import mkdtemp
from typing import Callable, Iterable, Iterator, TextIO

from .capture import CaptureError, Tshark, check_capture_unchanged
from .export import plot_svg, storage_lines, write_keyboard_text
from .identify import identify
from .models import ADDRESS_FIELDS, DEVICE_START, Event, device_key
from .records import BotRecords, GCodeRecords, RecordDecoder, RecordOptions, TransferRecords, UasRecords

CONFIDENCE = {"unknown": 0, "possible": 1, "probable": 2, "confirmed": 3}
AUTOMATIC_DECODERS = {"mouse", "serial", "gcode", "hid", "bot", "uas"}
DEVICE_DECODERS = {"bot", "uas"}
# Each group owns decoder buffers and an open output writer.
MAX_CONCURRENT_GROUPS = 4


def plan_walk(endpoints: list[dict], minimum: str, *, keyboard_events: bool = False) -> list[dict]:
    """Describe extraction decisions without exposing any captured report contents."""
    decisions = []
    for endpoint in endpoints:
        candidates = endpoint["candidates"]
        row = {**endpoint, "decoder": None, "confidence": None}
        eligible = [
            item for item in candidates
            if (item["decoder"] in AUTOMATIC_DECODERS
                and endpoint["endpoint"] is not None
                and (endpoint["direction"] == "in" and endpoint["transfer_type"] == "interrupt"
                     if item["decoder"] in ("mouse", "hid") else endpoint["transfer_type"] == "bulk")
                and (item["decoder"] != "hid" or endpoint["hid_report_descriptors"])
                and CONFIDENCE[item["confidence"]] >= CONFIDENCE[minimum])
        ]
        keyboard = [item for item in candidates if item["decoder"] == "keyboard"]
        if keyboard:
            eligible = [
                item for item in keyboard
                if keyboard_events and item.get("observed_boot_layout") and endpoint["endpoint"] is not None
                and CONFIDENCE[item["confidence"]] >= CONFIDENCE[minimum]
            ]
        if not eligible:
            if keyboard:
                row["decision"] = "manual_keyboard"
            else:
                row["decision"] = "no_eligible_decoder"
        else:
            rank = max(CONFIDENCE[item["confidence"]] for item in eligible)
            strongest = [item for item in eligible if CONFIDENCE[item["confidence"]] == rank]
            choices = {item["decoder"] for item in strongest}
            if len(choices) > 1:
                row["decision"] = "ambiguous"
            else:
                selected = strongest[0]
                row.update(decision="selected", decoder=selected["decoder"], confidence=selected["confidence"])
                if "report_id" in selected:
                    row["report_id"] = selected["report_id"]
        decisions.append(row)
    return decisions


def extraction_groups(decisions: list[dict]) -> list[list[dict]]:
    """Run storage decoders once per device, keeping individual stream evidence."""
    groups: dict[tuple, list[dict]] = {}
    for item in decisions:
        if item["decision"] != "selected":
            continue
        key = (device_key(item), item["decoder"])
        if item["decoder"] not in DEVICE_DECODERS:
            key += (item["endpoint"], item["direction"], item["transfer_type"])
        groups.setdefault(key, []).append(item)
    return list(groups.values())


def extraction_batches(decisions: list[dict]) -> Iterator[list[list[dict]]]:
    groups = extraction_groups(decisions)
    for start in range(0, len(groups), MAX_CONCURRENT_GROUPS):
        yield groups[start:start + MAX_CONCURRENT_GROUPS]


def artifact_stem(item: dict) -> str:
    location = "-".join(f"{key}{item[key] if item[key] is not None else 'unknown'}" for key in ADDRESS_FIELDS)
    if (start := item.get(DEVICE_START)) is not None:
        location += f"-start{start}"
    decoder = item["decoder"]
    if decoder in DEVICE_DECODERS:
        return f"{location}-{decoder}"
    return f"{location}-ep{item['endpoint']:02x}-{item['direction']}-{item['transfer_type']}-{decoder}"


@dataclass(frozen=True, slots=True)
class WalkOptions:
    capture: Path
    extract: Path | None = None
    min_confidence: str = "probable"
    pending_limit: int = 8192
    overwrite: bool = False
    human: bool = False
    include_keyboard_events: bool = False
    keyboard_layout: str | None = None
    spaced: bool = False


class WalkExtraction:
    def __init__(self, args: WalkOptions, item: dict, output: TextIO) -> None:
        self.decoder = item["decoder"]
        self.kind = item["transfer_type"]
        self.output = output
        self.records = 0
        self.features: set[str] = set()
        storage = self.decoder in DEVICE_DECODERS
        self.options = RecordOptions(
            capture=args.capture, type=self.decoder, endpoint=None if storage else item["endpoint"],
            direction=None if storage else item["direction"], report_id=item.get("report_id"),
            include_keyboard_events=self.decoder == "keyboard" and args.include_keyboard_events,
            keyboard_layout=args.keyboard_layout if self.decoder == "keyboard" else None,
        )
        self.reader: RecordDecoder
        if self.decoder == "bot":
            self.reader = BotRecords(self.options)
        elif self.decoder == "uas":
            self.reader = UasRecords(self.options)
        else:
            if self.decoder == "gcode":
                self.reader = GCodeRecords(str(args.capture.resolve()))
            else:
                self.reader = TransferRecords(self.options)

    def feed(self, event: Event) -> None:
        if self.decoder not in DEVICE_DECODERS:
            # Keep control replies for HID and the original per-kind input to the correlator.
            if event.kind != self.kind and not (self.decoder == "hid" and event.kind == "control"):
                return
            if self.decoder == "gcode" and not self.options.matches(event):
                return
        self.write_rows(self.reader.feed(event))

    def write_rows(self, rows: Iterable[dict]) -> None:
        for row in rows:
            if self.decoder == "hid" and row.get("format") != "descriptor_input":
                continue
            self.output.write(json.dumps(row) + "\n")
            self.records += 1
            if self.decoder == "mouse" and (row.get("dx") or row.get("dy")):
                self.features.add("mouse")
                if 1 in row["buttons"]:
                    self.features.add("drag")
            if self.decoder == "gcode" and row.get("xy_segment_mm"):
                self.features.add("toolpath")
            if self.decoder == "keyboard" and row.get("status") == "ok":
                self.features.add("keystrokes")


def extract_walk_batch(events: Iterable[Event], args: WalkOptions, root: Path,
                       groups: list[list[dict]]) -> None:
    by_device: dict[tuple, list[WalkExtraction]] = {}
    extracts = []
    with ExitStack() as stack:
        for group in groups:
            item = group[0]
            records_path = root / f"{artifact_stem(item)}.jsonl"
            output = stack.enter_context(records_path.open("x", encoding="utf-8"))
            extraction = WalkExtraction(args, item, output)
            extracts.append(extraction)
            by_device.setdefault(device_key(item), []).append(extraction)
        for event in events:
            for extraction in by_device.get(event.device, ()):
                extraction.feed(event)
        for extraction in extracts:
            extraction.write_rows(extraction.reader.finish())
    for group, extraction in zip(groups, extracts):
        render_walk_group(args, root, group, extraction.records, extraction.features)


def render_walk_group(args: WalkOptions, root: Path, group: list[dict],
                      records: int, features: set[str]) -> None:
    item = group[0]
    decoder = item["decoder"]
    stem = artifact_stem(item)
    records_path = root / f"{stem}.jsonl"
    readable = root / "human" if args.human else root
    artifacts = [records_path.name] if records else []
    if not records:
        records_path.unlink()
    elif decoder == "gcode":
        gcode_path = readable / f"{stem}.gcode"
        with records_path.open(encoding="utf-8") as saved, gcode_path.open("x", encoding="utf-8") as output:
            for row in map(json.loads, saved):
                if row["status"] == "ok":
                    print(row["text"], file=output)
        if gcode_path.stat().st_size:
            artifacts.append(gcode_path.relative_to(root).as_posix())
        else:
            gcode_path.unlink()
    plots = [(feature, suffix) for feature, suffix in (("mouse", ".svg"), ("drag", "-drag.svg"),
                                                      ("toolpath", "-toolpath.svg"))
             if feature in features and (feature == "mouse" or args.human)]
    for feature, suffix in plots:
        plot_path = readable / (stem + suffix)
        with records_path.open(encoding="utf-8") as saved, plot_path.open("x", encoding="utf-8") as output:
            plot_svg(map(json.loads, saved), decoder, output, left_button_only=feature == "drag")
        artifacts.append(plot_path.relative_to(root).as_posix())
    if "keystrokes" in features:
        text_path = readable / (stem + "-keystrokes.txt")
        with records_path.open(encoding="utf-8") as saved, text_path.open("x", encoding="utf-8") as output:
            write_keyboard_text(map(json.loads, saved), output, keystrokes=True, spaced=args.spaced)
        artifacts.append(text_path.relative_to(root).as_posix())
    if records and args.human and decoder in ("serial", "bot", "uas"):
        text_path = readable / f"{stem}.txt"
        with records_path.open(encoding="utf-8") as saved, text_path.open("x", encoding="utf-8") as output:
            for row in map(json.loads, saved):
                if decoder == "serial":
                    text = row.get("payload_ascii", row["status"])
                    print(f"{row['timestamp'] or '?'} frame={row['frame']} {text}", file=output)
                else:
                    print(*storage_lines(row, decoder), sep="\n", file=output)
        artifacts.append(text_path.relative_to(root).as_posix())
    for row in group:
        row.update(artifacts=artifacts, records=records, decision="extracted" if records else "no_records")


def walk_capture(backend: Tshark, args: WalkOptions, *,
                 select: Callable[[Event], bool] | None = None,
                 confirm: Callable[[Path, str, str], None] | None = None) -> dict:
    """Preview or extract a capture and return the manifest data."""
    if args.human and args.extract is None:
        raise CaptureError("--human requires --extract.")
    if args.include_keyboard_events and (not args.human or args.keyboard_layout != "us"):
        raise CaptureError("Automatic keystroke export requires --human and --keyboard-layout us.")
    if (args.keyboard_layout or args.spaced) and not args.include_keyboard_events:
        raise CaptureError("Keystroke options require --include-keyboard-events.")
    if args.overwrite and args.extract is None:
        raise CaptureError("--overwrite requires --extract.")
    existing = None
    if args.extract is not None:
        existing = confirm_walk_output(args.extract, args.capture, args.overwrite, confirm=confirm)
    before = args.capture.stat()
    with closing(backend.events(args.capture)) as events:
        endpoints = identify((event for event in events if select is None or select(event)), args.pending_limit)
    check_capture_unchanged(args.capture, before, "walk")
    decisions = plan_walk(endpoints, args.min_confidence, keyboard_events=args.include_keyboard_events)
    result = {"capture": str(args.capture), "min_confidence": args.min_confidence,
              "human": args.human, "endpoints": decisions}
    if args.extract is not None:
        work = Path(mkdtemp(prefix=".usbwalk-", dir=args.extract.parent))
        root, previous = work / "output", work / "previous"
        try:
            root.mkdir()
            if args.human:
                (root / "human").mkdir()
            for groups in extraction_batches(decisions):
                check_capture_unchanged(args.capture, before, "walk")
                with closing(backend.events(args.capture)) as events:
                    extract_walk_batch(events, args, root, groups)
            with (root / "manifest.json").open("x", encoding="utf-8") as output:
                json.dump(result, output, indent=2)
                output.write("\n")
            check_capture_unchanged(args.capture, before, "walk")
            publish_walk_output(root, args.extract, existing, previous)
        finally:
            # A failed rollback leaves the original directory available for recovery.
            if not previous.exists():
                shutil.rmtree(work)
    return result


def confirm_walk_output(path: Path, capture: Path, overwrite: bool, *,
                        confirm: Callable[[Path, str, str], None] | None = None) -> os.stat_result | None:
    try:
        existing = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(existing.st_mode):
        raise CaptureError(f"Extraction output must be a directory: {str(path)!r}.")
    destination = path.resolve()
    if destination == destination.parent:
        raise CaptureError("Choose an extraction directory below the filesystem root.")
    protected = (Path.cwd().resolve(), capture.resolve(), Path(os.path.abspath(capture)))
    if any(point.is_relative_to(destination) for point in protected):
        raise CaptureError("The extraction directory contains the source capture or the working directory.")
    if not overwrite:
        if confirm is None:
            raise CaptureError(f"Extraction directory already exists: {str(path)!r}. Use --overwrite to replace it.")
        confirm(path, "extraction directory", "Replace this directory and all its contents")
    return existing


def publish_walk_output(staged: Path, destination: Path, existing: os.stat_result | None,
                        previous: Path) -> None:
    """Publish a complete extraction and restore the old directory if replacement fails."""
    if existing is None:
        destination.mkdir()
        for path in sorted(staged.iterdir(), key=lambda path: path.name == "manifest.json"):
            path.rename(destination / path.name)
        return
    current = destination.lstat()
    if not stat.S_ISDIR(current.st_mode) or not os.path.samestat(existing, current):
        raise CaptureError("Extraction directory changed during generation.")
    staged.chmod(stat.S_IMODE(current.st_mode))
    destination.rename(previous)
    try:
        staged.rename(destination)
    except (OSError, KeyboardInterrupt):
        try:
            previous.rename(destination)
        except OSError as exc:
            raise CaptureError(f"Could not restore the previous extraction. It is at {str(previous)!r}.") from exc
        raise
    shutil.rmtree(previous)
