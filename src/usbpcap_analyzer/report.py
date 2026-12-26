"""Build and publish a standalone HTML capture report."""

from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
from typing import Callable, Iterator, TextIO

from .analysis import Inventory, consume_capture
from .capture import CaptureError, Tshark, check_capture_unchanged
from .export import html_report
from .identify import Identification
from .models import Event
from .records import GCodeRecords
from .usb_ids import add_usb_id_names


@dataclass(frozen=True, slots=True)
class ReportOptions:
    capture: Path
    output: Path
    pending_limit: int = 8192
    overwrite: bool = False
    gcode: bool = False
    lookup_usb_ids: bool = False
    usb_ids: Path | None = None


def generate_report(backend: Tshark, options: ReportOptions, *,
                    select: Callable[[Event], bool] | None = None,
                    confirm: Callable[[Path, str, str], None] | None = None) -> None:
    """Analyze the selected frames and publish a standalone HTML report."""
    before = options.capture.stat()
    existing = confirm_report_output(options.output, before, options.overwrite, confirm=confirm)
    source_path = str(options.capture.resolve())
    gcode_analysis = GCodeRecords(source_path) if options.gcode else None

    def selected() -> Iterator[Event]:
        with_events = backend.events(options.capture)
        try:
            for event in with_events:
                if select is None or select(event):
                    if gcode_analysis is not None:
                        for _ in gcode_analysis.feed(event):
                            pass
                    yield event
        finally:
            with_events.close()

    stats = Inventory()
    protocols = Identification()
    consume_capture(selected(), stats, protocols, pending_limit=options.pending_limit)
    gcode = ([row for row in gcode_analysis.finish() if row.get("parsed_blocks")]
             if gcode_analysis is not None else None)
    digest = sha256()
    with options.capture.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    after = check_capture_unchanged(options.capture, before, "report generation")
    result = stats.result()
    if options.lookup_usb_ids or options.usb_ids is not None:
        add_usb_id_names(result, options.usb_ids)

    def render(output: TextIO) -> None:
        html_report(source_path, after.st_size, digest.hexdigest(), result, protocols.result(), output, gcode)

    if existing is None:
        with options.output.open("x", encoding="utf-8") as output:
            render(output)
        return
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=options.output.parent, delete=False) as output:
            temporary = Path(output.name)
            render(output)
        current = options.output.lstat()
        if (not os.path.samestat(existing, current) or existing.st_mtime_ns != current.st_mtime_ns
            or existing.st_size != current.st_size or not stat.S_ISREG(current.st_mode)):
            raise CaptureError("Report output changed while the new report was being generated.")
        temporary.replace(options.output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def confirm_report_output(path: Path, capture: os.stat_result, overwrite: bool, *,
                          confirm: Callable[[Path, str, str], None] | None = None) -> os.stat_result | None:
    try:
        existing = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(existing.st_mode):
        raise CaptureError("Report output must be a regular file.")
    if os.path.samestat(existing, capture):
        raise CaptureError("The report output points to the source capture.")
    if not overwrite:
        if confirm is None:
            raise CaptureError(f"Report output already exists: {str(path)!r}. Use --overwrite to replace it.")
        confirm(path, "report output", "Replace existing report")
    return existing
