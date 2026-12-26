"""Standalone SVG and HTML rendering for capture analysis."""

from contextlib import closing
from html import escape
from itertools import groupby
import json
import sqlite3
from tempfile import SpooledTemporaryFile
from typing import Iterable, Iterator, TextIO

from .decoders import us_label
from .models import DEVICE_START, device_key

MAX_SEGMENTS = 50000


def plot_svg(rows: Iterable[dict], decoder: str, output: TextIO, *, left_button_only: bool = False) -> None:
    """Render mouse movement or a layered G-code toolpath."""
    if decoder == "gcode":
        plot_toolpath(rows, output)
        return
    stream = None
    segments: list[tuple[int, tuple[float, float, float, float]]] = []
    count = 0
    stride = 1
    minimum = [float("inf"), float("inf")]
    maximum = [float("-inf"), float("-inf")]
    for row in rows:
        key = (device_key(row), row["endpoint"], row["direction"])
        if stream is None:
            stream = key
        elif stream != key:
            raise ValueError("plot requires a single stream; narrow the endpoint and direction filters")
        if row.get("status") != "ok":
            continue
        if left_button_only and 1 not in row["buttons"]:
            continue
        x, y = row["relative_x"], row["relative_y"]
        dx, dy = row["dx"], row["dy"]
        segment = (x - dx, y - dy, x, y) if dx or dy else None
        if segment is None:
            continue
        for axis in (0, 1):
            minimum[axis] = min(minimum[axis], segment[axis], segment[axis + 2])
            maximum[axis] = max(maximum[axis], segment[axis], segment[axis + 2])
        count += 1
        if len(segments) >= MAX_SEGMENTS:
            stride *= 2
            segments = [(index, item) for index, item in segments if index % stride == 0]
        if count % stride == 0:
            segments.append((count, segment))
    if not segments:
        raise ValueError("no plottable movement with the left button held" if left_button_only
                         else "no plottable movement in the selected stream")

    scale = min(900 / max(maximum[0] - minimum[0], 1),
                490 / max(maximum[1] - minimum[1], 1))
    title = "Mouse movement with left button held" if left_button_only else "Mouse relative movement"
    subtitle = "Relative counts, starting at zero"
    output.write('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 620" '
                 f'role="img" aria-label="{title}">\n<title>{title}</title>\n'
                 '<rect width="1000" height="620" fill="#f1f5f9"/>\n'
                 f'<text x="40" y="40" font-family="sans-serif" font-size="24" fill="#172554">{title}</text>\n'
                 f'<text x="40" y="66" font-family="sans-serif" font-size="14" fill="#334155">'
                 f'{subtitle}. Showing {len(segments):,} of {count:,} segments.</text>\n'
                 '<rect x="37" y="79" width="926" height="509" rx="8" fill="white" stroke="#cbd5e1"/>\n'
                 '<path fill="none" stroke="#0f766e" stroke-width="1.25" stroke-linecap="round" d="')
    for _, (x0, y0, x1, y1) in segments:
        tx0, tx1 = ((x - minimum[0]) * scale + 50 for x in (x0, x1))
        ty0, ty1 = ((y - minimum[1]) * scale + 90 for y in (y0, y1))
        output.write(f"M{tx0:.2f},{ty0:.2f}L{tx1:.2f},{ty1:.2f} ")
    output.write('"/>\n</svg>\n')


def keyboard_tokens(rows: Iterable[dict]) -> Iterable[str]:
    """Translate observed boot keyboard transitions from a single stream."""
    stream = None
    valid_report = False
    caps_lock = False
    gap = False
    control_alt_gui_mask = 0xdd
    special = {40: "[ENTER]", 42: "[BACKSPACE]", 43: "[TAB]", 44: "[SPACE]", 57: "[CAPSLOCK]"}
    for row in rows:
        if row["direction"] != "in" or row["transfer_type"] != "interrupt":
            continue
        key = (device_key(row), row["endpoint"])
        if stream is None:
            stream = key
        elif stream != key:
            raise ValueError("keyboard text requires one stream; narrow the device or interface filters")
        if row["status"] == "unexpected_report_id":
            continue
        if row["status"] != "ok":
            gap = True
            continue
        # A capture can start after a key goes down. Include the first observed
        # key state in text exports, while JSONL retains its baseline semantics.
        usages = row["pressed_usages"] if valid_report else row["observed_usages"]
        valid_report = True
        if gap:
            gap = False
            continue
        modifiers = row["modifier_mask"]
        for usage in usages or ():
            if usage == 57:
                caps_lock = not caps_lock
                yield special[usage]
            elif not modifiers & control_alt_gui_mask:
                if usage in special:
                    yield special[usage]
                elif label := us_label(usage, modifiers):
                    yield label.swapcase() if 4 <= usage <= 29 and caps_lock else label
    if not valid_report:
        raise ValueError("no supported boot keyboard reports matched the selected stream")


def write_keyboard_text(rows: Iterable[dict], output: TextIO, *, keystrokes: bool = False,
                        spaced: bool = False) -> None:
    """Write either an edited text approximation or the observed keystroke tokens."""
    whitespace = {"[ENTER]": b"\n", "[TAB]": b"\t", "[SPACE]": b" "}
    with SpooledTemporaryFile(max_size=65536, mode="w+b") as buffered:
        at_line_start = True
        for token in keyboard_tokens(rows):
            if keystrokes:
                if spaced and not at_line_start:
                    buffered.write(b" ")
                buffered.write(token.encode("ascii"))
                at_line_start = token == "[ENTER]"
                if at_line_start:
                    buffered.write(b"\n")
            elif token == "[BACKSPACE]":
                if buffered.tell():
                    buffered.seek(-1, 1)
                    buffered.truncate()
            elif token in whitespace:
                buffered.write(whitespace[token])
            elif len(token) == 1:
                buffered.write(token.encode("ascii"))
        if keystrokes and not at_line_start:
            buffered.write(b"\n")
        buffered.seek(0)
        while chunk := buffered.read(65536):
            output.write(chunk.decode("ascii"))


def toolpath_segments(rows: Iterable[dict]) -> Iterable[tuple]:
    """Classify each linear segment by reconstructed height and extrusion."""
    stream = None
    for row in rows:
        key = (device_key(row), row["endpoint"], row["direction"])
        if stream is None:
            stream = key
        elif stream != key:
            raise ValueError("plot requires a single stream; narrow the endpoint and direction filters")
        points = row.get("xy_segment_mm")
        if points is None:
            continue
        start, end = row["z_start_mm"], row["z_end_mm"]
        start = round(start, 6) if start is not None else None
        end = round(end, 6) if end is not None else None
        if start is None or end is None:
            layer, height = "unknown", None
        elif start != end:
            layer, height = "transition", None
        else:
            layer, height = "plane", end
        delta = row["extrusion_delta_mm"]
        category = "Uncertain extrusion" if delta is None else "Extrusion" if delta > 1e-9 else "Travel"
        yield layer, height, category, *points


def plot_toolpath(rows: Iterable[dict], output: TextIO) -> None:
    """Write all G-code segments as selectable Z layers, with disk-backed sorting."""
    with closing(sqlite3.connect("")) as cache:
        cache.execute("PRAGMA temp_store = FILE")
        cache.execute("CREATE TABLE moves (layer TEXT, z REAL, category TEXT, "
                      "x0 REAL, y0 REAL, x1 REAL, y1 REAL)")
        cache.executemany("INSERT INTO moves VALUES (?, ?, ?, ?, ?, ?, ?)", toolpath_segments(rows))
        count, deposited, xmin, ymin, xmax, ymax = cache.execute(
            "SELECT count(*), count(CASE WHEN category = 'Extrusion' THEN 1 END), "
            "min(min(x0,x1)), min(min(y0,y1)), max(max(x0,x1)), max(max(y0,y1)) FROM moves"
        ).fetchone()
        if not count:
            raise ValueError("no plottable movement in the selected stream")
        # Fit to the print when present, keeping outlying travel selectable.
        if deposited:
            xmin, ymin, xmax, ymax = cache.execute(
                "SELECT min(min(x0,x1)), min(min(y0,y1)), max(max(x0,x1)), max(max(y0,y1)) "
                "FROM moves WHERE category = 'Extrusion'"
            ).fetchone()
        scale = min(900 / max(xmax - xmin, 1), 490 / max(ymax - ymin, 1))
        output.write(
            '<svg xmlns="http://www.w3.org/2000/svg" '
            'xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape" '
            'viewBox="0 0 1000 620" role="img" aria-label="Layered G-code toolpath">\n'
            '<title>Layered G-code toolpath</title>\n'
            '<rect width="1000" height="620" fill="#f1f5f9"/>\n'
            '<text x="40" y="40" font-family="sans-serif" font-size="24" fill="#172554">G-code toolpath</text>\n'
            '<text x="40" y="66" font-family="sans-serif" font-size="14" fill="#334155">'
            f'{count:,} linear XY segments in millimeters'
            f'{f" · {deposited:,} extrusion segments visible" if deposited else ""}</text>\n'
            '<rect x="37" y="79" width="926" height="509" rx="8" fill="white" stroke="#cbd5e1"/>\n'
        )
        ordered = cache.execute(
            "SELECT layer, z, category, x0, y0, x1, y1 FROM moves ORDER BY layer, z, category, rowid"
        )
        for index, ((layer, height), moves) in enumerate(groupby(ordered, key=lambda row: row[:2]), start=1):
            layer_id = f"layer-{index}"
            label = (f"Z = {height:.6f}".rstrip("0").rstrip(".") + " mm" if layer == "plane"
                     else {"transition": "Changing Z", "unknown": "Unknown Z"}[layer])
            output.write(f'<g id="{layer_id}" inkscape:groupmode="layer" inkscape:label="{label}">\n'
                         f'<title>{label}</title>\n')
            for category, members in groupby(moves, key=lambda row: row[2]):
                hidden = ' style="display:none"' if deposited and category != "Extrusion" else ""
                subgroup_id = category.lower().replace(" ", "-")
                stroke = "#0f766e" if category == "Extrusion" or not deposited else "#64748b"
                output.write(f'<g id="{layer_id}-{subgroup_id}" inkscape:groupmode="layer" '
                             f'inkscape:label="{category}"{hidden}><title>{category}</title>\n'
                             f'<path fill="none" stroke="{stroke}" stroke-width="0.7" stroke-linecap="round" d="')
                for _, _, _, x0, y0, x1, y1 in members:
                    output.write(f"M{(x0-xmin)*scale+50:.4f},{(ymax-y0)*scale+90:.4f}"
                                 f"L{(x1-xmin)*scale+50:.4f},{(ymax-y1)*scale+90:.4f} ")
                output.write('"/>\n</g>\n')
            output.write("</g>\n")
        output.write("</svg>\n")


def _table(headers: tuple[str, ...], rows: Iterable[tuple]) -> str:
    head = "".join(f"<th scope='col'>{escape(label)}</th>" for label in headers)
    body = "".join("<tr>" + "".join(
        f"<td>{escape(str(value)) if value is not None else '–'}</td>" for value in row
    ) + "</tr>" for row in rows)
    return f"<div class='table'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def html_report(source: str, size: int, digest: str, result: dict, protocols: list[dict],
                output: TextIO, gcode: list[dict] | None = None) -> None:
    """Write a script-free summary containing metadata and evidence only."""
    output.write("""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>USB capture report</title>
<style>
:root{color-scheme:light;font:16px/1.5 system-ui,sans-serif;background:#f1f5f9;color:#0f172a}
body{max-width:76rem;margin:auto;padding:2rem}header,section{background:white;border:1px solid #dbe3ee;border-radius:.75rem;padding:1.25rem 1.5rem;margin-bottom:1rem}
h1,h2,h3{line-height:1.2;color:#172554}h1{font-size:2rem;margin:.25rem 0}h2{font-size:1.25rem;margin-top:0}
code{overflow-wrap:anywhere}dt{font-weight:bold}dd{margin:0 0 .45rem}.table{overflow:auto}
table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:.45rem .7rem;border-bottom:1px solid #e2e8f0}th{background:#e2e8f0}details{margin:.65rem 0}summary{cursor:pointer}
</style><main><header><h1>USB capture report</h1>""")
    output.write(f"<p><code>{escape(source)}</code></p><dl><dt>File size</dt><dd>{size:,} bytes</dd>"
                 f"<dt>SHA-256</dt><dd><code>{escape(digest)}</code></dd></dl>"
                 f"<p>{result['usb_frames']:,} USB frames · {result['logical_transfers']:,} logical transfers · "
                 f"{result['captured_payload_bytes']:,} captured payload bytes</p></header>")
    output.write("<section><h2>Devices</h2>")
    show_catalog = any("usb_ids" in item for row in result["devices"] for item in row["device_descriptor_observations"])
    show_observed = any(row["observed_strings"] for row in result["devices"])
    observed_column = ("Captured names",) if show_observed else ()
    catalog_column = ("USB ID catalog",) if show_catalog else ()
    device_rows = []
    for row in result["devices"]:
        observations = row["device_descriptor_observations"]
        ids = ", ".join(f"{item['vid']:04x}:{item['pid']:04x}" for item in observations
                        if "vid" in item and "pid" in item)
        location = (row["section"], row["interface"], row["bus"], row["device"], row.get(DEVICE_START),
                    ids or None, row["identity_status"])
        if show_observed:
            names = "; ".join(f"{item['value']} (frame {item['frame']})" for item in row["observed_strings"])
            location += (names or None,)
        if show_catalog:
            names = "; ".join(" / ".join(value for value in (entry["vendor"], entry["product"]) if value)
                              for item in observations if (entry := item.get("usb_ids")))
            location += (names or None,)
        device_rows.append((*location, row["frames"], row["logical_transfers"], row["transfer_errors"]))
    output.write(_table(("Section", "Interface", "Bus", "Address", "Start frame", "VID:PID", "Identity",
                         *observed_column, *catalog_column, "Frames", "Transfers", "Errors"), device_rows))
    output.write("</section><section><h2>Endpoint streams</h2>")
    output.write(_table(("Bus", "Device", "Start frame", "Endpoint", "Direction", "Type", "Frames", "Transfers",
                         "Bytes", "Errors", "Truncated frames", "Unresolved bytes", "Reported omitted bytes"), (
        (row["bus"], row["device"], row.get(DEVICE_START),
         f"0x{row['endpoint']:02x}" if row["endpoint"] is not None else None,
         row["direction"], row["transfer_type"], row["frames"], row["logical_transfers"],
         row["captured_payload_bytes"], row["transfer_errors"], row["truncated_frames"],
         row["unresolved_frame_bytes"], row["reported_omitted_payload_bytes"])
        for row in result["endpoints"]
    )))
    output.write("</section><section><h2>Protocol candidates</h2>")
    for row in protocols:
        endpoint = f"0x{row['endpoint']:02x}" if row["endpoint"] is not None else "unknown endpoint"
        label = f"{endpoint} {row['direction'] or '?'} {row['transfer_type']} on bus {row['bus']}, device {row['device']}"
        if DEVICE_START in row:
            label += f", start frame {row[DEVICE_START]}"
        output.write(f"<details open><summary>{escape(label)}</summary><ul>")
        for item in row["candidates"]:
            description = f"{item['confidence']}: {item['protocol']} (decoder {item['decoder']})"
            output.write(f"<li><strong>{escape(description)}</strong><ul>")
            for evidence in item["evidence"] + item["contradictions"]:
                output.write(f"<li>{escape(evidence)}</li>")
            output.write("</ul></li>")
        output.write("</ul></details>")
    output.write("</section>")
    if gcode is not None:
        output.write("<section><h2>G-code stream statistics</h2>")
        output.write(_table(("Bus", "Device", "Start frame", "Endpoint", "Direction", "Parsed blocks", "Motion blocks",
                             "XY segments", "Capture gaps", "Unterminated bytes"), (
            (row["bus"], row["device"], row.get(DEVICE_START), row["endpoint"], row["direction"], row.get("parsed_blocks", 0),
             row.get("motion_blocks", 0), row.get("xy_segments", 0), row.get("capture_gaps", 0),
             row["unterminated_bytes"])
            for row in gcode
        )))
        output.write("</section>")
    output.write("<section><h2>Interpretation limits</h2><p>Protocol candidates may reflect descriptors or sampled "
                 "traffic. Unmatched frames remain visible in the capture. A Windows IRP with data on two "
                 "directions contributes to both endpoint streams and counts once for the device.</p></section>"
                 "</main></html>\n")


def storage_lines(row: dict, decoder: str) -> Iterator[str]:
    """Format a storage transaction or diagnostic for terminal and file output."""
    if row["type"] == "diagnostic":
        if row["issue"] == "uas_advertised_bot_active":
            alternates = ", ".join(map(str, row["uas_alternates"]))
            yield (f"bus={row['bus']} device={row['device']} interface={row['interface_number']}: "
                   f"BOT alternate {row['active_alternate']} was active; UAS advertised on alternate "
                   f"{alternates} (descriptor frame {row['descriptor_frame']}).")
        else:
            yield f"frame={row['frame']} endpoint=0x{row['endpoint']:02x} {row['issue']}"
        return
    location = f"frame={row['command_frame']} bus={row['bus']} device={row['device']}"
    if decoder == "bot":
        command = row["scsi"]
        address = f" LBA={command['lba']} blocks={command['blocks']}" if "lba" in command else ""
        yield (f"{location} LUN={row['lun']} {command['name']}{address} "
               f"status={row['command_status'] or row['outcome']} CSW={row['status_frame']} "
               f"bytes={row['data']['captured_bytes']}/{row['declared_data_bytes']}")
        if row["data"]["reported_omitted_bytes"]:
            yield f"  capture omitted {row['data']['reported_omitted_bytes']} reported data bytes"
    else:
        command = row["scsi"] or row["task_management"]
        status = row["status"] or {}
        yield (f"{location} tag={row['tag']} {command['name']} "
               f"status={status.get('name', row['outcome'])} status_frame={status.get('frame')}")
        for direction, data in row["data"].items():
            yield f"  {direction} bytes={data['captured_bytes']} frames={data['frame_count']}"
    if "response" in row:
        yield f"  response {json.dumps(row['response'])}"
    if row["issues"]:
        yield f"  issues {', '.join(row['issues'])}"
