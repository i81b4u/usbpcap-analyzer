"""Read-only reconstruction of line-oriented G-code from captured bytes."""

from collections import Counter
import re
from typing import Iterator

MAX_LINE = 8192
WORD = re.compile(r"([A-Z])\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+))", re.ASCII)
COMMENTS = re.compile(r"\([^()]*\)")
CHECKSUM = re.compile(r"\*\s*\d+\s*$")
MOTION = {"G0", "G1", "G2", "G3"}
MODES = {"G20", "G21", "G90", "G91"}


def parse_line(data: bytes) -> dict | None:
    """Parse numeric words from one complete ASCII block."""
    if any(byte not in (9, 13) and not 32 <= byte <= 126 for byte in data):
        return None
    text = data.decode("ascii").rstrip("\r")
    block = COMMENTS.sub("", text.split(";", 1)[0]).strip().upper()
    if not block or block == "%":
        return None
    block = CHECKSUM.sub("", block)
    words = []
    position = 0
    while position < len(block):
        if block[position].isspace():
            position += 1
            continue
        token = WORD.match(block, position)
        if not token:
            return None
        name, raw = token.groups()
        if len(raw) > 24:
            return None
        # The bounds also keep coordinate accumulation and SVG transforms finite.
        value = float(raw)
        if abs(value) > 1e9:
            return None
        words.append((name, value))
        position = token.end()
    commands = [f"{name}{value:g}" for name, value in words if name in "GMT"]
    parameters = {name: value for name, value in words if name not in "NGMT"}
    if not commands and not set(parameters).intersection("XYZEF"):
        return None
    return {"text": text, "commands": commands, "parameters": parameters}


class GCodeStream:
    """Reassemble complete lines and estimate a linear XY path."""

    def __init__(self) -> None:
        self.pending = bytearray()
        self.start_frame: int | None = None
        self.discard = False
        self.units: float | None = 1.0
        self.absolute: bool | None = True
        self.motion: str | None = None
        self.xyz: tuple[float | None, float | None, float | None] = (None, None, None)
        self.extrusion_mm: float | None = None
        self.extrusion_absolute: bool | None = None
        self.counts: Counter[str] = Counter()

    def gap(self) -> None:
        self.pending.clear()
        self.discard = True
        self.xyz = (None, None, None)
        self.motion = None
        self.units = self.absolute = None
        self.extrusion_mm = self.extrusion_absolute = None
        self.counts["capture_gaps"] += 1

    def feed(self, data: bytes, frame: int) -> Iterator[dict]:
        """Yield parsed blocks or diagnostics without joining across capture gaps."""
        start = 0
        while start < len(data):
            end = data.find(b"\n", start)
            stopped = end == -1
            if stopped:
                end = len(data)
            if not self.discard:
                if not self.pending:
                    self.start_frame = frame
                if len(self.pending) + end - start > MAX_LINE:
                    self.gap()
                    yield {"status": "line_too_long", "line_first_frame": self.start_frame}
                else:
                    self.pending.extend(data[start:end])
            if not stopped:
                if not self.discard:
                    row = self.line(bytes(self.pending))
                    if row is not None:
                        yield {**row, "line_first_frame": self.start_frame}
                self.pending.clear()
                self.discard = False
            start = end + 1

    def line(self, data: bytes) -> dict | None:
        self.counts["complete_lines"] += 1
        row = parse_line(data)
        if row is None:
            meaningful = bool(data.strip()) and not data.lstrip().startswith((b";", b"("))
            if meaningful:
                self.counts["unparsed_lines"] += 1
            return None
        self.counts["parsed_blocks"] += 1
        commands = row["commands"]
        parameters = row["parameters"]
        for code in commands:
            if code in MODES:
                if code in ("G20", "G21"):
                    self.units = 25.4 if code == "G20" else 1.0
                else:
                    self.absolute = code == "G90"
                    self.extrusion_absolute = None
            if code in ("M82", "M83"):
                self.extrusion_absolute = code == "M82"
            if code in MOTION:
                self.motion = code
        if commands == ["G92"] and set(parameters) == {"E"}:
            self.extrusion_mm = parameters["E"] * self.units if self.units is not None else None
        elif any(code.startswith("G") and code not in MODES | MOTION for code in commands):
            self.xyz = (None, None, None)
            self.motion = None
            if "G92" in commands and "E" in parameters:
                self.extrusion_mm = parameters["E"] * self.units if self.units is not None else None
            self.counts["unsupported_geometry_blocks"] += 1
        elif self.motion and (not commands or any(code in MOTION for code in commands)):
            axes = set(parameters).intersection("XYZE")
            if axes:
                self.counts["motion_blocks"] += 1
                row["motion"] = self.motion
            extrusion_delta = self.move_extruder(parameters.get("E"))
            if axes.intersection("XYZ") and self.units is not None and self.absolute is not None:
                origin = self.xyz
                target: list[float | None] = []
                for axis, old in zip("XYZ", origin):
                    if axis not in parameters:
                        target.append(old)
                    elif self.absolute:
                        target.append(parameters[axis] * self.units)
                    else:
                        target.append(old + parameters[axis] * self.units if old is not None else None)
                self.xyz = (target[0], target[1], target[2])
                previous_xy, current_xy = origin[:2], self.xyz[:2]
                if self.motion in ("G0", "G1") and None not in previous_xy + current_xy and current_xy != previous_xy:
                    row["xy_segment_mm"] = [*previous_xy, *current_xy]
                    row["z_start_mm"], row["z_end_mm"] = origin[2], target[2]
                    row["extrusion_delta_mm"] = extrusion_delta
                    self.counts["xy_segments"] += 1
                elif self.motion in ("G2", "G3"):
                    self.counts["unplotted_arcs"] += 1
        return {"status": "ok", **row}

    def move_extruder(self, word: float | None) -> float | None:
        if word is None:
            return 0.0
        absolute = self.extrusion_absolute if self.extrusion_absolute is not None else self.absolute
        if self.units is None or absolute is None:
            self.extrusion_mm = None
            return None
        millimeters = word * self.units
        previous = self.extrusion_mm
        if absolute:
            self.extrusion_mm = millimeters
            return millimeters - previous if previous is not None else None
        self.extrusion_mm = previous + millimeters if previous is not None else None
        return millimeters

    def statistics(self) -> dict:
        return {**self.counts, "unterminated_bytes": len(self.pending)}
