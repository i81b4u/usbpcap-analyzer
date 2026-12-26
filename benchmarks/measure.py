#!/usr/bin/env python3
"""Measure local capture workflows on Linux. Emit one JSON record per run."""

import argparse
import json
import os
from pathlib import Path
import shutil
import shlex
import stat
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
SAMPLE_SECONDS = 0.05


def process_tree(pid):
    """Yield the command and its descendants while they are still alive."""
    pending = [pid]
    while pending:
        current = pending.pop()
        proc = Path("/proc") / str(current)
        try:
            children = (proc / "task" / str(current) / "children").read_text().split()
        except FileNotFoundError:
            continue
        pending.extend(map(int, children))
        yield proc


def sample_rss(proc):
    try:
        for line in (proc / "status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except FileNotFoundError:
        pass
    return 0


def record_file(path, files):
    try:
        info = path.stat()
    except FileNotFoundError:
        return
    if stat.S_ISREG(info.st_mode):
        files[info.st_dev, info.st_ino] = info.st_blocks * 512


def sample_storage(data, scratch, procs):
    workspace_files = {}
    scratch_files = {}
    for base, _, names in os.walk(data):
        directory = Path(base)
        for name in names:
            record_file(directory / name, scratch_files if directory.is_relative_to(scratch) else workspace_files)
    for proc in procs:
        try:
            descriptors = list((proc / "fd").iterdir())
        except FileNotFoundError:
            continue
        for fd in descriptors:
            try:
                target = fd.readlink()
            except FileNotFoundError:
                continue
            # tempfile and SQLite may keep scratch files open after unlinking.
            if target.is_relative_to(scratch):
                record_file(fd, scratch_files)
    return sum((workspace_files | scratch_files).values()), sum(scratch_files.values())


def measure(capture, operation, run, work, tshark):
    with tempfile.TemporaryDirectory(prefix="usbpcap-benchmark-", dir=work) as directory:
        root = Path(directory)
        data = root / "data"
        scratch = data / "scratch"
        scratch.mkdir(parents=True)
        output = data / "extracted"
        launch_log = root / "tshark.log"
        errors = root / "stderr.txt"
        result = root / "result.json"
        launcher = root / "tshark"
        launcher.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$$\" >> " + shlex.quote(str(launch_log)) + "\n"
            "exec " + shlex.quote(tshark) + ' "$@"\n',
            encoding="utf-8",
        )
        launcher.chmod(0o700)
        env = {
            **os.environ,
            "PYTHONPATH": str(ROOT / "src"),
            "TMPDIR": str(scratch),
            "SQLITE_TMPDIR": str(scratch),
        }
        subcommand = "scan" if operation == "scan" else "walk"
        command = [sys.executable, "-m", "usbpcap_analyzer", subcommand, str(capture),
                   "--tshark", str(launcher), "--format", "json"]
        if subcommand == "walk":
            command += ["--min-confidence", "possible"]
        if operation == "extract":
            command += ["--extract", str(output), "--human"]

        peak_rss = peak_workspace = peak_scratch = 0
        reader_seconds = 0.0
        with result.open("wb") as stdout, errors.open("wb") as stderr:
            start = previous = time.monotonic()
            reader_running = False
            with subprocess.Popen(command, stdout=stdout, stderr=stderr, env=env) as process:
                try:
                    while process.poll() is None:
                        now = time.monotonic()
                        if reader_running:
                            reader_seconds += now - previous
                        previous = now
                        procs = list(process_tree(process.pid))
                        reader_running = len(procs) > 1
                        peak_rss = max(peak_rss, sum(map(sample_rss, procs)))
                        workspace, scratch_size = sample_storage(data, scratch, procs)
                        peak_workspace = max(peak_workspace, workspace)
                        peak_scratch = max(peak_scratch, scratch_size)
                        time.sleep(SAMPLE_SECONDS)
                except BaseException:
                    process.terminate()
                    raise
            seconds = time.monotonic() - start
        if process.returncode:
            raise RuntimeError(f"{operation} failed for {capture}: {errors.read_text(errors='replace')}")
        if not peak_rss:
            raise RuntimeError("The benchmark could not sample process RSS from /proc.")

        final_workspace, _ = sample_storage(data, scratch, ())
        payload = json.loads(result.read_text())
        groups = {tuple(item["artifacts"]): item["decoder"] for item in payload.get("endpoints", [])
                  if item.get("decision") == "extracted"}
        return {
            "capture": capture.name, "capture_bytes": capture.stat().st_size, "operation": operation, "run": run,
            "seconds": seconds, "reader_seconds": reader_seconds, "peak_rss_bytes": peak_rss,
            "peak_workspace_bytes": max(peak_workspace, final_workspace), "peak_scratch_bytes": peak_scratch,
            "final_workspace_bytes": final_workspace, "capture_reads": len(launch_log.read_text().splitlines()),
            "usb_frames": payload.get("usb_frames") if operation == "scan" else None,
            "decoder_groups": sorted(groups.values()),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", type=Path, nargs="+")
    parser.add_argument("--operation", choices=("scan", "preview", "extract"), help="measure just one workflow")
    parser.add_argument("--runs", type=int, default=3, help="timed runs after one warm-up per workflow")
    parser.add_argument("--work-dir", type=Path, default=Path.cwd(), help="parent of temporary benchmark directories")
    args = parser.parse_args()
    tshark = shutil.which("tshark")
    if not tshark or not sys.platform.startswith("linux") or not Path("/proc/self/status").is_file():
        parser.error("Linux with /proc and TShark is required")
    if args.runs < 1:
        parser.error("--runs must be at least one")

    operations = (args.operation,) if args.operation else ("scan", "preview", "extract")
    for capture in args.captures:
        for operation in operations:
            for run in range(args.runs + 1):
                record = measure(capture.resolve(strict=True), operation, run, args.work_dir.resolve(), tshark)
                if run:
                    print(json.dumps(record), flush=True)


if __name__ == "__main__":
    main()
