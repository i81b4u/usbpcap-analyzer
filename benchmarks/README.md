# USB capture performance baseline

## Reproduce the benchmark

Run from the repository root on Linux with Python, TShark, and the two local
captures available.

```sh
python3 benchmarks/measure.py samples/MFA.pcapng samples/localcapture3.pcapng \
    > /tmp/usbpcap-benchmark.jsonl
```

The script runs the workflows sequentially, with one warm-up and three timed
runs per workflow and capture. It emits one JSON record per timed run. Each
run uses a fresh temporary directory under the current directory. Use
`--work-dir` to choose another filesystem. The script cleans up the extraction
and scratch files when each run ends.

| Workflow | Arguments |
|---|---|
| Scan | `scan --format json` |
| Preview | `walk --min-confidence possible --format json` |
| Extract | `walk --min-confidence possible --format json --extract DIRECTORY --human` |

Keyboard-event extraction stays at its default opt-out. The extraction runs
use a new destination, so the measurements exclude any existing output that
would be kept temporarily during replacement.

## What the script measures

- **Elapsed time** covers the whole analyzer command, including TShark startup,
  parsing, decoding, and writing any artifacts. Throughput divides the original
  capture size or its USB frame count by elapsed time. It describes one complete
  workflow on one input, even when that workflow rereads the capture.
- **Peak RSS** is the highest sampled sum of resident memory for the analyzer
  and its descendants. It excludes the benchmark process itself. Shared pages
  can be counted in more than one process, and peaks between samples can be
  missed. The sampling interval is approximately 50 ms.
- **Capture reads** count TShark launches through a wrapper that logs the launch
  and then executes TShark. This counts processing passes, including reads
  served from the OS cache.
- **Peak work storage** counts allocated file blocks in the extraction
  workspace and scratch directory. The script also checks open files under
  the configured scratch directory through `/proc` so it can count temporary
  files that were unlinked while still open. Scratch is reported separately
  from staged or final artifacts. The runner's output logs are excluded, and
  short-lived files can fall between samples.
- **Reader time** estimates the portion of the run with a TShark child present.
  Analyzer processing and TShark overlap during this time, so it cannot
  distinguish file I/O, dissection, JSON transfer, or analyzer work.

## Baseline environment

Measured on 2026-12-26 using Python 3.14.10 and TShark 5.0.1 on Linux
7.4.0-6-cachyos (x86-64, AMD Ryzen 9 9900X). Captures and the benchmark
workspace were on the local Btrfs filesystem. These are warm-cache runs,
with no attempt to evict the OS file cache between repetitions.

## Baseline before shared extraction reads

`MFA.pcapng` contains 25.04 MiB and 304,117 USB frames.
`localcapture3.pcapng` contains 197.71 MiB and 195,459 USB frames.
Elapsed time and throughput use the median of three runs. Memory and storage
columns show the maximum sampled values across those runs.

| Capture | Workflow | Median s (range) | MiB/s | 1,000 USB frames/s | Reads | Peak RSS MiB |
|---|---|---:|---:|---:|---:|---:|
| MFA | Scan | 5.88 (5.83–5.88) | 4.26 | 51.69 | 1 | 196.57 |
| MFA | Preview | 5.88 (5.88–5.93) | 4.26 | 51.68 | 1 | 192.53 |
| MFA | Extract | 23.97 (23.93–24.12) | 1.04 | 12.69 | 4 | 199.82 |
| Local UAS | Scan | 9.36 (9.31–9.41) | 21.13 | 20.89 | 1 | 192.80 |
| Local UAS | Preview | 4.93 (4.93–4.98) | 40.10 | 39.65 | 1 | 189.27 |
| Local UAS | Extract | 10.02 (9.97–10.02) | 19.74 | 19.52 | 2 | 192.68 |

| Extraction | Decoder groups | Peak work MiB | Peak scratch MiB | Final workspace MiB |
|---|---|---:|---:|---:|
| MFA | G-code, mouse, serial | 87.75 | 5.56 | 82.32 |
| Local UAS | UAS | 43.98 | 0.00 | 43.98 |

Scan and preview had no sampled work or scratch allocation. The extraction
workspace mainly held the generated artifacts that were being staged for
publication. The MFA run used up to 5.56 MiB of separate scratch storage.

MFA extraction performed an identification read and three decoder reads.
Its median elapsed time was about 4.1 times the preview time, with a reader
active for approximately 23.22 of 23.97 seconds. The UAS capture performed an
identification read and one decoder read. Its extraction took about 2.0 times
the preview time, with a reader active for approximately 9.72 of 10.02 seconds.

## Shared extraction reads

The current implementation feeds up to four groups per extraction read.
Each group retains its own decoder and correlation state, and writes records
directly to the staged output. Larger selections use additional reads to
bound simultaneous decoder state and open files.

The follow-up used the same environment, extraction settings, warm-up, and
three measured runs. Use this command to repeat just the extraction
measurements.

```sh
python3 benchmarks/measure.py --operation extract \
    samples/MFA.pcapng samples/localcapture3.pcapng \
    > /tmp/usbpcap-shared-extraction.jsonl
```

| Capture | Median s (range) | MiB/s | Reads | Peak RSS MiB | Peak work MiB | Peak scratch MiB |
|---|---:|---:|---:|---:|---:|---:|
| MFA | 13.00 (12.99–13.09) | 1.93 | 2 | 190.42 | 87.28 | 5.56 |
| Local UAS | 10.01 (9.97–10.06) | 19.74 | 2 | 189.27 | 43.98 | 0.00 |

MFA used two fewer reads and took 46% less time. UAS already used one decoder
group, so its read count and elapsed time stayed within the baseline range.
Peak RSS and workspace use stayed within the baseline maxima for both captures.
The measurements cover these decoder mixes. Other captures can have several
groups holding pending transfers at the same time.

SHA-256 comparisons verified every artifact and manifest against separate-pass
output. All 18 files matched across MFA, the local UAS capture, the USB-C
keyboard capture with explicit opt-in, and the Windows BOT sample.

After separating the extraction and report workflows from the CLI, a single
timed MFA extraction check took 13.09 seconds and used two capture reads.
The four extraction comparisons and the MFA HTML report also matched their
pre-refactor outputs byte for byte.
