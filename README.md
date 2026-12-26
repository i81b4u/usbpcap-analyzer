# USB PCAP Analyzer

`usbpcap-analyzer` is an offline command-line tool for exploring USB traffic
in saved PCAP and PCAPNG files. It uses a locally installed TShark to read
Linux usbmon and Windows USBPcap captures. It inventories devices and
endpoints, correlates USB requests with their completions, and preserves
capture frame references so you can trace the results back to the source.
Captures are processed locally and left intact.

Use it to inspect a device you are troubleshooting, explore a capture that
starts after enumeration, or export data for analysis. The current decoders
cover raw data, common HID keyboard and mouse reports, descriptor-driven HID
input, generic serial or line-oriented bulk data, G-code, USB Mass Storage
Bulk-Only Transport (BOT), and USB Attached SCSI (UAS). Output includes JSON,
JSONL, mouse and G-code SVGs, and standalone HTML reports.

**Project status.** Early-stage `0.1.0` source project. The correctness and
reliability milestone and the architecture and performance milestone are
complete. The full regression suite includes optional capture checks.
Further protocol and device coverage is on the
[backlog](BACKLOG.md).

[Install](#installation) · [Try public captures](#try-it-with-public-captures) ·
[Known limits and roadmap](#known-limits-and-roadmap) · [Run the tests](#tests)

## Known limits and roadmap

| Area | Current scope and planned work |
|---|---|
| Capture input | Reads saved, uncompressed PCAP and PCAPNG files. Live capture and a graphical interface are outside the current scope. |
| HID and keyboard layouts | Supports common boot-style keyboard and mouse reports and a subset of descriptor-defined Input reports. Text reconstruction uses a US layout. Broader HID layouts and more keyboard layouts remain planned. |
| Device and interface state | A captured address assignment can split reused addresses into separate lifetimes. With missing evidence, conflicting identities are reported as possible reuse. Tracking active configurations and alternate settings is partial. |
| UAS | Correlates commands and status by tag. The current backend lacks SuperSpeed stream IDs, so it leaves data unattributed when the capture provides insufficient linking evidence. |
| G-code | Draws linear XY moves in selectable Z layers. Arc geometry and additional motion semantics are still pending. |
| Other USB protocols | Raw inspection and protocol candidates are available for unknown streams. USB3 Vision images and X-Rite measurements, for example, require dedicated decoders beyond the current set. |

See the [backlog](BACKLOG.md) for Priority 3 work and the [design notes](notes.md)
for project requirements and the reference scenario.

## Installation

You need Python 3.10 or later, a separate installation of TShark (the Wireshark
command-line analyzer), and a readable, uncompressed PCAP or PCAPNG file.
The Python package has no runtime dependencies from PyPI. It runs the locally
installed TShark as a subprocess. Reading saved captures requires ordinary file
access. Live capture drivers and capture permissions are only needed when
recording new traffic. [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)

### Install TShark

- **Debian:** install the `tshark` package with `sudo apt install tshark`.
  [Debian package](https://packages.debian.org/stable/tshark)
- **macOS with Homebrew:** run `brew install wireshark`.
  [Homebrew formula](https://formulae.brew.sh/formula/wireshark)
- **Windows:** use the Wireshark installer and select its **TShark** component.
  [Wireshark installation guide](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html)

Run `tshark --version` to check that your shell can find it. The analyzer was
tested with TShark 5.0.1. If your shell cannot find it, add the installation
directory to `PATH` or pass the full executable path after the subcommand.

```sh
usbpcap-analyzer scan capture.pcapng --tshark /path/to/tshark
```

```powershell
usbpcap-analyzer scan capture.pcapng --tshark "C:\Program Files\Wireshark\tshark.exe"
```

### Install the analyzer

From the repository root, create a virtual environment and install the
package into it.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
usbpcap-analyzer --version
```

On Windows with PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
usbpcap-analyzer --version
```

From a source checkout, you can also run `PYTHONPATH=src python3 -m usbpcap_analyzer`
with the same arguments on Linux or macOS.

## Try it with public captures

Run the examples from the repository root. Create a local `samples/` directory
and save or unpack the files using the names shown below. The analyzer reads
the unpacked captures. The commands below use POSIX shell syntax. In
PowerShell, enter continued commands on a single line and unpack archives
with your preferred tool.

```sh
mkdir -p samples
```

| Local file | What it demonstrates | Source |
|---|---|---|
| `MFA.pcapng` | Linux usbmon capture with keyboard, mouse, and 3D-printer G-code traffic | Original `MFA.zip` from the 3D Printer challenge. [SANS Holiday Hack Challenge 2026](https://www.holidayhackchallenge.com/2026/) |
| `usb_memory_stick.pcap` | Enumerating a Linux USB flash drive and decoding BOT/SCSI transactions | [Wireshark Linux USB samples](https://wiki.wireshark.org/SampleCaptures#usb-with-linux-encapsulation-dlt-189) |
| `USBMSC-USBPcap.pcapng` | Decoding BOT/SCSI using a Windows USBPcap capture | Extract this member of `USBMSC-USBLL.7z`. [Wireshark USB Link Layer samples](https://wiki.wireshark.org/SampleCaptures#usb-link-layer) |
| `usb_u3v_sample.pcapng` | Inventory, protocol candidates, and raw USB3 Vision traffic | [Wireshark USBPcap samples](https://wiki.wireshark.org/SampleCaptures#usb-with-usbpcap-encapsulation) |
| `xrite-i1displaypro-i1profiler.pcap` | Device descriptors and raw interrupt traffic from a color sensor | Decompress `xrite-i1displaypro-i1profiler.pcap.gz`. [Wireshark USBPcap samples](https://wiki.wireshark.org/SampleCaptures#usb-with-usbpcap-encapsulation) |

### Explore and extract the 3D-printer capture

Place the original `MFA.zip` at `samples/MFA.zip` and extract it. The archive
contains `MFA.pcapng`. The analyzer recognizes the PCAP header inside the file.

```sh
unzip -n samples/MFA.zip -d samples
usbpcap-analyzer scan samples/MFA.pcapng
usbpcap-analyzer identify samples/MFA.pcapng --bus 2 --device 2
usbpcap-analyzer walk samples/MFA.pcapng --min-confidence possible
usbpcap-analyzer walk samples/MFA.pcapng --min-confidence possible \
    --extract walked-mfa --human
usbpcap-analyzer report samples/MFA.pcapng --gcode --output mfa-report.html
```

The scan shows 304,117 USB frames on bus 2, device 2, with no captured
VID/PID. Open `walked-mfa/manifest.json` for identification evidence and
artifact paths. The `human/` subdirectory holds mouse path and drag SVGs,
reconstructed G-code, and the layered toolpath SVG. In an SVG editor, toggle
the named Z layers to inspect individual print heights. Open
`mfa-report.html` in a browser to review the capture summary.

### Decode USB storage on Linux and Windows

Both storage samples use BOT. The Linux sample shows bulk traffic in both
directions on bus 1, device 8. The Windows sample uses bus 3, device 13.

```sh
usbpcap-analyzer devices samples/usb_memory_stick.pcap
usbpcap-analyzer decode samples/usb_memory_stick.pcap --bus 1 --device 8 \
    --type bot --format jsonl > linux-bot.jsonl
usbpcap-analyzer decode samples/USBMSC-USBPcap.pcapng --bus 3 --device 13 \
    --type bot --format jsonl > windows-bot.jsonl
```

Inspect the JSONL records for SCSI command names and the source frames for
commands, data, and status. See [USB Mass Storage and SCSI](#usb-mass-storage-and-scsi)
for endpoint overrides and UAS.

### Inspect an unfamiliar USB device

Use the USB3 Vision sample to list endpoints and save raw frame records from
one bulk IN endpoint. Use the color-sensor sample to inspect its captured
identity and export interrupt IN records.

```sh
usbpcap-analyzer endpoints samples/usb_u3v_sample.pcapng --bus 2 --device 19
usbpcap-analyzer identify samples/usb_u3v_sample.pcapng --bus 2 --device 19
usbpcap-analyzer decode samples/usb_u3v_sample.pcapng --bus 2 --device 19 \
    --endpoint 0x81 --format jsonl > camera-endpoint.jsonl

usbpcap-analyzer devices samples/xrite-i1displaypro-i1profiler.pcap --format json
usbpcap-analyzer decode samples/xrite-i1displaypro-i1profiler.pcap --bus 3 --device 3 \
    --endpoint 0x81 --format jsonl > color-sensor-endpoint.jsonl
```

Raw records keep payload bytes and frame numbers available for further
investigation. The inventory can have observed USB identity even when
payload interpretation is unavailable.

## Usage

```sh
usbpcap-analyzer scan capture.pcapng
usbpcap-analyzer devices capture.pcapng --format json
usbpcap-analyzer endpoints capture.pcapng --bus 2 --device 2
usbpcap-analyzer identify capture.pcapng --bus 2 --device 2 --format json
usbpcap-analyzer decoders
usbpcap-analyzer decode capture.pcapng --bus 2 --device 2 --endpoint 0x85 \
    --first-frame 200 --last-frame 400 --format jsonl
usbpcap-analyzer decode capture.pcapng --bus 2 --device 2 --endpoint 0x85 \
    --format raw > endpoint-85.bin
```

`scan`, `devices`, and `report` display captured VID/PID pairs and any
manufacturer and product strings observed during enumeration.
Use `--lookup-usb-ids` to add names from the system catalog or
`--usb-ids /path/to/usb.ids` to look them up in a specific local copy.
Catalog names are attached to the observed VID/PID pairs. Interface descriptors
and traffic patterns provide separate evidence for the device's function.
[The USB ID Repository](https://usb-ids.gowdy.us/)

Inventory JSON includes frame and logical transfer counts, frame and transfer
payload byte totals, a transfer length histogram, observed frame timing,
byte frequencies, entropy, printable ASCII ratio, errors, truncation,
and correlation outcomes. Device descriptor observations carry their source
frame and report numeric VID/PID when available. Diagnostics go to stderr.

Use text, hex, JSON, or JSONL to retain frame boundaries. JSON and JSONL include
transfer identifiers, endpoints, timestamps, status, setup bytes, and payloads.
If a boundary cannot be established, the record includes the unresolved bytes
and a reason. The raw binary format concatenates the identified payloads of
selected frames in capture order. It requires an endpoint and stops with an
error if the selection crosses streams. Add section, interface, bus, and device
filters as needed. Retain the capture or a JSONL export for provenance. A
streaming export can contain partial results if reading fails. Raw inspection
can expose sensitive data present in the selected frames.

## Automatic extraction with `walk`

Run `walk` without `--extract` to preview the choices. By default, it selects
probable or confirmed matches. In the [MFA example](#explore-and-extract-the-3d-printer-capture),
the mouse is a possible match, so `--min-confidence possible` includes it.

With `--human`, the extraction directory has this layout.

| Location | Contents |
|---|---|
| `manifest.json` | Endpoint identities, candidates, confidence, evidence, and relative artifact paths |
| `*.jsonl` | Decoded records with source frame references |
| `human/` | Mouse path and left-button drag SVGs, layered G-code toolpath SVGs, reconstructed `.gcode` files, and serial, BOT, and UAS text timelines, where available |

Use `--format json` to print the preview or final manifest to stdout.
Tied candidates are left for manual decoder selection. BOT and UAS endpoints
are grouped per device so the decoders can correlate commands and responses.
After identification, up to four selected decoder groups share each extraction
read. Larger selections are processed in batches to bound simultaneous decoder
state and open output files.

Keyboard extraction requires an explicit opt-in. The following example writes
a keystroke transcript under `human/` when the selected stream matches a
supported keyboard layout. Omit `--spaced` for compact keystrokes.

```sh
usbpcap-analyzer walk samples/MFA.pcapng --min-confidence possible \
    --extract walked-mfa-with-keyboard --human \
    --include-keyboard-events --keyboard-layout us --spaced
```

If the extraction directory exists, an interactive run asks before replacing
**the entire directory and all its contents**. The default keeps it. Use
`--overwrite` for scripted replacement. The analyzer generates the new
exports before replacing the directory, so a decoding failure leaves the
previous extraction intact. If the source capture changes during identification
or extraction, `walk` aborts before publishing the new output.

## Identify and decode

`identify` lists candidates for each stream. It associates endpoint and
interface descriptors from observed configuration replies and reports available
HID application usages and report IDs. When no matching interface descriptor
is present, it checks up to 256 data payloads per stream for compatible
keyboard, mouse, or line-oriented bulk traffic. Results include evidence,
confidence, and limitations. A boot-capable interface descriptor leaves the
active report format uncertain. The analyzer also checks whether observed
keyboard reports match the boot layout. For a keyboard with a leading report
ID, try the suggested `--report-id` value when selecting the keyboard decoder.

Terminal output highlights endpoint addresses, transfer types, confidence
levels, protocol names, and decoder names. Redirected output defaults to plain
text. Use `--color never` or set `NO_COLOR=1` to disable terminal highlighting,
or use `--color always` to keep it through an ANSI-aware pager. JSON is plain
regardless of the color setting.

```sh
usbpcap-analyzer decode capture.pcapng --type hid --endpoint 0x85 --report-id 3 --format jsonl
usbpcap-analyzer decode capture.pcapng --type serial --endpoint 0x02 --format jsonl
```

- **HID** preserves generic report boundaries and payloads. Supply
  `--report-id` for a known report prefix. When a matching Input report
  descriptor and endpoint mapping have already been observed, the decoder
  uses the descriptor to extract bit-packed fields, report IDs, usage pages,
  array selections, and signed or relative values. Use
  `--hid-descriptor report-descriptor.bin --endpoint 0x81` to supply a binary
  descriptor when enumeration is missing. Descriptor-driven keyboard fields
  require `--include-keyboard-events`. Unsupported layouts and conflicting
  descriptors are flagged. The current parser supports Input reports of one
  report per transfer, with data fields up to 32 bits.
- **Serial** keeps bulk IN and OUT traffic in separately identified streams.
  Structured output includes original frame references, timestamps, ASCII,
  hex, and line-feed counts. To export binary, select a single endpoint and
  use `--format raw`.

Keyboard, mouse, generic HID, and structured serial output use correlated
transfers. Paired transfers are emitted when their completions are seen. If
completions arrive in reverse order, bulk OUT payloads in structured serial
output can appear in a different order than their submission frames. Use the
raw decoder to inspect every event in original frame order.
The decoder choice is explicit. `decode` defaults to raw frame inspection.

### Extract mouse events

Run `identify` to find a candidate mouse endpoint and its bus and device.
The [MFA capture](#explore-and-extract-the-3d-printer-capture) has a mouse
candidate on endpoint `0x85`.

```sh
usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x85 \
    --type mouse --format csv > mouse-events.csv

usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x85 \
    --type mouse --plot > mouse-path.svg

usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x85 \
    --type mouse --plot --left-button-only > mouse-drag.svg
```

The CSV includes original frame numbers, timestamps, `dx` and `dy`, button
states and transitions, wheel movement where present, and accumulated
`relative_x` and `relative_y` coordinates. The mouse decoder supports
three-byte boot-compatible reports and common four- or five-byte extensions.
Coordinates start at zero and represent relative device movement. Screen
position also depends on the starting pointer location, acceleration, and
display geometry.

The drag plot shows movement reported while the left button was held. It
preserves the spacing between strokes by including intervening movement in
the coordinate calculation.

### Extract keyboard events

The [MFA capture](#explore-and-extract-the-3d-printer-capture) has a keyboard
candidate on interrupt IN endpoint `0x81`. For another capture, use
`identify` to locate the endpoint and check for a suggested report ID.
Keyboard event and text exports require explicit opt-in.

```sh
# Inspect report status with key usages and transitions redacted.
usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x81 \
    --type keyboard --format jsonl

# Export USB HID usage codes, modifiers, and press/release transitions.
usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x81 \
    --type keyboard --include-keyboard-events --format jsonl > keyboard-events.jsonl

# Add inferred labels using a US keyboard layout.
usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x81 \
    --type keyboard --include-keyboard-events --keyboard-layout us \
    --format jsonl > keyboard-us-events.jsonl

# Print the inferred text. Append > typed.txt to save it to a file.
usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x81 \
    --type keyboard --include-keyboard-events --keyboard-layout us --format typed

# Show individual keypresses with visible editing keys. Omit --spaced for compact output.
usbpcap-analyzer decode samples/MFA.pcapng --bus 2 --device 2 --endpoint 0x81 \
    --type keyboard --include-keyboard-events --keyboard-layout us \
    --format keystrokes --spaced
```

The keyboard decoder supports standard eight-byte boot-style input reports.
In JSONL, the first valid report establishes a baseline. Later reports can contain
`pressed_usages` and `released_usages` with the source frame and timestamp.
JSONL layout labels are inferred and omit host state such as Caps Lock. The
plain-text format assumes a US layout and starts with Caps Lock off. It
applies observed Shift, Caps Lock, Backspace, Enter, and Tab. Cursor movement,
shortcuts, paste, and host-generated key repeats are outside this reconstruction.
Both text formats include keys already down in the first report, since a
capture may begin during a keypress. The keystroke format keeps editing keys
as tokens such as `[BACKSPACE]`, `[TAB]`, and `[ENTER]`, with a new line after
`[ENTER]`. Use `--spaced` to separate tokens visually. A recorded space is
shown as `[SPACE]` in either keystroke display.
For a known leading report ID, add `--report-id` with its value to either decoder.

## USB Mass Storage and SCSI

```sh
usbpcap-analyzer identify samples/usb_memory_stick.pcap
usbpcap-analyzer decode samples/usb_memory_stick.pcap --type bot --bus 1 --device 8
usbpcap-analyzer decode samples/usb_memory_stick.pcap --type bot \
    --bus 1 --device 8 --bulk-out 0x02 --bulk-in 0x81 \
    --format jsonl > storage-transactions.jsonl
```

The BOT decoder links the command wrapper (CBW), data stage, and status
wrapper (CSW). It uses the command tag and both bulk endpoints. When enumeration
is missing, supply `--bulk-out` and `--bulk-in` to select a known endpoint pair.
With no supplied pair, the decoder tries the interface descriptors and then
observed tag matches. Incomplete and ambiguous transactions remain visible.

Output includes the SCSI command, logical unit, available LBA and block
counts, status, residue, and source frames. The JSON formats include bounded
data-frame references and summaries of standard INQUIRY, READ CAPACITY, and
REQUEST SENSE responses. Data stages with more than 64 captured frames retain
their first 64 references, final frame, and total count. This decoder handles
Bulk-Only Transport; payload contents remain available through raw frame
inspection. The sample is available from the
[Wireshark USB capture collection](https://wiki.wireshark.org/SampleCaptures#usb-with-linux-encapsulation-dlt-189).

Linux usbmon may report a completed transfer length while omitting its
DMA-buffer contents. For these frames, the analyzer records the reported
omitted bytes separately from captured bytes. BOT output flags the capture
omission and preserves the data-stage frame reference.
[Linux usbmon documentation](https://docs.kernel.org/usb/usbmon.html)

### USB Attached SCSI

```sh
usbpcap-analyzer identify samples/uas.pcapng
usbpcap-analyzer decode samples/uas.pcapng --type uas --format jsonl > uas-transactions.jsonl

# If descriptors are unavailable, specify the four endpoint addresses.
# Order is Command OUT, Status IN, Data IN, Data OUT.
usbpcap-analyzer decode samples/uas.pcapng --type uas --bus 6 --device 2 \
    --uas-pipes 0x02 0x81 0x83 0x04
```

Pipe Usage descriptors provide endpoint roles. Supply `--uas-interface` to
select a USB interface when a capture contains more than one UAS interface.
The decoder tracks concurrent commands by their tags and keeps command, Ready,
data, and status frame references. It summarizes common SCSI commands,
responses, and sense data. It also reports task management requests and their
responses. The optional local capture `samples/localcapture3.pcapng` verified
31,556 command-to-status pairs against TShark, with up to 24 commands in flight.

Ready IUs associate data with commands on captures that show those IUs. For
Data IN, the decoder follows the recorded URB submission and completion.
The current usbmon and USBPcap backend does not expose SuperSpeed stream IDs.
Command and status IUs still carry tags. Data without a matching Ready/URB or
stream ID is shown as unattributed.
[USB Attached SCSI transport specification](https://www.t10.org/ftp/t10/document.08/08-221r0.pdf)

## G-code, plots, and HTML reports

```sh
usbpcap-analyzer decode samples/MFA.pcapng --type gcode --endpoint 0x02 --format jsonl
usbpcap-analyzer decode samples/MFA.pcapng --type gcode --endpoint 0x02 --format gcode > blocks.gcode
usbpcap-analyzer decode samples/MFA.pcapng --type gcode --endpoint 0x02 --plot > toolpath.svg
usbpcap-analyzer report samples/MFA.pcapng --gcode --output report.html
```

The G-code decoder reads bulk OUT submissions and bulk IN completions in
capture order. Each direction has its own line buffer. It reconstructs
LF-terminated lines across frame boundaries, recognizes numeric command and
parameter words, and reports parsed blocks, motion blocks, incomplete lines,
and capture gaps. Structured output includes the first and completing frame of
each line. The G-code text format exports recognized complete blocks for
inspection. The analyzer never executes extracted commands or sends them to a device.

The toolpath plot approximates linear XY moves. It assumes millimeters and
absolute positioning until a unit or distance-mode command is observed. Axes
start unknown. Arcs are counted without drawing their curves, and unsupported
coordinate changes break the path. The G-code SVG preserves all linear
segments and groups constant-height moves by Z in named SVG layers. Open the
Layers and Objects panel in Inkscape, or the object tree in another SVG editor,
to isolate a height. Extrusion and travel are separate sublayers. Travel and
uncertain extrusion start hidden when extrusion was observed. Moves with
unknown or changing Z have separate groups. Mouse SVGs sample large movement
traces and report both the displayed and original segment counts.

The standalone HTML report includes the capture's SHA-256, inventory, transfer
statistics, and protocol evidence. Add `--gcode` to include G-code stream
statistics. Reporting processes the capture through TShark once and writes a
file. If the destination already exists, an interactive terminal prompts
before replacing it. The default answer keeps the existing file. For scripted
replacement, add `--overwrite`. The report contains metadata and summaries.

## Architecture and limits

- The CLI handles arguments, terminal output, and overwrite prompts. The
  `walk` and `report` modules handle analysis and publication. Explicit
  decoding and automatic extraction share the same record decoders.
  [Module layout](notes.md#11-project-structure)
- TShark opens the original capture offline with name resolution disabled.
  The backend streams EK records with raw frame bytes and consumes the fields
  the installed dissector emits. It uses no version-specific list of required
  field arguments. The regression suite was verified with TShark 5.0.1.
- The backend uses the capture pseudoheader to locate data in Linux usbmon
  (48-byte and 64-byte headers) and Windows USBPcap records. This preserves
  bytes consumed by higher-level dissectors. Control setup bytes are recorded
  separately from data. Isochronous records preserve the captured buffer,
  which can include gaps. Records with invalid payload boundaries and other
  USB encapsulations expose unresolved frame bytes for inspection.
- Inventory groups observations by capture section, interface, bus, and address.
  At address 0, each observed control exchange has its own scope because
  different peripherals can use that address during enumeration. A capture can
  contain multiple exchanges for the same peripheral.
- A successful, paired `SET_ADDRESS` request at address 0 starts a new lifetime
  for the assigned address. Structured output includes `device_start_frame`
  when the scope is known. It is the first captured frame of a default-address
  control exchange and the successful completion frame for an assigned lifetime.
  Use `--device-start-frame N` to select one scope. Automatic extraction keeps
  each scope in separate artifacts.
- When the capture omits the assignment, traffic at the assigned address stays
  grouped and conflicting VID/PID observations flag possible address reuse.
  Missing address identifiers appear as null in JSON. Captured manufacturer and
  product strings retain their descriptor frame references.
- The correlator keys outstanding requests by source, device, transfer type,
  endpoint, and URB or IRP ID. It pairs submissions and completions, recognizes
  errors and legacy USBPcap data stages, and records missing or evicted events.
  Windows IRPs can use both directions of the same endpoint number. Such a pair
  counts once for the device and once in each participating endpoint stream.
  Each direction retains its captured data. A completion with no outstanding
  submission remains a separate observation.
  It keeps up to 8,192 outstanding requests by default, with a 64 MiB cap on
  their retained capture bytes. Change the request count using `--pending-limit`.
  Streams and their counters are retained in memory, and TShark may retain
  its own dissector state.
- Inventory counts a paired request once. Identical event payloads count once.
  A captured prefix marked as truncated can be replaced by a longer copy.
  Conflicting payloads are flagged and use the direction-appropriate event where
  available. Inspect original frames to see both observations. Control counts
  may be assigned to the direction of the setup even when a related frame has
  a different endpoint direction. Length statistics include zero-length
  transfers. Timing statistics describe adjacent observed frames. Repetition
  statistics use fingerprints of up to 256 captured nonempty payloads per stream.
- Input support is for uncompressed PCAP and PCAPNG files. Non-USB frames are
  ignored.

## Tests

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m unittest discover -s tests -p test_walk.py -v
PYTHONPATH=src python3 -m unittest discover -s tests -p test_fuzz.py -v
```

Set the sample variables for the captures you have. With all seven set, this
command runs the full regression suite with optional capture checks. All 80
tests passed at the end of Priority 2.

```sh
USBPCAP_ANALYZER_REFERENCE=samples/MFA.pcapng \
USBPCAP_ANALYZER_SAMPLE_DIR=samples \
USBPCAP_ANALYZER_BOT_SAMPLE=samples/usb_memory_stick.pcap \
USBPCAP_ANALYZER_WINDOWS_BOT_SAMPLE=samples/USBMSC-USBPcap.pcapng \
USBPCAP_ANALYZER_UAS_SAMPLE=samples/localcapture3.pcapng \
USBPCAP_ANALYZER_HID_SAMPLE=samples/localcapture4.pcapng \
USBPCAP_ANALYZER_LIFETIME_SAMPLE=samples/localcapture5.pcapng \
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The tests generate synthetic captures at runtime, including overlapping
transfers with reversed completion order, `walk` output layout, overwrite
confirmation, source capture changes, and rollback cases. The mutation suite
uses fixed fixtures and a repeatable seed to exercise usbmon and USBPcap
pseudoheaders, USB configurations, HID descriptors and reports, and UAS
command and status records. It also checks that TShark and the analyzer can
read subsequent records after truncated packets.

| Sample variable | Coverage |
|---|---|
| `USBPCAP_ANALYZER_REFERENCE` | Printer challenge inventory and protocol candidates with missing enumeration. [Reference observations](notes.md#13-reference-scenario-hhc-2026-printer-challenge) |
| `USBPCAP_ANALYZER_SAMPLE_DIR` | USB3 Vision and X-Rite i1Profiler inventory using `usb_u3v_sample.pcapng` and the decompressed `xrite-i1displaypro-i1profiler.pcap`. |
| `USBPCAP_ANALYZER_BOT_SAMPLE` | Linux BOT command and status frame numbers compared with TShark. |
| `USBPCAP_ANALYZER_WINDOWS_BOT_SAMPLE` | Windows BOT frame comparison using `USBMSC-USBPcap.pcapng` from the Wireshark `USBMSC-USBLL.7z` archive. |
| `USBPCAP_ANALYZER_UAS_SAMPLE` | UAS command-to-status pairs, tags, and SCSI status codes compared with TShark. |
| `USBPCAP_ANALYZER_HID_SAMPLE` | USB-C keyboard enumeration, report descriptor provenance, default redaction, and expected text from explicit decoding and opted-in `walk` extraction. |
| `USBPCAP_ANALYZER_LIFETIME_SAMPLE` | Five independent control exchanges at address 0. Synthetic fixtures cover assigned-address reuse and late completions. |

Git ignores raw `.pcap` and `.pcapng` files by default.
[Wireshark USBPcap sample captures](https://wiki.wireshark.org/SampleCaptures#usb-with-usbpcap-encapsulation)

## Performance benchmark

The [Linux benchmark and baseline](benchmarks/README.md) cover scan, walk
preview, and extraction, including TShark reads, memory, and temporary storage.

## License

`usbpcap-analyzer` is licensed under the [Apache License 2.0](LICENSE).
