# Project: USB PCAP Analyzer

These notes record the design goals and reference scenario. See the [README](README.md)
for current commands and limitations and the [backlog](BACKLOG.md) for milestones
and upcoming work.

## Objective

Develop a modular, extensible, open-source command-line application for analyzing USB traffic contained in existing PCAP and PCAPNG files.

The application should automatically discover USB devices, enumerate their observed endpoints and interfaces, identify known protocols, decode supported data streams, and facilitate further investigation of unidentified traffic.

The intended use cases include digital forensics, USB protocol research, troubleshooting, reverse engineering and authorized CTF challenges.

The application must be capable of providing meaningful results even when the capture does not contain the original USB device enumeration phase.

The installed command is `usbpcap-analyzer`.

## 1. General requirements

- Use Python 3.
- Use tshark as the initial capture-processing backend.
- Support both PCAP and PCAPNG files.
- Support Linux usbmon and Windows USBPcap capture formats.
- Handle captures containing both USB and non-USB traffic.
- Process existing capture files locally and offline.
- Do not require root privileges.
- Minimize external Python dependencies.
- Support large captures without loading the entire capture into memory.
- Use a modular, maintainable and extensible architecture.
- Use Python type hints and appropriate docstrings.
- Provide meaningful error messages.
- Include configurable logging and debugging functionality.
- Never silently discard unidentified or unsupported USB payloads.
- Treat capture files and their contents as untrusted input.
- Do not execute anything extracted from a capture.
- Avoid unsolicited network connections or external data uploads.

The initial implementation should be CLI-based. However, the application logic must remain independent of the CLI so that a web interface, TUI or GUI can be added later.

## 2. Capture-processing engine

Implement a capture-processing abstraction that uses tshark to extract USB-related information.

Do not reimplement existing Wireshark functionality unless there is a good reason to do so.

Account for differences between capture formats and tshark versions. Discover available tshark fields dynamically where appropriate, rather than assuming every field exists in every version.

Collect relevant information, where available:

- Original frame number
- Absolute and relative timestamp
- Capture interface
- USB bus ID
- Device address
- Endpoint address
- Transfer direction
- Transfer type
- URB identifier
- URB event type
- URB status
- Payload length
- Actual captured payload
- Descriptor information
- Dissected protocol information

Correctly handle URB submissions, completions and errors.

Raw inspection follows capture frame order. Correlated decoders can emit
records in a different order because a pair becomes available on completion.
The ordering regressions exercise reversed completions and verify the source
frame references used by keyboard, serial, and G-code output.

Distinguish between:

- Captured frames or URB events
- Logical transfers
- Data-bearing transfers
- Actual captured payload bytes

Avoid double-counting or duplicating payloads when correlating related URB events.

Account for truncated captures, missing submissions or completions, and incomplete transfers.

Do not assume that `usb.capdata` always contains the payload. Wireshark dissectors may expose payloads through different fields.

## 3. USB device inventory

Automatically enumerate all observed USB devices.

For each device, obtain as much of the following information as possible:

- Capture interface or capture source
- USB bus ID
- Device address
- Vendor ID (VID)
- Product ID (PID)
- Manufacturer
- Product name
- Serial number
- USB specification version
- Device class, subclass and protocol
- Configuration descriptors
- Interface descriptors
- Endpoint descriptors
- HID report descriptors
- First and last occurrence
- Number of observed frames
- Number of logical transfers
- Amount of captured payload data
- Transfer errors

Support composite USB devices containing multiple interfaces and protocols.

Track separate control exchanges at address 0. A successful paired
`SET_ADDRESS` starts a new lifetime at the assigned address. If the assignment
is missing, keep observations grouped by address and flag conflicting VID/PID
pairs as possible reuse.

When identification information is unavailable, the application must still enumerate observed devices and endpoints using the available capture metadata.

Explicitly distinguish between:

- Observed information
- Derived information
- Inferred information
- Unavailable information

Do not invent missing VID/PID values or device descriptions.

## 4. Endpoint and stream analysis

For each observed USB endpoint, determine:

- Endpoint address
- Direction
- Transfer type
- Associated device and interface, where known
- Number of frames
- Number of logical transfers
- Number of data-bearing transfers
- Total captured payload bytes
- Minimum, maximum and average payload length
- Payload length distribution
- First and last occurrence
- Transfer interval statistics
- Transfer errors
- Byte frequency distribution
- Payload entropy
- Printable ASCII ratio
- Repeated data patterns

Recognize the four standard USB transfer types:

- Control
- Bulk
- Interrupt
- Isochronous

Keep traffic from different devices, endpoints and directions distinguishable.

Preserve packet boundaries, frame references and timestamps throughout the analysis.

## 5. Protocol identification

Implement two complementary protocol identification mechanisms.

### Descriptor-based identification

Use device, configuration, interface, endpoint and HID report descriptors whenever available.

Recognize known USB device classes and interface protocols.

Do not assume that a single device has only one function.

### Heuristic identification

When descriptor information is missing or incomplete, analyze observable characteristics such as:

- Transfer type
- Endpoint direction
- Payload lengths
- Transfer frequency
- Repeated patterns
- Printable character distribution
- Known protocol signatures
- Payload structure

For each identification result, provide:

- Candidate protocol
- Confidence category
- Supporting evidence
- Contradictory evidence, if available
- Suggested decoder

Use confidence categories such as:

- Confirmed
- Probable
- Possible
- Unknown

Avoid misleading numerical confidence percentages unless a meaningful calibration mechanism exists.

A particular payload length alone is insufficient to positively identify a protocol.

Allow users to explicitly select or override a decoder.

## 6. Decoder architecture

Create a common decoder interface or abstract base class.

Each decoder should be independently implementable and testable.

A decoder should be able to:

- Declare which protocols or data structures it supports.
- Determine whether a stream is potentially compatible.
- Explain the reasoning behind its identification.
- Accept normalized USB transfer records.
- Decode individual records.
- Maintain protocol-specific state when necessary.
- Export structured results.
- Report unsupported or malformed data.
- Preserve references to original capture frames.

Decoder implementations must not depend directly on CLI functionality.

Adding a new decoder should require minimal or no modification of the capture-processing engine.

## 7. Initial decoders

### Generic HID

Implement support for:

- HID report identification
- Report IDs
- HID usage pages and usages
- Standard boot-protocol reports
- Available report descriptor interpretation
- Raw and structured HID event output

Start with common standard report formats, and design the decoder so that more comprehensive descriptor-driven interpretation can be added later.

### HID keyboard

Implement structured analysis of standard keyboard reports and key-state transitions using synthetic or explicitly authorized test captures.

Include support for:

- HID usage codes
- Modifier keys
- Key press and release transitions
- Simultaneous key presses
- Repeated reports
- Malformed and incomplete reports
- Report IDs when applicable
- Configurable keyboard layout interpretation

Preserve timestamps and original frame references.

Clearly distinguish between observed key events and inferred interpretation. Do not claim that a particular keyboard layout was used unless sufficient evidence is available.

Handle potentially sensitive keyboard data appropriately. Do not enable unrestricted keyboard-content export by default.

### HID mouse

Implement support for:

- Relative X/Y movement
- Signed movement values
- Mouse button states
- Button press and release events
- Vertical and horizontal scrolling, where supported
- Standard boot mouse reports
- Common extended reports
- Report IDs where applicable

Provide output options for:

- Timestamped event records
- CSV
- JSON
- Reconstructed relative coordinates
- Static SVG or PNG movement plots

Consider animated visualization as a later enhancement.

Clearly document that reconstructed relative coordinates do not necessarily correspond to actual screen coordinates because the starting position, operating system pointer acceleration and display geometry may be unknown.

### Generic serial and CDC

Implement support for:

- USB CDC data interfaces
- Separate input and output streams
- Timestamped communication timelines
- ASCII and hexadecimal representations
- Raw binary stream export
- Identification of potentially line-oriented protocols

Design the serial decoder to accommodate additional USB-to-serial implementations later.

### G-code

Implement a basic G-code identification and parsing module.

Support:

- Recognition of likely G-code streams
- Parsing of common G-code commands and parameters
- Line reconstruction across transfer boundaries
- Movement command identification
- Basic statistics
- Export of reconstructed G-code
- Optional toolpath visualization

Never execute extracted G-code or transmit it to a physical device.

### Generic raw decoder

Every stream must remain accessible even when no protocol-specific decoder exists.

Support:

- Hexadecimal representation
- ASCII representation
- Raw binary export
- Frame-by-frame inspection
- Timestamped records
- Payload statistics

## 8. Extended decoder support

USB Mass Storage Bulk-Only Transport and USB Attached SCSI are supported with
shared SCSI command and response summaries. See the [storage documentation](README.md#usb-mass-storage-and-scsi).

Future candidates include:

- USB audio
- USB video
- USB printers
- USB smart cards
- USB Ethernet adapters
- FTDI
- CP210x
- CH340/CH341
- Game controllers
- Touchscreens
- Digitizers
- Vendor-specific protocols

## 9. CLI design

Use subcommands and provide useful built-in help.

These examples summarize the current CLI. See the [README](README.md#usage)
for filter and output details.

```bash
# General capture overview
usbpcap-analyzer scan capture.pcapng

# Enumerate devices
usbpcap-analyzer devices capture.pcapng

# Enumerate endpoints
usbpcap-analyzer endpoints capture.pcapng

# Identify potential protocols
usbpcap-analyzer identify capture.pcapng

# Select a particular device
usbpcap-analyzer endpoints capture.pcapng --bus 2 --device 2

# Select a device scope by its reported start frame
usbpcap-analyzer endpoints capture.pcapng --bus 2 --device 2 --device-start-frame 123

# Decode an explicitly selected mouse endpoint
usbpcap-analyzer decode capture.pcapng \
    --bus 2 --device 2 --endpoint 0x85 --type mouse

# Generate mouse movement visualization
usbpcap-analyzer decode capture.pcapng --type mouse --plot

# List supported decoders
usbpcap-analyzer decoders

# Export a machine-readable inventory
usbpcap-analyzer scan capture.pcapng --format json

# Generate a standalone report
usbpcap-analyzer report capture.pcapng --output report.html

# Preview automatic decoder choices
usbpcap-analyzer walk capture.pcapng

# Extract structured records and human-readable artifacts
usbpcap-analyzer walk capture.pcapng --extract extracted --human
```

Use `--first-frame` and `--last-frame` on `decode` for frame ranges.
The CLI also supports endpoint and direction filters, decoder and format
selection, a TShark executable override, debug logs, and version information.
Inventory and identification commands provide a configurable pending-transfer
limit.

Keep diagnostic output separate from machine-readable output so the application can be used in shell pipelines.

## 10. Reporting and export

Support human-readable and machine-readable output.

Supported formats include:

- Plain text
- JSON
- JSON Lines
- CSV
- Raw binary
- Hexadecimal
- SVG
- Self-contained HTML

Reports should include:

- Capture metadata
- Device inventory
- Endpoint inventory
- Transfer statistics
- Recognized protocols
- Unidentified streams
- Identification evidence
- Decoder results
- Errors and limitations

HTML reports include a SHA-256 hash of the source capture for provenance.
Multi-pass `walk` checks source file identity and metadata before publishing
its staged extraction. A detected change aborts publication and preserves any
existing extraction. After identification, each extraction read feeds up to four
decoder groups. Each group maintains its own correlation and decoder state and
writes its records into the staging directory.

All exported data should remain traceable to its source capture.

Never modify the original capture.

## 11. Project structure

The Python package lives under `src/usbpcap_analyzer/`.

| Module | Responsibility |
|---|---|
| `capture.py`, `models.py` | Read TShark output and normalize capture events. |
| `analysis.py`, `identify.py`, `usb_ids.py` | Track device lifetimes, correlate requests, build inventories, identify protocol candidates, and enrich observed IDs on request. |
| `decoders.py`, `hid.py`, `gcode.py` | Decode HID, serial, and G-code data. |
| `bot.py`, `uas.py`, `scsi.py` | Decode USB mass-storage transports and summarize SCSI commands and responses. |
| `records.py` | Build structured decoder records for explicit decoding and automatic extraction. |
| `walk.py` | Plan automatic extraction, dispatch shared capture reads, and stage and publish artifacts. |
| `report.py`, `export.py` | Generate and publish HTML reports and render human-readable output. |
| `cli.py` | Parse arguments, dispatch commands, and handle terminal output and overwrite prompts. |

The `tests/` directory contains unit and integration tests. Optional local
captures live in `samples/` and are excluded from Git by default. Package
metadata lives in `pyproject.toml`, and the project uses the
[Apache License 2.0](LICENSE).

## 12. Testing

Use automated unit tests and integration tests.

Prefer synthetic test data with known expected outcomes for protocol decoding.

Test situations including:

- Captures containing no USB traffic
- Complete USB enumeration
- Missing enumeration traffic
- Multiple USB devices and buses
- Composite USB devices
- Reused device addresses
- Multiple endpoints
- Multiple capture interfaces
- Linux usbmon
- Windows USBPcap
- Truncated packets
- Missing URB submissions or completions
- Overlapping submissions with reversed completion order
- Duplicate data-bearing events
- Malformed USB descriptors
- Malformed pseudoheaders, HID reports, and storage protocol records
- Source capture changes between `walk` passes
- Empty payloads
- Unknown protocols
- Keyboard state transitions using synthetic input
- Signed mouse coordinate decoding
- Mouse button and scroll events
- Serial data spanning multiple transfers
- Large captures
- Missing or incompatible tshark installations

Make sure tests detect regressions in both decoded data and transfer statistics.

Do not include real personal or sensitive capture data in publicly distributed test fixtures.

The repeatable mutation tests use a fixed seed. The optional capture checks
cover real USB enumeration and reconnects, descriptorless traffic, storage, and
HID. The [README test commands](README.md#tests) explain how to run each group
by setting the relevant sample variables.

## 13. Reference scenario: HHC 2026 printer challenge

A previous USB capture investigation involved a file named `MFA.pcapng`.

The following information was observed:

- USB bus ID: 2
- USB device address: 2
- No available VID/PID information
- No observed relevant enumeration descriptors
- Multiple interrupt and bulk endpoints

Observed frame or URB event counts:

| Endpoint | Transfer type | Events |
|---|---|---:|
| 0x86 | Bulk | 124932 |
| 0x02 | Bulk | 123904 |
| 0x85 | Interrupt | 55029 |
| 0x81 | Interrupt | 240 |
| 0x8a | Interrupt | 6 |
| 0x00 | Control | 6 |

The capture contained keyboard, mouse and G-code-related information.

This is a useful reference scenario because the application should not depend entirely on the presence of USB descriptors.

The optional local regression uses this capture when
`USBPCAP_ANALYZER_REFERENCE` points to it. Capture-specific expectations live
in the tests.

## 14. Original development phases

The initial phases below describe the implementation plan. The
[backlog](BACKLOG.md) tracks work after those phases.

### Phase 1 — Core MVP

- Initialize project.
- Implement tshark discovery and compatibility checks.
- Implement capture detection and processing.
- Define normalized data models.
- Implement device and endpoint inventories.
- Implement transfer statistics.
- Implement generic raw stream handling.
- Implement JSON export.
- Add CLI commands.
- Add automated tests.
- Document installation and usage.

### Phase 2 — Protocol identification and basic decoders

- Implement descriptor-based identification.
- Implement heuristic identification.
- Implement decoder registry and common interface.
- Implement standard HID decoders.
- Implement mouse decoder and coordinate export.
- Implement keyboard event analysis using controlled fixtures.
- Implement generic serial decoder.
- Add decoder-specific tests.

### Phase 3 — Enhanced analysis

- Expand HID report descriptor support.
- Implement G-code analysis.
- Implement graphical visualization.
- Add improved statistical analysis.
- Add self-contained HTML reporting.
- Improve performance and memory efficiency.
- Add comprehensive cross-platform capture tests.

### Phase 4 — Extended protocol support

Evaluate and implement additional USB protocol decoders according to usefulness, feasibility and available test captures.

Do not prematurely implement functionality from later phases at the expense of correctness in earlier phases.

## 15. Engineering principles

The following principles are important:

- Correctness over convenience.
- Evidence over assumptions.
- Explicit uncertainty over false confidence.
- Preserve original data and provenance.
- Fail gracefully when encountering unknown data.
- Separate observations from interpretation.
- Keep the implementation understandable and maintainable.
- Avoid unnecessary dependencies and architectural complexity.
- Optimize based on measured results rather than speculation.
- Prefer reproducible tests over manually established assumptions.

An unknown protocol is a valid analysis result, not an application failure.

## 16. Milestone verification

Run the automated tests and record the evidence for each completed milestone:

- Implemented functionality
- Architectural decisions
- Test results
- Known limitations
- Outstanding issues
- Recommended next steps

The ultimate objective is not simply to decode USB traffic. It is to make USB captures systematically explorable, including those containing protocols we do not yet understand.
