# USB PCAP Analyzer backlog

Backlog opened 2026-12-23. Priority 1 and Priority 2 milestones completed 2026-12-26.

The analyzer is a functional early-stage product. Priority 3 is next.

## Priority 1 — Correctness and reliability

- [x] **Transfer ordering.** Tested overlapping transfers that complete in reverse submission order. Keyboard decoding follows captured IN reports, G-code reads the direction-appropriate frames in capture order, and structured serial emits correlated records in completion order. [Ordering tests](tests/test_phase2.py)
- [x] **Capture consistency.** `walk` checks the source during identification and extraction and before publishing. Mutation, replacement, and removal tests verify that existing output survives and staged output is cleaned up. [Walk tests](tests/test_walk.py)
- [x] **Device lifetime tracking.** Address-zero exchanges have separate scopes. A successful observed address assignment starts a new lifetime, and late completions stay with the original pending request when it can be matched. [Lifetime tests](tests/test_lifetimes.py)
- [x] **Fuzz testing.** Fixed-seed mutations cover Linux and Windows pseudoheaders, USB configurations, HID descriptors and reports, and UAS command and status data. [Mutation tests](tests/test_fuzz.py)
- [x] **Capture diversity.** Synthetic captures and optional local and public samples cover Linux usbmon, Windows USBPcap, BOT, UAS, HID, reconnects, and captures with missing enumeration. The USB-C keyboard fixture checks identity, descriptor provenance, redaction, and expected keystrokes. [Test instructions](README.md#tests)

The milestone verification passed all 78 tests with the optional capture checks enabled.

Structured serial output can differ from OUT submission order. Use frame inspection when capture order matters. When a capture omits the address assignment, the analyzer keeps observations grouped by address and flags conflicting VID/PID pairs as possible reuse. [Architecture and limits](README.md#architecture-and-limits)

## Priority 2 — Architecture and performance

- [x] **Performance benchmarking.** Measured scan, preview, and extraction throughput, peak memory, temporary storage, and capture reads on two real captures. [Reproducible baseline](benchmarks/README.md)
- [x] **CLI separation.** Moved automatic extraction and HTML reporting into workflow modules. Explicit decoding and automatic extraction share the record decoders. Verified byte-identical artifacts and ran all 80 regression tests. [Module layout](notes.md#11-project-structure)
- [x] **Multi-pass extraction.** Added bounded shared extraction reads after identification. MFA dropped from four reads to two and took 46% less time. Artifact comparisons matched on four captures. [Benchmark comparison](benchmarks/README.md#shared-extraction-reads)

## Priority 3 — Functional enhancements

- [ ] Expand descriptor-driven HID support.
- [ ] Improve handling of active configurations and alternate interface settings.
- [ ] Investigate SuperSpeed stream ID availability for UAS.
- [ ] Expand keyboard layout support.
- [ ] Improve G-code geometry interpretation, including arcs.
- [ ] Add further protocol decoders based on actual captures and use cases.

## Continuous engineering

- Convert unexpected capture behavior into regression tests and expand capture coverage as new devices and cases become available.
- Preserve source frame references and data provenance.
- Document assumptions, unsupported functionality, and known limitations.
- Compare decoder results against independent reference implementations where possible.
- Keep observations, interpretations, and hypotheses distinguishable.
- Use measurements to guide performance and architecture changes.

Development should follow evidence, practical use cases, and reproducible results. An unknown protocol is a valid analysis result. Present conclusions with the evidence and uncertainty that support them.
