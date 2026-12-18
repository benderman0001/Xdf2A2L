# xdf2a2l

**Convert TunerPro XDF definition files into ASAM MCD-2 MC (ASAP2/A2L) calibration files—with built-in round-trip verification and a research-preserving Ghidra importer.**

Developed by **GKBitworks** (an independent open-source project; MIT-licensed; pure Python 3.9+ standard library with zero runtime dependencies).

Community ECU definitions are commonly maintained as TunerPro `.xdf` files, while professional calibration tools (Vector CANape/ASAP2 Studio, ETAS INCA, MATLAB) and binary reverse-engineering workflows expect ASAM `.a2l`. `xdf2a2l` bridges that gap honestly: it converts every representable construct, verifies its own emitted A2L cell-for-cell against the firmware binary, and itemises every lossy, omitted, or unrepresentable item in a companion report rather than silently guessing or fabricating metadata.

> **Provenance & Safety.** A converted A2L is mechanically derived from a community-created XDF. It is **not** manufacturer-original calibration data and has **not** been independently verified against OEM records. Always inspect the conversion report and cross-check critical tables before flashing any ECU.

> **New to XDFs and A2L?** Start with [`NEW-USER-GUIDE.md`](NEW-USER-GUIDE.md) — a beginner-friendly companion to this technical README. It walks through installation, conversion, strict verification, and the Ghidra import step by step, with a worked example and troubleshooting — no proprietary firmware required.

---

## 60-Second Quickstart (No Proprietary Firmware Required)

The repository includes a self-contained 1 KB synthetic ECU binary and matching XDF in [`examples/synthetic/`](examples/synthetic/) so you can test the full workflow immediately:

```sh
# 1. Install (Python 3.9+, zero runtime dependencies)
pip install .

# 2. Convert the synthetic XDF to A2L with bounds checking and a report
xdf2a2l convert examples/synthetic/demo_ecu.xdf \
    --bin examples/synthetic/demo_ecu.bin \
    -o demo_ecu.a2l \
    --report demo_ecu.report.txt

# 3. Run strict round-trip verification (decodes XDF+BIN vs A2L+BIN cell-by-cell)
xdf2a2l verify examples/synthetic/demo_ecu.xdf demo_ecu.a2l \
    --bin examples/synthetic/demo_ecu.bin
```

Expected output:

```text
xdf2a2l 0.1.0: converted examples/synthetic/demo_ecu.xdf
  -> demo_ecu.a2l
  -> demo_ecu.report.txt
  6 CHARACTERISTIC, 4 AXIS_PTS, 9 COMPU_METHOD, 3 GROUP
  report: 2 lossy, 0 unsupported, 2 omitted, 9 renamed
  status: COMPLETE
```

(The A2L header records the source XDF path verbatim, so the reported output
byte count varies with path length; the object tallies above are stable.)

```text
RESULT: PASS - A2L decodes identically to XDF+BIN
```

See [`examples/synthetic/README.md`](examples/synthetic/README.md) for a walkthrough of every table, shared `type=3` axis, `INDEX_DECR` axis, preserved patch, and preserved text-label axis in the demo—plus how to load it into Ghidra.

---

## What Is Converted — and What Isn't

`xdf2a2l` is ECU- and architecture-agnostic. It reads the public TunerPro XDF dialect and emits standards-conforming ASAP2 1.61.

| XDF Construct | A2L / Tool Behavior |
|---|---|
| `XDFCONSTANT`, `XDFTABLE` (1×1, 1×N, N×1, M×N) | Emitted as `CHARACTERISTIC` (`VALUE`, `CURVE`, `MAP`) with `ROW_DIR` / `COLUMN_DIR` |
| Data types (8/16/32/64-bit signed/unsigned, float32/64) | Mapped to `UBYTE`..`A_INT64`, `FLOAT32_IEEE`, `FLOAT64_IEEE` with per-object `BYTE_ORDER` (`MSB_FIRST`/`MSB_LAST`) |
| Embedded numeric axes & `embedinfo type="3"` shared links | Emitted as `COM_AXIS` + deduplicated `AXIS_PTS` (negative unit-stride 1-D axes emit `INDEX_DECR`) |
| Affine `MATH` equations (`a*X + b`) | Emitted as `IDENTICAL` or `LINEAR` `COMPU_METHOD` with `COEFFS_LINEAR` |
| `min`/`max` and `rangelow`/`rangehigh` limits | Emitted directly; missing limits emit documented `0.0 0.0` placeholders logged as `omitted` |
| `CATEGORY` / `CATEGORYMEM` | Emitted as `GROUP` / `REF_CHARACTERISTIC` |
| Text-label axes (`<LABEL>`) | Emitted as `FIX_AXIS` (`FIX_AXIS_PAR_DIST`); label text preserved in `--report` |
| Single-bit `XDFFLAG` configuration bits | Emitted as boolean `CHARACTERISTIC`s (`VALUE` + `BIT_MASK` + `DISCRETE` + shared `TAB_VERB` `COMPU_VTAB` `Off`/`On`), preserving shared-byte/shared-word bit packing |
| Unrepresentable `XDFFLAG` masks (multi-bit, >32-bit, out-of-width, zero, float storage, non-identity `MATH`) | Reported as `unsupported` and skipped — never mis-emitted; see [`docs/FLAGS.md`](docs/FLAGS.md) for manual workarounds |
| `XDFPATCH`, `XDFCHECKSUM` | No native A2L equivalent; preserved/itemised in `--report` |
| Non-affine, zero-slope, cell-scoped, or external-`<VAR>` `MATH` | Logged as `lossy` and **not** emitted as misleading calibration objects |
| Non-contiguous/gapped 2-D tables or out-of-bounds storage | Logged as `lossy` and **not** emitted |
| Unresolved axes (broken/ambiguous `type=3` links, `type=2` normalized links) | Fall back to `FIX_AXIS`, mark conversion `INCOMPLETE` (`exit 1`), and fail strict `verify` |
| Malformed XDF XML, XXE/entities, or malformed header attributes (`BASEOFFSET`, `DEFAULTS`, `REGION`, `CATEGORY`) | Rejected immediately with a parse error (`exit 2`); never silently coerced to defaults |

---

## Installation

Requires **Python 3.9+**. No third-party runtime packages are needed.

```sh
# Standard install
pip install .

# Editable install with pytest for development
pip install -e ".[dev]"
```

**Optional independent ASAP2 schema validation:** [`pyA2L`](https://github.com/christoph2/pyA2L) (`pya2ldb`) is a copyleft (LGPLv3+/GPLv2) *external* tool that is never linked, vendored, or imported by `xdf2a2l`. If you want to run the optional external schema validator test in `pytest`, install it separately:

```sh
pip install ".[validate]"
```

---

## CLI Usage

### `xdf2a2l convert`

```sh
xdf2a2l convert definition.xdf --bin firmware.bin --report report.txt
```

| Option | Meaning |
|---|---|
| `-o, --output PATH` | Output `.a2l` path (default: `<xdf>.a2l`) |
| `--bin PATH` | Firmware binary; enables bounds checks, `<REGION>` size check, and SHA-256 provenance |
| `--address-base N` | Constant offset added to every emitted address (e.g., `0x80000` for a Ghidra CPU image; default `0` = raw file offsets) |
| `--report PATH` | Write the plain-text conversion report (status, provenance, BIN SHA-256, overlaps, lossy/unsupported/omitted/renamed items, patches, labels) |
| `--project-name`, `--module-name` | A2L `PROJECT` and `MODULE` identifiers (reserved ASAP2 keywords escaped automatically) |
| `--no-groups` | Skip emitting `GROUP` blocks from XDF categories |

**Exit codes:**
- **`0` (`COMPLETE`)** — every definition and numeric axis converted cleanly.
- **`1` (`INCOMPLETE`)** — the A2L was written, but the source XDF was empty, contained unsupported constructs, skipped definitions, degraded numeric axes, or had unresolved XDF axes. Inspect stderr and `--report`.
- **`2` (Error)** — I/O failure or malformed XDF (including invalid header attributes).

### `xdf2a2l verify`

```sh
xdf2a2l verify definition.xdf converted.a2l --bin firmware.bin [--address-base N]
```

Parses the emitted A2L with an independent string-aware lexer/parser, decodes every definition from both XDF+BIN and A2L+BIN, and validates values, axes, addresses, datatypes, byte order, `RECORD_LAYOUT` direction/addressing, `COMPU_METHOD` format/units/coefficients, limits, `GROUP` references, and absence of unexpected extra `CHARACTERISTIC`s. Boolean flags are additionally checked structurally (`VALUE`, `BIT_MASK`, `DISCRETE`, `TAB_VERB` → `COMPU_VTAB`, unsigned datatype, 0.0/1.0 limits) and bit-for-bit against the binary.

- **Strict by default (`--strict`)**: exits `1` on any mismatch, empty XDF (nothing verified), skipped comparison, or unresolved source XDF axis.
- **Auditing incomplete conversions (`--allow-unresolved-axes` / `--no-strict`)**: allows unresolved XDF axes while still enforcing all other checks, and labels the output `PASS (incomplete - unresolved XDF axes allowed; see NOTES)`.

---

## Ghidra Integration

The [`ghidra/`](ghidra/) directory provides two research-preserving Ghidra scripts (GUI and headless):

- **`ImportXdfA2L.java`** — creates `IMPORTED` labels (never demoting `USER_DEFINED` primary labels), architecture-independent fixed-width 1-D/2-D typed arrays (`MSB_FIRST`/`MSB_LAST`), cross-linked `PLATE` comments with live decoded physical-value previews from Ghidra memory (for boolean flags: per-flag `bitmask=`/`bit`/state previews that append cleanly when multiple flags share a byte/word), and categorized `NOTE` bookmarks. Never overwrites disassembled instructions and preserves existing `Data` and comments by default.
- **`VerifyImport.java`** — independent read-back verifier that checks the saved Ghidra program against the importer's 16-column TSV manifest (including the flag `bit_mask` column).

See [`ghidra/README.md`](ghidra/README.md) for GUI and headless usage (including trying it on `examples/synthetic/`).

---

## Known Limitations (v0.1.0)

- **ISO C90 31-character identifier length** — emitted identifiers preserve human-traceable XDF titles (up to 1024 chars); legacy validators that enforce C90 31-char limits may emit warnings.
- **`NO_INPUT_QUANTITY`** — calibration-only XDFs carry no measurement/ECU-RAM database, so axes use the standard `NO_INPUT_QUANTITY` keyword.
- **Count-prefixed firmware axes** — some ECUs store `[count][values...]` in flash; XDF axis addresses point at the first value, so `AXIS_PTS` points at the first value and `MaxAxisPoints` carries the count.
- **Storage overlaps** — exact aliases and partial byte-range overlaps between definitions are reported in `DIAGNOSTICS / OVERLAPS` rather than silently resolved.
- **Unrepresentable `XDFFLAG` masks** — multi-bit masks (contiguous or scattered), masks exceeding 32 bits (`ulong`), out-of-width/zero masks, and float-storage flags are reported as `unsupported` and skipped rather than mis-emitted; see [`docs/FLAGS.md`](docs/FLAGS.md) for the rationale and manual workarounds.

---

## Repository Layout

```text
xdf2a2l/               Pure-stdlib Python converter, model, equation engine, verifier, CLI
ghidra/                Research-preserving Ghidra importer, read-back verifier, demo script
examples/synthetic/    Self-contained 1 KB synthetic ECU demo (no proprietary firmware)
tests/                 Unit, regression, release-hardening, synthetic-demo, and optional real-world tests
docs/SURVEY.md         Pre-build format & prior-art survey
docs/FLAGS.md          Boolean-flag (XDFFLAG) ASAP2 representation guide + manual workarounds
NEW-USER-GUIDE.md      Beginner-friendly companion guide (install → convert → verify → Ghidra)
THIRD_PARTY_NOTICES.md Upstream community attributions and license boundaries
```

## Running Tests

```sh
pip install -e ".[dev]"
pytest
```

Real-world integration tests in `tests/test_real_world.py` are skipped automatically when external community firmware files are not present locally, so the test suite runs cleanly anywhere.

## License & Attribution

Licensed under the **MIT License** — Copyright (c) 2026 **GKLabs** (see [`LICENSE`](LICENSE)).

`xdf2a2l` is an independent GKBitworks project and is not part of OpenGK. XDF layout and dialect semantics credit upstream community references—including OpenGK's [`gk-tuner`](https://github.com/OpenGK/gk-tuner) (Apache-2.0) and [`MapPackConverter`](https://github.com/RazAlonn/MapPackConverter) (MIT). See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) and [`docs/SURVEY.md`](docs/SURVEY.md) for full attribution details.