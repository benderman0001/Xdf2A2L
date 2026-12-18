# Changelog

All notable changes to `xdf2a2l` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-18

### Added
- **XDF → ASAM MCD-2 MC (A2L) converter (`xdf2a2l convert`)**: pure Python 3.9+
  standard-library implementation supporting `XDFCONSTANT` (`VALUE`) and
  `XDFTABLE` (`VALUE`/`CURVE`/`MAP`), 8/16/32/64-bit signed/unsigned integers
  and IEEE-754 float32/float64, per-object `MSB_FIRST`/`MSB_LAST` byte order,
  `ROW_DIR`/`COLUMN_DIR`, embedded and `embedinfo type="3"` shared linked axes
  (`COM_AXIS`/`AXIS_PTS`), negative unit-stride 1-D axes (`INDEX_DECR`), affine
  `MATH` equations (`IDENTICAL`/`LINEAR` `COEFFS_LINEAR`), limits, and
  categories (`GROUP`).
- **Boolean flag support (`XDFFLAG` → `BIT_MASK`)**: every representable
  single-bit `XDFFLAG` is emitted as a scalar `CHARACTERISTIC` (`VALUE` +
  `BIT_MASK` + `DISCRETE` + `TAB_VERB` → shared `COMPU_VTAB` `Off`/`On`),
  preserving shared-byte/shared-word bit packing across 8/16/32/64-bit
  containers in either byte order. Unrepresentable flag constructs
  (multi-bit, >32-bit, out-of-width, zero, float-storage, non-identity `MATH`,
  malformed masks) are reported as `unsupported` with itemised reasons —
  never mis-emitted. Storage-overlap diagnostics distinguish disjoint packed
  flags from real collisions (duplicate masks, cross-width bit collisions,
  flag-vs-constant/table overlaps). Representation guide and manual
  workarounds: [`docs/FLAGS.md`](docs/FLAGS.md).
- **Honest conversion reporting (`--report`)**: explicit `COMPLETE`/`INCOMPLETE`
  status, provenance disclaimer, firmware SHA-256, storage overlap diagnostics,
  `<REGION>` size checks, and preservation of non-A2L constructs (`XDFPATCH`,
  `XDFCHECKSUM`, axis text `LABEL`s).
- **Strict round-trip verifier (`xdf2a2l verify`)**: independent A2L lexer/parser
  that decodes every definition from both XDF+BIN and A2L+BIN, compares values
  and metadata structurally, rejects empty XDFs and unresolved source axes by
  default, and offers `--allow-unresolved-axes` / `--no-strict` for auditing
  incomplete conversions. Emitted flags are additionally checked
  structurally (`BIT_MASK`/`DISCRETE`/`TAB_VERB`/`COMPU_VTAB`, unsigned
  datatype, 0.0/1.0 limits) and bit-for-bit against the binary.
- **Strict XDF header and security guards**: XXE/`<!DOCTYPE`/`<!ENTITY`
  rejection across UTF-8/16/32 and legacy encodings, plus strict validation of
  `BASEOFFSET`, `DEFAULTS`, `REGION`, and `CATEGORY` header attributes.
- **Research-preserving Ghidra importer (`ghidra/`)**: `ImportXdfA2L.java`
  (GUI & headless) and `VerifyImport.java` read-back verifier with fixed-width
  1-D/2-D typed arrays, live-decoded physical-value `PLATE` comments,
  categorized bookmarks, and non-destructive defaults. Boolean flags get
  per-flag `bitmask=`/state comment lines that append cleanly when multiple
  flags share a byte/word, a 16-column TSV manifest with a `bit_mask` column,
  and word-boundary mask verification in the read-back check.
- **Reproducible synthetic demo (`examples/synthetic/`)**: self-contained 1 KB
  synthetic ECU binary and XDF requiring zero proprietary firmware.
- **Beginner-friendly user guide (`NEW-USER-GUIDE.md`)**: companion to the
  technical README — installation, conversion, strict verification, and the
  Ghidra import walked through step by step, with a worked example, a
  glossary, and troubleshooting; linked from the README.
