# Ghidra import

This directory holds the Ghidra-side half of `xdf2a2l`: scripts that load a
**converted** A2L into a Ghidra program so community XDF definitions become
visible, labelled, typed calibration data inside the disassembly **without
clobbering existing reverse-engineering work**.

> **Provenance.** The A2L these scripts import is converted from a
> **community-created** TunerPro XDF. It is **not** manufacturer-original and
> has **not** been independently verified against an ECU vendor's calibration
> records. Every Ghidra comment written by `ImportXdfA2L.java` carries that
> disclaimer. Nothing here verifies the data against a vendor source.

## Files

| File | Role |
|---|---|
| `ImportXdfA2L.java` | GhidraScript (GUI & headless): parses a converted A2L and creates labels, fixed-width 1-D/2-D typed data, cross-linked `PLATE` comments with live decoded physical-value previews, and categorized `NOTE` bookmarks. Preserves existing code, data, comments, and `USER_DEFINED` primary labels by default. Writes a 16-column TSV manifest (including `bit_mask` for flags). |
| `VerifyImport.java` | GhidraScript: **read-back** check. Re-queries the *saved* program (not the importer's memory), rejects empty manifests, verifies expected byte lengths for imported/compatible items, and checks preserved/skipped rows by status. Prints `VERIFY RESULT: PASS/FAIL`. |
| `run-demo.sh` | Reproducible **isolated** demo: pin-check → copy project → convert → import → verify. Refuses a symlinked or non-empty WORKDIR, a WORKDIR inside the canonical project directory, and a BIN whose sha256 differs from the pin. |

The A2L reader inside `ImportXdfA2L.java` mirrors the single-pass string-aware
lexer in [`../xdf2a2l/roundtrip.py`](../xdf2a2l/roundtrip.py): it consumes the
subset `xdf2a2l` emits (`CHARACTERISTIC` including `BIT_MASK`/`DISCRETE`,
`COMPU_METHOD`, `COMPU_VTAB`, `RECORD_LAYOUT`, `AXIS_PTS`, `GROUP`), respects `/* … */` and `//` comments without corrupting
quoted strings, and rejects unterminated comments or string literals.

## What gets imported

For each definition at the A2L address (= Ghidra CPU address when the A2L was
emitted with `--address-base`):

- **Labels** — created with `SourceType.IMPORTED` (never demoting existing
  `USER_DEFINED` primary labels; idempotent on re-run). Optional
  `--namespace=<name>` isolates imported symbols in a dedicated namespace.
- **Typed data (all 10 ASAP2 types, 1-D & 2-D)** — uses Ghidra's
  architecture-independent fixed-width built-in data types (`ByteDataType`,
  `SignedByteDataType`, `WordDataType`, `SignedWordDataType`, `DWordDataType`,
  `SignedDWordDataType`, `QWordDataType`, `SignedQWordDataType`,
  `FloatDataType`, `DoubleDataType`), so 8/16/32/64-bit integers and
  float32/float64 work reliably even on 16-bit architectures like C166 with no
  C type archive. `MAP`s are placed as true 2-D `ArrayDataType`s
  (`elem[rows][cols]` for `ROW_DIR`, `elem[cols][rows]` for `COLUMN_DIR`), with
  per-object `MSB_FIRST`/`MSB_LAST` endianness overrides applied via
  `EndianSettingsDefinition`.
- **Research preservation** —
  - Disassembled `Instruction`s are **never** overwritten, even when
    `--overwrite` is passed (logged as `skipped_code_conflict`).
  - Pre-existing defined `Data` is **preserved by default**
    (`preserved_existing_data`, with label + comment still attached); pass
    `--overwrite` to replace conflicting `Data` only (clearing strictly
    `[start, start + length - 1]` so adjacent data is untouched).
  - Pre-existing `PLATE` comments are preserved verbatim and appended to; re-runs
    are idempotent and never wipe or duplicate researcher notes.
  - Full byte-range memory bounds (`memory.contains(start, end)`) are checked
    before touching any address (`skipped_out_of_bounds`).
- **Cross-linked `PLATE` comments + live memory previews** — include original
  XDF title, `GROUP` category, dimensions, `ROW_DIR`/`COLUMN_DIR`, linked axis
  addresses (on tables) and referencing tables (on `AXIS_PTS`), `INDEX_DECR`
  markers, datatype, byte order, `BIT_MASK` / `DISCRETE` / `TAB_VERB` flag
  metadata (appending cleanly when multiple flags share the same byte/word),
  unit, `LINEAR` scaling, limits, and a live decoded physical value / flag
  state / min..max range read from Ghidra `Memory`. Previews always read from
  `Memory`, never from typed `Data` items: when a flag's container is wider
  than the data item already defined at that address (e.g., a `word` flag at
  an address that already holds preserved `byte` data), the preview spans the
  adjacent bytes — correct for real firmware images (those bytes are the
  container's remaining bytes), but the importer does not type them.
- **Categorized bookmarks** — `NOTE` bookmarks under `XDF2A2L/<Group>` and
  `XDF2A2L/Axes` for one-click navigation in Ghidra's Bookmarks window
  (idempotent; disable with `--no-bookmarks`). Ghidra keeps at most one NOTE
  bookmark per address, so at shared addresses (several flags on one byte)
  only the last-imported flag's bookmark survives; the authoritative per-flag
  record is the labels + `PLATE` comment lines, not the bookmarks. Re-runs
  leave the per-address bookmark state stable.

The `A2LIMPORT DONE` summary counts `comments=` as comment operations
attempted (idempotent re-applications that added nothing are included) and
`bookmarks=` as bookmarks actually set; the TSV `status` column is the
authoritative per-row record.

## Trying it without proprietary firmware

You can test `ImportXdfA2L.java` immediately using the self-contained synthetic
demo in [`../examples/synthetic/`](../examples/synthetic/):

```sh
xdf2a2l convert examples/synthetic/demo_ecu.xdf \
    --bin examples/synthetic/demo_ecu.bin \
    --address-base 0x80000 -o demo_ecu_ghidra.a2l
```

Import `examples/synthetic/demo_ecu.bin` into a scratch Ghidra project as a raw
binary at base address `0x80000`, then run `ImportXdfA2L.java` from Script
Manager (`GKBitworks` category) and choose `demo_ecu_ghidra.a2l`.

## Usage

### Interactive (Ghidra GUI Script Manager)

Add this directory to Ghidra's Script Manager paths and run `ImportXdfA2L.java`
with no arguments. It prompts for the `.a2l` file and whether to overwrite
conflicting existing `Data` (defaulting to preserve).

### Headless CLI

```sh
# 1. convert with CPU addresses
xdf2a2l convert "ca654021 2700.xdf" --bin firmware.bin --address-base 0x80000 -o demo.a2l

# 2. import into an ISOLATED copy of the project (never the canonical one)
analyzeHeadless <workdir> <project> -process <program> -noanalysis \
    -scriptPath <this dir> \
    -postScript ImportXdfA2L.java demo.a2l manifest.tsv [--overwrite] [--namespace=XDF_Cal] [--no-bookmarks]

# 3. verify the saved state
analyzeHeadless <workdir> <project> -process <program> -noanalysis \
    -scriptPath <this dir> -postScript VerifyImport.java manifest.tsv
```

### Running the isolated demo (`run-demo.sh`)

`run-demo.sh` performs the whole flow against a **throwaway copy** of the
canonical Ghidra project. The canonical project is only ever read / `cp`'d;
every write lands in the scratch `WORKDIR`:

```sh
./run-demo.sh                 # default: <gksim>/scratch/ghidra-demo
./run-demo.sh /tmp/my-demo    # explicit work dir
```

It refuses to run unless the firmware BIN `sha256` matches `PIN_SHA256` and
`WORKDIR` is outside the canonical project directory. Environment overrides:
`PIN_SHA256`, `CANON_PROJECT_DIR`, `CANON_PROJECT`, `PROGRAM`, `XDF`, `BIN`,
`ADDRESS_BASE`, `PY`, `JAVA_HOME`, `GHIDRA_INSTALL_DIR`.

## Prior art

`CDFN/ghidra-a2l-constants-importer` (`A2Load.java`) is label-only prior art for
A2L → Ghidra. `ImportXdfA2L.java` was written fresh for this tool: it reads the
full `xdf2a2l` A2L subset (types, dimensions, byte order, scaling, limits,
units, groups), creates research-preserving typed 1-D/2-D data and live-decoded
metadata comments, and is paired with an independent read-back verifier. No code
was reused from the prior art.