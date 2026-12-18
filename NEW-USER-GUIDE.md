# xdf2a2l — User Guide

**GKBitworks · Version 0.1.0**

## 1. What does it do?

xdf2a2l converts a TunerPro XDF calibration definition into an ASAM ASAP2 (A2L) calibration description. Its optional Ghidra scripts use that description to annotate firmware for reverse engineering.

| File | Purpose |
| --- | --- |
| `.bin` | The actual firmware bytes from an ECU. |
| `.xdf` | The community's description of those bytes: names, addresses, types, tables, axes and scaling. |
| `.a2l` | A standard-format calibration description generated from the XDF. |

The workflow:

```text
XDF ── xdf2a2l convert ──> A2L ── ImportXdfA2L.java ──┐
           ↑                                          ↓
       BIN (optional                  BIN ──> Ghidra program
       bounds checks)                       with annotations
```

**The converter changes the definition format. The Ghidra script adds labels, types, comments and bookmarks to the program database. Neither operation rewrites the original firmware BIN.** Ghidra is optional: you can use the A2L independently of it.

This is a general-purpose format converter, not a Hyundai-only tool. Validation has focused on Siemens SIMK4x firmware; compatibility with a particular XDF or calibration tool depends on the constructs it uses.

> A converted A2L is not original manufacturer documentation. Its accuracy depends on the source XDF and the matching firmware. Verification checks conversion fidelity, not whether community definitions correctly describe the ECU's real behavior.

## 2. Install

You need Python 3.9 or newer, the extracted release folder and a terminal. The converter has no runtime dependencies. For optional reverse engineering, install Ghidra and the appropriate processor support.

Open a terminal inside the extracted folder containing `pyproject.toml`. Create an isolated Python environment:

```sh
python -m venv .venv
```

Activate it using the command for your shell:

| Shell | Activation |
| --- | --- |
| Linux/macOS Bash or Zsh | `source .venv/bin/activate` |
| Linux/macOS Fish | `source .venv/bin/activate.fish` |
| Windows PowerShell | `.\.venv\Scripts\Activate.ps1` |

Then run:

```sh
python -m pip install .
xdf2a2l --version
```

Expected: `xdf2a2l 0.1.0`.

On Windows, use `py -m venv .venv` if the `python` command is unavailable. If activation is restricted, use the virtual environment's Python executable directly for installation and its xdf2a2l executable for conversion.

## 3. Convert a real XDF

Use an XDF and the exact firmware it describes. Matching an ECU family name or file size alone does not establish a valid pair.

Copy your files into a working folder. In the examples below, replace `car.xdf` and `firmware.bin` with your real filenames. Quote names containing spaces.

```sh
xdf2a2l convert "car.xdf" --bin "firmware.bin" -o "car.a2l" --report "conversion-report.txt"
```

You should now have a new A2L file and a human-readable report. You can open the A2L in a text editor, but do not import it into Ghidra as raw firmware.

The BIN is optional for conversion but strongly recommended: it lets the converter check storage bounds and the declared region size. The original XDF and BIN are left unchanged.

### Read the results

| Conversion status | Meaning | Exit code |
| --- | --- | --- |
| COMPLETE | No required definition or numeric axis was skipped or degraded. | 0 |
| INCOMPLETE | Output was written, but something could not be represented faithfully. Inspect the report before using it. | 1 |
| Error | Invalid input or an input/output failure. | 2 |

The report lists unsupported constructs, omissions, lossy details, identifier renaming, aliases and storage overlaps. COMPLETE does not mean all XDF metadata was preserved. An omitted limit, for example, may require a placeholder; a text-label axis may be represented as an index axis while retaining the original labels in the report.

## 4. Verify

```sh
xdf2a2l verify "car.xdf" "car.a2l" --bin "firmware.bin"
```

The verifier decodes the same firmware twice: once using the source XDF and once using the generated A2L. It checks values, addresses, types, axis relationships, conversion metadata and supported flag masks.

A clean result ends with:

```text
RESULT: PASS - A2L decodes identically to XDF+BIN
```

Check that the matched definitions equal the intended definition count, value and axis mismatches are zero, and there are no skipped required or unresolved axes.

Strict verification is the default. If known broken source-axis links are being investigated, `--allow-unresolved-axes` (or `--no-strict`) permits a **labeled incomplete pass** for that specific class of problem. It is not a general bypass for verification errors. Do not treat it as a strict PASS.

Verification cannot establish firmware authenticity, manufacturer intent, safe calibration settings, or whether the XDF belongs to an otherwise plausible BIN. A2L describes storage; it does not contain a snapshot of every stored calibration value.

## 5. Optional: import into Ghidra

The scripts shipped in `ghidra/` import the subset of A2L generated by xdf2a2l. This is not a universal importer for arbitrary vendor A2L files.

### Choose the address base

XDF definitions commonly describe offsets within a file. Ghidra may map firmware at a different processor address. The A2L addresses must correspond to the mapped bytes.

For a simple contiguous image loaded at `0x80000`, use:

```sh
xdf2a2l convert "car.xdf" --bin "firmware.bin" --address-base 0x80000 -o "car-ghidra.a2l" --report "ghidra-conversion-report.txt"
xdf2a2l verify "car.xdf" "car-ghidra.a2l" --bin "firmware.bin" --address-base 0x80000
```

For example, file offset `0x810E` becomes Ghidra address `0x8810E`. The address base adds a constant to emitted addresses; it does not move or modify the BIN.

**0x80000 is an example, not a universal ECU base.** Confirm the correct mapping for your firmware. Do not add the same offset twice if the source already uses CPU addresses, and do not assume a single offset can describe a banked or segmented image.

### A. Load the firmware

1. Create a new non-shared Ghidra project for your first test. If using existing research, work on a backup or isolated project copy.
2. Import the **BIN**, not the XDF or A2L.
3. For a flat binary, select Raw Binary, then select the correct processor language, variant, endianness and compiler specification.
4. Before finishing the import, open **Options**. Set the base address to match the A2L and the firmware memory mapping. For the simple example above, enter `80000` in the hexadecimal field, file offset `0`, and the full BIN length.
5. Confirm the loaded memory range. Open the program. Automatic analysis can be declined for a first calibration-only demonstration; proper disassembly is necessary for later code-reference research.

### B. Add the GKBitworks scripts

1. In the CodeBrowser, open **Window → Script Manager**.
2. Find the toolbar action **Manage Script Directories** (hover over icons for tooltips).
3. Add the `ghidra/` directory inside the extracted release.
4. Locate `ImportXdfA2L.java` under the GKBitworks category.
5. Select it and click Run.
6. Choose the newly generated `car-ghidra.a2l`.
7. When asked whether to preserve existing user-defined data, choose **Yes**.

The safe default preserves existing defined data, user primary labels and researcher comments. Disassembled instructions are never intentionally overwritten, even when conflicting-data overwrite is enabled. The importer logs skipped code conflicts and out-of-bounds addresses. Do not enable overwrite merely to eliminate warnings.

### C. Inspect the result

Watch the Console for the `A2LIMPORT DONE` summary. Review skipped and preserved items and any warnings.

- Use **Window → Symbol Table** to find imported parameter names. Processor-defined register symbols may also appear in this list.
- Use **Window → Bookmarks** to browse categorized calibration locations and axes.
- Press **G** in the listing to jump to an address.
- Expand a typed array with the plus control in the listing to inspect elements and rows.
- Inspect the plate comment for scaling, units, table dimensions, linked axis addresses and physical-value or flag previews where available. These previews read the loaded program memory, not a live ECU. If the listing truncates long lines, open the plate comment for its full text.

Ghidra is a reverse-engineering environment, not a tuning-map editor; it displays typed arrays and metadata rather than a TunerPro-style graphical tuning surface.

### D. Optional saved-project read-back verification

For reproducible automated verification, use the shipped headless scripts on an isolated project copy. Close the program in the GUI first to release project locks. Substitute real absolute paths and the actual Ghidra project/program names in these Bash-compatible examples:

```sh
analyzeHeadless "/path/to/test-project-folder" "TestProject" \
  -process "firmware.bin" -noanalysis \
  -scriptPath "/path/to/release/ghidra" \
  -postScript ImportXdfA2L.java "/path/to/car-ghidra.a2l" "/path/to/import.tsv"

analyzeHeadless "/path/to/test-project-folder" "TestProject" \
  -process "firmware.bin" -noanalysis \
  -scriptPath "/path/to/release/ghidra" \
  -postScript VerifyImport.java "/path/to/import.tsv"
```

Use Ghidra's `support/analyzeHeadless` executable if it is not on your PATH (on Windows, use the corresponding batch launcher). The verifier needs the TSV manifest from the import. In the audited script, an interactive import with no arguments does not write a TSV automatically, and VerifyImport requires the manifest argument. A GUI import alone is not a saved-project read-back check.

Inspect `VERIFY RESULT: PASS/FAIL` and the reported preserved/skipped counts. A PASS for checked items does not mean every item was imported; skipped conflicts remain important.

## 6. Worked example: Siemens SIMK41

In a personal release acceptance test, a matched ca652048 XDF and 256 KiB BIN produced:

| Result | Observed |
| --- | ---: |
| Characteristics emitted | 1,712 |
| AXIS_PTS objects emitted | 302 |
| Characteristics value-verified | 1,712 |
| Value mismatches | 0 |
| Numeric axis checks passed | 610 |
| Unresolved axes | 0 |
| Strict verify | PASS |

The numeric axis-check count and emitted AXIS_PTS count are different metrics: axes may be referenced by multiple definitions.

Independent local release auditing also checked all 65 single-bit flags in this XDF. The interactive Ghidra demonstration used C166:CS:LE:16, the tasking compiler specification and the audit's 0x80000 base. With that test mapping, it showed `C_CLR_FMY_BACKUP` at `0x8810E`, and a four-by-four byte map at `0x89E10` with both axis addresses annotated. This demonstrates annotation placement, not independent proof of every original symbol meaning or the exact ECU hardware mapping.

The public package does not require proprietary firmware. Use the included synthetic example (`examples/synthetic/`) to try the basic workflow without a real ECU image; follow its README.

## 7. Supported features and limitations

| Supported | Reported or limited |
| --- | --- |
| Scalars, curves and contiguous 2-D maps | Unsupported non-contiguous table layouts |
| Numeric and linked axes | Unresolved or ambiguous links; text-only axis semantics |
| Integer and floating-point storage; byte order | Malformed and unsupported storage descriptions |
| Affine scaling, units and supplied limits | Nonlinear, per-cell and external-variable equations; missing metadata |
| Representable single-bit XDFFLAG definitions | Multi-bit masks and unsupported flag containers |
| Categories and human-readable identifiers | Some identifier renaming; legacy identifier-length limits |
| A2L descriptions and Ghidra annotations | XDF patches and checksums are reported, not executed |

Flags use the stored bit value and an Off/On verbal conversion. That does not establish the actual functional polarity of a particular ECU feature. Refer to `docs/FLAGS.md` for supported masks and manual alternatives. Refer to the conversion report before assuming an unsupported feature has been carried over.

The tool does not convert A2L back to XDF, connect to an ECU, flash firmware, recover unknown symbols automatically, or establish the cause-and-effect behavior of calibration parameters. External calibration software may require additional device or measurement configuration.

## 8. Troubleshooting

| Symptom | What to check |
| --- | --- |
| xdf2a2l command not found | Activate the virtual environment or run its installed executable directly. |
| Ghidra reports memory-block conflicts at low addresses | Confirm you imported the BIN, not the XDF; check the processor and correct load address. |
| Ghidra has no imported labels | Confirm you added the script directory, ran the importer and selected the matching A2L. Review the console. |
| Many out-of-bounds skips | Check BIN identity, address base and memory mapping. Regenerate the A2L and verify with the same base. |
| Convert says INCOMPLETE or verify says FAIL | Inspect the reports. Correct or investigate the source definition rather than guessing. |
| Existing data is preserved instead of replaced | Expected for overlapping/incompatible typed data in safe mode; inspect the recorded status. |
| Several flags share one address | Labels and comments can describe multiple flags; bookmarks may deduplicate at one address. |
| Script verification requests a manifest | Use the headless import invocation with an explicit TSV output path. |
| Filter in the processor selector is difficult to use | Scroll the language table; the C167 variants are listed under C166. |

## 9. Command reference

```sh
xdf2a2l --help
xdf2a2l convert --help
xdf2a2l verify --help
```

Useful conversion options: `-o`, `--bin`, `--report`, `--address-base`, `--project-name`, `--module-name` and `--no-groups`.

Useful verification options: `--bin` (required), `--address-base`, `--report`, `--tol` and `--allow-unresolved-axes`.

For script arguments, manual flag handling and additional limitations, see the package's `ghidra/README.md`, `docs/FLAGS.md` and main README.

**GKBitworks — independent ECU research tooling.** See the release LICENSE and THIRD_PARTY_NOTICES for licensing and attribution.
