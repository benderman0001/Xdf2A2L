# Synthetic ECU Demonstration

This directory contains a self-contained, 100% synthetic ECU calibration image
(`demo_ecu.bin`, 1024 bytes) and matching TunerPro definition (`demo_ecu.xdf`).
It lets you reproduce the full `xdf2a2l` conversion, report inspection, strict
round-trip verification, and Ghidra import workflow **without downloading
proprietary OEM firmware**.

## What is inside `demo_ecu.bin` / `demo_ecu.xdf`

`demo_ecu.bin` is generated deterministically by `generate_demo_bin.py` (filled
with `0xFF` like unprogrammed flash) and contains six synthetic calibration
objects plus one patch:

| Offset | Object | Kind / Type | Demonstrates |
|---|---|---|---|
| `0x0020` | `Rev Limiter` | `VALUE` (U16 LE, `X*0.25` rpm) | Scalar constant (`6800 rpm`), limits, `MSB_LAST` |
| `0x0040` / `0x0050` | `Warmup Enrichment` | `CURVE` 1×4 (U8, `X*0.5` %) | Embedded numeric X-axis (`Coolant Temp`, `X-40` degC) |
| `0x0080` | `RPM Axis 4pt` | `CURVE` 1×4 (U16 LE, `X*0.25` rpm) | Shared breakpoint vector (`1000..6500 rpm`) |
| `0x00A0` / `0x00B0` | `Main Ignition Advance` | `MAP` 3×4 (S8, `X*0.75` deg BTDC) | `embedinfo type="3"` shared RPM axis (`COM_AXIS`) + embedded Load Y-axis |
| `0x0100` / `0x0110` | `Boost Target` | `CURVE` 1×4 (U16 LE, `X*0.1` kPa) | Negative-stride axis (`mmedmajorstridebits="-8"`) → `INDEX_DECR` |
| `0x0140` | `Gear Torque Limit` | `CURVE` 3×1 (U8, `X*2` Nm) | Text-label axis (`1st`, `2nd`, `3rd`) → `FIX_AXIS` + preserved labels in report |
| `0x0200` | `Launch Control Soft Cut` | `XDFPATCH` (2 bytes) | Non-A2L patch preserved verbatim in the conversion report |

## Reproduce in 2 commands

From the repository root (after `pip install .`):

```sh
xdf2a2l convert examples/synthetic/demo_ecu.xdf \
    --bin examples/synthetic/demo_ecu.bin \
    -o demo_ecu.a2l \
    --report demo_ecu.report.txt

xdf2a2l verify examples/synthetic/demo_ecu.xdf demo_ecu.a2l \
    --bin examples/synthetic/demo_ecu.bin
```

Or run the bundled shell script on Linux/macOS:

```sh
bash examples/synthetic/run_demo.sh
```

Expected results:
- `convert` exits `0` (`status: COMPLETE`) with `6 CHARACTERISTIC, 4 AXIS_PTS, 9 COMPU_METHOD, 3 GROUP`.
- `verify` exits `0` with `RESULT: PASS - A2L decodes identically to XDF+BIN`.
- `demo_ecu.report.txt` documents the BIN SHA-256, `Status: COMPLETE`, the preserved `XDFPATCH`, the preserved gear text labels (`'1st', '2nd', '3rd'`), and the two omitted axis limits where `0.0 0.0` placeholders were emitted.

## Trying the Ghidra Importer on the Synthetic Binary

You can also test `ghidra/ImportXdfA2L.java` on `demo_ecu.bin` without a real ECU image:

1. Re-run `convert` with a CPU base address (for example, `0x80000` if you load `demo_ecu.bin` at `0x80000` in Ghidra, or keep `0x0` if loaded at `0x0`):
   ```sh
   xdf2a2l convert examples/synthetic/demo_ecu.xdf \
       --bin examples/synthetic/demo_ecu.bin \
       --address-base 0x80000 \
       -o demo_ecu_ghidra.a2l
   ```
2. Import `examples/synthetic/demo_ecu.bin` into a scratch Ghidra project as a raw binary at base address `0x80000` (any little-endian processor language works for inspecting the typed data and live-decoded comments).
3. Run `ghidra/ImportXdfA2L.java` from Ghidra's Script Manager (category `GKBitworks`) and select `demo_ecu_ghidra.a2l`.

## Regenerating `demo_ecu.bin`

`demo_ecu.bin` is checked in for convenience; you can regenerate it identically at any time:

```sh
python3 examples/synthetic/generate_demo_bin.py
```
