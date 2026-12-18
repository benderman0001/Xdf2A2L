# XDF Flag (`XDFFLAG`) Support in `xdf2a2l` and Ghidra

This document specifies how TunerPro `<XDFFLAG>` definitions are mapped to
ASAM MCD-2 MC (ASAP2 1.61), how shared-byte/shared-word bit masks are preserved
across `xdf2a2l` and the Ghidra companion scripts, and how users can manually
handle flag constructs that cannot be represented losslessly.

## 1. ASAP2 1.61 Representation

Every representable single-bit `<XDFFLAG>` is emitted as a scalar
`CHARACTERISTIC` (`VALUE`) referencing an unsigned integer `RECORD_LAYOUT`
(`UBYTE`, `UWORD`, `ULONG`, or `A_UINT64`), a `BIT_MASK`, `DISCRETE`, and a
shared verbal conversion (`TAB_VERB` `COMPU_METHOD` -> `COMPU_VTAB`):

```a2l
/begin COMPU_METHOD CM_FLAG
  "Boolean flag (0 = Off, 1 = On)"
  TAB_VERB
  "%1.0"
  ""
  COMPU_TAB_REF VT_FLAG
/end COMPU_METHOD

/begin COMPU_VTAB VT_FLAG
  "Boolean flag states (0 = Off, 1 = On)"
  TAB_VERB
  2
  0 "Off"
  1 "On"
/end COMPU_VTAB

/begin CHARACTERISTIC Speed_Density_Mode
  "Speed Density Mode"
  VALUE
  0x80108
  RL_FNC_UBYTE_ROW_DIR
  0
  CM_FLAG
  0.0
  1.0
  BIT_MASK 0x8
  DISCRETE
  FORMAT "%1.0"
  BYTE_ORDER MSB_FIRST
/end CHARACTERISTIC
```

### Why this exact representation

- **Implicit right-shift per ASAM MCD-2 MC 1.61**: On a `CHARACTERISTIC`,
  `BIT_MASK` masks the raw container integer and right-shifts by the number of
  trailing zero bits in the mask (`(raw & mask) >> tz(mask)`). For any
  single-bit mask (`0x01`, `0x08`, `0x8000`, `0x80000000`, ...), the extracted
  value is always in `{0, 1}`, matching `LowerLimit 0.0`, `UpperLimit 1.0`, and
  `COMPU_VTAB` entries `0 "Off"` / `1 "On"`.
- **No `BIT_OPERATION`**: In ASAM MCD-2 MC 1.61, `BIT_OPERATION` is valid only
  on `MEASUREMENT`, not on `CHARACTERISTIC`.
- **Unsigned container storage**: `XDFFLAG` operates on raw bits; even if the
  XDF `<DEFAULTS>` sets `signed="1"`, flags are emitted with unsigned integer
  types (`UBYTE` / `UWORD` / `ULONG` / `A_UINT64`) so sign-extension never
  corrupts the MSB (e.g., bit 7 of a byte or bit 31 of a 32-bit word). Byte
  order (`MSB_FIRST` / `MSB_LAST`) is preserved from `mmedtypeflags` bit `0x02`
  or `<DEFAULTS lsbfirst>`.
- **`DISCRETE` + `TAB_VERB`**: Calibration tools (CANape, INCA, ASAP2 Studio,
  WinOLS, pyA2L) render a discrete two-state toggle (`Off` / `On`) rather than
  an interpolated numeric slider. `COMPU_VTAB` is emitted lazily only when at
  least one flag is converted.

## 2. Shared-Byte and Shared-Word Bit Masks

ECUs commonly pack up to 8, 16, or 32 independent configuration bits into a
single calibration byte or word.

- **In `xdf2a2l` (`emit.py`)**: All flags in the same byte/word emit the same
  container `Address` with their distinct `BIT_MASK` values. Overlap detection
  computes per-byte bit ownership (accounting for `MSB_FIRST` vs `MSB_LAST` on
  multi-byte containers), so **disjoint flags in the same byte/word are not
  falsely reported as storage conflicts**, while duplicate bit masks,
  cross-width bit collisions (e.g., a 16-bit LE flag overlapping an 8-bit flag
  on the same bit), and flag-vs-constant/table overlaps *are* flagged in
  `DIAGNOSTICS / OVERLAPS`.
- **In `xdf2a2l verify` (`roundtrip.py`)**: Each flag is matched by title,
  address, and `BIT_MASK`, and verified both structurally (`VALUE`, `BIT_MASK`,
  `DISCRETE`, `LowerLimit 0.0`, `UpperLimit 1.0`, unsigned datatype, byte
  order, `TAB_VERB` -> `COMPU_VTAB`) and bit-for-bit against the binary.
- **In Ghidra (`ImportXdfA2L.java` & `VerifyImport.java`)**:
  - The first flag at a shared address creates the container data type (e.g.,
    `byte` / `word` / `dword`); subsequent flags at the same address recognize
    the existing data without overwriting or failing. Same-width sharing yields
    `existing_compatible`; a *wider* second container (e.g., a `word` flag after
    a `byte` flag at the same address) yields `preserved_existing_data` — the
    narrower typed data is preserved as-is and the flag is still labelled and
    commented. Both statuses pass the read-back verification.
  - Each flag attaches its own `IMPORTED` label at the shared address.
  - Each flag appends its `bitmask=0x... (bit N)`, `DISCRETE`, `TAB_VERB`, and
    live decoded memory preview (`value=On/Off (bit=..., mask=0x..., raw=0x...)`)
    to the address's `PLATE` comment without clobbering earlier flags or
    researcher notes (idempotent on re-run).
  - The TSV manifest includes a 16th `bit_mask` column, and `VerifyImport.java`
    confirms every flag's `bitmask=0x...` entry is present in the saved `PLATE`
    comment.

## 3. Unrepresentable Flag Constructs and Manual Workarounds

`xdf2a2l` refuses to emit misleading `CHARACTERISTIC` blocks for flag
constructs that cannot be mapped losslessly to a single-bit ASAP2 `BIT_MASK`.
Each skipped flag is itemized under `UNSUPPORTED` in the conversion report and
causes `xdf2a2l convert` to exit `1` (`INCOMPLETE`).

| Unrepresentable XDF construct | Why it cannot be converted losslessly | How to handle manually |
|---|---|---|
| **Contiguous multi-bit mask** (e.g., `<mask>0x0C</mask>`, `<mask>0x0F</mask>`) | TunerPro treats `XDFFLAG` as a 2-state checkbox that sets or clears *all* mask bits together (`val |= mask` / `val &= ~mask`). ASAP2 `BIT_MASK 0x0C` extracts a multi-bit integer `0..3`, allowing partial bit states (`1`, `2`) that TunerPro never writes and exceeding `0..1` boolean limits. | **Option A (independent bits):** Split the XDF entry into one single-bit `<XDFFLAG>` per bit.<br>**Option B (multi-bit enum/switch):** Redefine it as an `<XDFCONSTANT>` or manually add an A2L `CHARACTERISTIC VALUE` with `BIT_MASK 0x0C`, `LowerLimit 0.0`, `UpperLimit 3.0`, `DISCRETE`, and a custom `COMPU_VTAB` mapping `0 "Off"`, `3 "On"`, and `DEFAULT_VALUE "Partial/Invalid"`. |
| **Non-contiguous / scattered multi-bit mask** (e.g., `<mask>0x05</mask>`, `<mask>0x81</mask>`) | ASAM MCD-2 MC `BIT_MASK` only right-shifts by trailing zeros; it does not compact scattered bits (yielding gaps like `{0, 1, 4, 5}`), and many MCD tools reject non-contiguous masks outright. | **Option A:** Split into separate single-bit `<XDFFLAG>` definitions (one per set bit).<br>**Option B:** Model the entire containing byte/word as a `CHARACTERISTIC VALUE` (no `BIT_MASK`) with a `COMPU_VTAB` listing the valid whole-byte patterns, or represent an atomic multi-bit toggle as an `<XDFPATCH>`. |
| **64-bit mask above bit 31** (`<mask>0x100000000</mask>` on `mmedelementsizebits="64"`) | ASAM MCD-2 MC 1.61 defines `BIT_MASK`'s operand as a 32-bit unsigned `ulong` (`0x00000000..0xFFFFFFFF`); parsers reject masks `> 0xFFFFFFFF`. | Rebase the flag in the XDF (or manually in the A2L) to the 32-bit half containing the bit: set `mmedelementsizebits="32"`, shift the mask right by 32 (`mask >> 32`), and add `+4` to `mmedaddress` for little-endian (`MSB_LAST`) or keep `mmedaddress` unchanged for big-endian (`MSB_FIRST`). |
| **Mask exceeds container width** (e.g., `0x100` on 8-bit) or **zero / missing / malformed / conflicting duplicate `<mask>`** | No valid bit is selected within the declared storage width. | Fix the `<mask>` or `mmedelementsizebits` in the source XDF (e.g., change `mmedelementsizebits="8"` to `"16"` if bit 8 was intended) and re-convert. |
| **Floating-point storage** (`mmedtypeflags` bit `0x10000` or inherited `<DEFAULTS float="1">`) or **multi-cell dimensions** (`mmedrowcount`/`mmedcolcount > 1`) | Bitwise masks are undefined on IEEE-754 floats and `XDFFLAG` is strictly scalar. | Clear the float flag (`0x10000`) and set scalar dimensions (`1x1`) in the XDF, or convert an array of bitfields into individual scalar `<XDFFLAG>` entries at each element's byte address. |
| **Non-identity `<MATH>` on `<XDFFLAG>`** | TunerPro flags have no scaling equation; combining a scaling equation with `TAB_VERB` `0=Off / 1=On` is ambiguous. | Remove the `<MATH>` element if it is a copy-paste artifact, or redefine the parameter as an `<XDFCONSTANT>` if numeric scaling is actually intended. |
| **Active-low / inverted polarity** (e.g., `0 = Enabled`, `1 = Disabled`) | TunerPro `<XDFFLAG>` has no XML polarity attribute; `xdf2a2l` always emits `0 = "Off"`, `1 = "On"`. | Keep the emitted `BIT_MASK` and `CHARACTERISTIC`, and optionally replace `CM_FLAG` in the A2L with a custom `COMPU_METHOD` + `COMPU_VTAB` mapping `0 "Enabled"` and `1 "Disabled"`. |
