# XDF→A2L converter survey (pre-build investigation, 2026-12-17)

Record of existing converters, parsers and Ghidra A2L import tools examined
before building `xdf2a2l`, what was reused, and the format semantics this
converter is built on. Every claim below was verified against primary sources
during the 2026-12-17 investigation session; file:line references are to the
upstream sources as cloned at investigation time.

## 1. Existing tools examined

| Tool | Direction | License | Verdict |
|---|---|---|---|
| [bri3d/a2l2xdf](https://github.com/bri3d/a2l2xdf) | A2L → XDF | **no LICENSE file** | Reverse direction; no code reuse (unlicensed). Used as a *conventions* reference only (its `data_sizes` map, COMPU/axis handling). |
| [RazAlonn/MapPackConverter](https://github.com/RazAlonn/MapPackConverter) | A2L→XDF, A2L→KP, KP→XDF, XDF→KP | MIT (c) 2026 RazAlonn | **Does NOT cover XDF→A2L** — the exact gap this tool fills. `src/MapPackCore/Xdf/XdfReader.cs` (1189 lines) is an excellent encoding of TunerPro XDF dialect semantics; reused as a semantic reference (rewritten in Python, not copied). Its `A2l/` parsers confirmed A2L keyword expectations. |
| [christoph2/pyA2L](https://github.com/christoph2/pyA2L) (`pya2ldb` on PyPI) | A2L parse/validate/export | README says LGPL v3+; pyproject says GPLv2 — treated as copyleft either way | **Not linked, not vendored.** Used as an *external optional validation dependency* (independent parser per the task): `pya2l.api.validate.Validator` + `a2ldb-imex` CLI. Its `pya2l/classes.py` is a full ASAM MCD-2 MC keyword schema (used to derive emission syntax) and its `examples/ASAP2_Demo_V161.a2l` is the official ASAM demo file (syntax ground truth). |
| [CDFN/ghidra-a2l-constants-importer](https://github.com/CDFN/ghidra-a2l-constants-importer) (`A2Load.java`) | A2L → Ghidra labels | **no LICENSE file** | Prior art only; no code reuse (unlicensed). It is label-only (no typed arrays, no axes, no scaling). Our `ghidra/ImportXdfA2L.java` is written fresh and does more (typed arrays, axis arrays, comments). |
| [OpenGK gk-tuner](https://github.com/OpenGK/gk-tuner) | TunerPro XDF editor (GUI) | Apache-2.0 | Community XDF dialect reference **built for the Delta-27 files**. `gktuner/core.py` stride/origin algorithm and type-3 link resolution reused as semantics (rewritten in Python with attribution). |
| TunerPro XDF `datatype`/`unittype` numeric enums | — | — | **No public enum documentation found** (two targeted searches, 2026-12-17). Both reference implementations (MapPackConverter, gk-tuner) ignore these codes and derive storage from `mmedelementsizebits` + `mmedtypeflags` + `DEFAULTS`. We follow that precedent and carry the raw codes through in the sidecar/report *uninterpreted* — we do not invent meanings. |
| ASAM MCD-2 MC standard | — | ASAM members area | Public excerpt PDF (42 pp, keyword table only) downloaded during survey; full normative text not public. Emission syntax instead derived from: official ASAM demo A2L (`ASAP2_Demo_V161.a2l`, bundled in pyA2L), real Bosch EDC16/EDC17 A2Ls (pyA2L `examples/`), and pyA2L's schema-generated `classes.py`. |

**Conclusion:** no existing open-source tool converts XDF→A2L. The direction is
genuinely missing (MapPackConverter covers the other three pairings; a2l2xdf
is the inverse). Building it fresh, reusing documented semantics +
attribution, is the right call — not reinvention, but filling a real gap.

## 2. XDF dialect semantics (verified)

Sources: the Delta-27 files themselves, `MapPackConverter/src/MapPackCore/Xdf/XdfReader.cs`,
`gk-tuner/gktuner/core.py`, and firmware/BIN cross-checks against the pinned
ca654021 image (sha256 `078cd76e…9fe5c`) + the `gklabs-re` annotation ledger
(`ca654021-g5n7ts0b.json`).

- **File prelude**: community XDFs begin with an HTML comment *before*
  `<XDFFORMAT>`; parsers must slice from the first `<XDFFORMAT` byte.
  DOCTYPE/ENTITY are rejected (XXE guard), as a standard XXE/entity-expansion defense.
- **BASEOFFSET**: `file_offset = mmedaddress + base`, `base = offset * (subtract ? -1 : +1)`.
  Delta-27 has `offset=0 subtract=0` ⇒ XDF addresses are BIN file offsets.
- **DEFAULTS** fallbacks: `datasizeinbits`, `sigdigits` (display decimals),
  `outputtype` (1=decimal, 3=hex per gk-tuner; 4=text), `signed`, `lsbfirst`, `float`.
- **mmedtypeflags bits** (MapPackConverter XdfReader.cs:9-13, gk-tuner core.py:196,221):
  `0x01` signed, `0x02` little-endian, `0x04` column-major, `0x10000` float32/64.
  Cell size from `mmedelementsizebits` (8/16/32/64; float only 32/64).
- **Stride/origin algorithm** (ported from gk-tuner core.py:229-244):
  `step = major//8 or element`; `gap = min(|minor//8|, |minor//8 - element|)`;
  `pitch = (line_length-1)*|step| + element + gap`; negative step ⇒ values stored
  descending from `base + (line_length-1)*|step|` (origin_adjust); negative minor
  ⇒ line_stride negated with pitch origin_adjust. Bit-level strides (stride % 8)
  are rejected as unrepresentable.
- **Axis forms** (XDFAXIS children): `EMBEDDEDDATA` (own storage), `LABEL` list
  (text point labels, no storage), or neither (pure index axis).
- **Shared axes — `embedinfo type="3" linkobjid="0x…"`**: the axis takes its
  values from the *linked definition's* z-storage (gk-tuner core.py:341-349,
  360-366 — the axis's own EMBEDDEDDATA type/stride is a vestigial artifact for
  linked axes and must NOT be trusted). Verified against the pinned BIN and
  ledger: e.g. `rpm 16 axis` table z @file `0x8EF8` (16-bit LE, count 16 @0x8EF6)
  decodes to `[420,700,1000,…]` = ledger dt-018 exactly; `load 12 axis` z @0x914E
  = dt-019. Two tables even link each other's z as their axis (voltage-iat ↔ B4EB).
- **Count-prefixed axes**: BIN stores `[count u8|u16][values…]` (ledger dt-018/019/022/025/030);
  XDF axis addresses point at the *first value*, not the count. A2L `AXIS_PTS`
  address = first value; `MaxAxisPoints` carries the count. The BIN count prefix
  itself has no A2L counterpart for standalone AXIS_PTS (noted in report).
- **MATH equations**: `equation` attribute with `VAR id="X"` (also lowercase `x`
  observed). Delta-27 equations are all affine (`X`, `X*32`, `X*0.390625`,
  `X-32768`, `(0.37500 * X)+ -23.62500`, …). Non-affine or externally-referencing
  equations are reported lossy, never silently mis-scaled. Cell-scoped equations
  (MATH row/col attributes, supported by gk-tuner) have no single-COMPU_METHOD
  A2L counterpart → reported lossy.
- **Limits**: table z-axis `min`/`max` (physical, post-conversion); ca652048-style
  constants use `rangelow`/`rangehigh`. Axes carry no limits in the XDF → A2L
  positional limit slots get documented 0/0 placeholders (reported).
- **Categories**: `CATEGORYMEM category="N"` refers to `CATEGORY index="N-1"`
  (verified: ISAPWM table category 17 → index 16 "Engine Speed"; Ghost Cams
  patch category 45 → index 44 "Community Patches"). Mapped to A2L `GROUP`.
- **XDFPATCH / LABEL**: patch recipes and axis text labels have no A2L
  representation → preserved in the sidecar JSON + conversion report (never dropped).
- **REGION**: Delta-27 declares `size="0x7FFFF"` while the actual BIN is
  0x80000 (524288 B) — the XDF value looks like the flash mask, not the size.
  Reported; MEMORY_SEGMENT uses the BIN size when `--bin` is given, else REGION.

## 3. A2L emission conventions (verified)

Sources: `ASAP2_Demo_V161.a2l` (official ASAM demo, in pyA2L examples),
Bosch EDC16/EDC17 A2Ls (pyA2L examples), pyA2L `classes.py` (schema-generated
from the ASAM metamodel), pyA2L `functions.py`/docs.

- Skeleton: `ASAP2_VERSION 1 61` → `/begin PROJECT` → `HEADER`(+VERSION) →
  `/begin MODULE` → `MOD_COMMON` (BYTE_ORDER default) → `MOD_PAR`
  (MEMORY_SEGMENT) → GROUPs → COMPU_METHODs → RECORD_LAYOUTs → AXIS_PTS →
  CHARACTERISTICs.
- **CHARACTERISTIC** positional: `Name "LongIdentifier" TYPE Address
  Deposit MaxDiff Conversion LowerLimit UpperLimit`; the **Deposit slot holds the
  RECORD_LAYOUT name** (confirmed by demo comment and Bosch files). TYPE ∈
  VALUE/CURVE/MAP. Child keywords: FORMAT, BYTE_ORDER, AXIS_DESCR×N,
  EXTENDED_LIMITS (omitted — avoids implying ranges the source never stated).
- **AXIS_DESCR** positional: `STD_AXIS|COM_AXIS InputQuantity Conversion
  MaxAxisPoints LowerLimit UpperLimit` + child `AXIS_PTS_REF <name>` for COM_AXIS.
  Demo: AXIS_DESCR conversion "shall be the same computation as used with the
  input quantity"; MaxAxisPoints "will be overwritten by max number of axis
  points of AXIS_PTS".
- **AXIS_PTS** positional: `Name "LongIdentifier" Address InputQuantity
  DepositAttr MaxDiff Conversion MaxAxisPoints LowerLimit UpperLimit`;
  DepositAttr = a RECORD_LAYOUT covering the axis values (demo pattern:
  `NO_AXIS_PTS_X 1 UBYTE` + `AXIS_PTS_X 2 SBYTE INDEX_DECR DIRECT`; we emit
  value-only layouts `AXIS_PTS_X 1 <DT> INDEX_INCR DIRECT`).
- **RECORD_LAYOUT**: `FNC_VALUES <pos> <DATATYPE> <ROW_DIR|COLUMN_DIR> DIRECT`
  (external axes ⇒ no AXIS_PTS_X/Y entries needed).
- **COMPU_METHOD**: `Name "LongIdentifier" LINEAR|IDENTICAL [Format] [Unit]` +
  `COEFFS_LINEAR a b`. **Coefficient order settled three ways**: pyA2L
  `functions.py:318` (`f(x) = ax + b`, PHYS = f(INT)), pyA2L docs
  ("phys = a*x + b"), and the ASAM demo itself — `COEFFS_LINEAR 2 0` documented
  as "phys = f(int) = 2*int + 0" ⇒ **a = factor, b = offset**. XDF affine
  equation `a*X+b` maps directly.
- **Datatypes**: UBYTE/SBYTE/UWORD/SWORD/ULONG/SLONG/FLOAT32_IEEE/FLOAT64_IEEE;
  **BYTE_ORDER**: MSB_FIRST / MSB_LAST per object (module default documented).
- **GROUP**: `/begin GROUP name "longid"` + `REF_CHARACTERISTIC` block
  (demo pattern) for XDF categories.
- **Comments**: `/* … */` legal (used inline by the ASAM demo). We use them for
  per-definition provenance and lossy-conversion warnings.
- **ANNOTATION** exists for structured descriptions but is omitted in v1
  (descriptions go to comments + sidecar); documented as future work.

## 4. Address translation (verified against firmware)

- XDF addresses = BIN file offsets (BASEOFFSET 0/0 on Delta-27).
- Ghidra convention for this firmware: **CPU = file offset + 0x80000**
  (imported at CPU 0x80000; ledger plate id-001; every imported label follows).
- `--address-base N` emits A2L addresses with N added (0 = file offsets,
  0x80000 = Ghidra/CPU addresses). MEMORY_SEGMENT documents the space.
- Validation: `validate` decodes every definition from the BIN under both the
  XDF interpretation (gk-tuner stride semantics, link resolution) and the
  emitted-A2L interpretation (independent pyA2L parse when available) and
  compares element-wise; bounds/overlap checks included.

## 5. Reuse & attribution summary

- **Semantics reused (rewritten in Python, credited)**: MapPackConverter
  (MIT) XdfReader.cs dialect rules; gk-tuner (Apache-2.0) core.py stride/origin
  + link-resolution algorithms.
- **External tooling (not linked)**: pyA2L (copyleft) as optional independent
  validator; its ASAM demo + Bosch examples as syntax ground truth.
- **Prior art consulted, no code reuse (unlicensed)**: bri3d/a2l2xdf,
  CDFN/ghidra-a2l-constants-importer.
- **This tool**: MIT, Copyright (c) 2026 GKLabs (an independent project, not part of OpenGK; see LICENSE). No firmware, XDF, PROD or Ghidra project
  content is modified by the tool; inputs are opened read-only.
