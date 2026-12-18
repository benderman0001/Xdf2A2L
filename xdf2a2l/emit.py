"""Emit a standards-compliant ASAM MCD-2 MC (A2L) file from the XDF IR.

Design principles:

* **Standards-compliant syntax.** Mandatory positional parameters (such as
  ``LowerLimit`` and ``UpperLimit``) are always emitted; when absent from the
  source XDF, ``0.0 0.0`` placeholders are emitted and logged as ``omitted``.
  ``NO_INPUT_QUANTITY`` is used for calibration-only axes, ``FIX_AXIS`` with
  ``FIX_AXIS_PAR_DIST`` for non-numeric axes, and ASAM ``%<len>.<dec>`` strings
  for ``FORMAT``.
* **No misleading calibration objects.** Definitions that are out-of-bounds of
  the supplied binary, have malformed/negative addresses, have non-contiguous
  storage layouts, or have non-affine / constant (zero-slope) / cell-scoped /
  external-VAR equations are logged and NOT emitted as valid ``CHARACTERISTIC``
  blocks.
* **Provenance in the file.** A header comment states that the A2L was converted
  from a community XDF and is not manufacturer-original.
"""

from __future__ import annotations

import datetime
import math
import re
from dataclasses import dataclass, field
from typing import Optional

from . import __version__
from .equations import Equation, EquationError
from .model import (
    AXIS_INDEX,
    AXIS_UNRESOLVED,
    AxisDef,
    CellType,
    Definition,
    XdfDocument,
    is_single_bit_mask,
)
from .names import NameRegistry, sanitize_identifier

__all__ = ["EmitOptions", "EmitResult", "LogEntry", "emit_a2l", "latin1_replacements"]


# ---------------------------------------------------------------------------
# Options / results
# ---------------------------------------------------------------------------

@dataclass
class EmitOptions:
    project_name: str = "XDF2A2L"
    module_name: str = "CONVERTED"
    address_base: int = 0
    asap2_version: str = "1 61"
    memory_prg_type: str = "CALIBRATION_VARIABLES"
    memory_type: str = "FLASH"
    memory_attribute: str = "INTERN"
    emit_groups: bool = True
    binary: Optional[bytes] = None


@dataclass
class LogEntry:
    severity: str          # info | lossy | unsupported | omitted | rename
    definition: str        # source title ("" for file-level entries)
    detail: str


@dataclass
class EmitResult:
    text: str
    log: list[LogEntry] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# String / number helpers
# ---------------------------------------------------------------------------

_WS = re.compile(r"\s+")


def _clean_text(text: str) -> str:
    return _WS.sub(" ", text or "").strip()


def _sanitize_latin1(text: str) -> str:
    return "".join(ch if ord(ch) <= 0xFF else "?" for ch in text)


def _safe_comment_text(text: str) -> str:
    cleaned = _sanitize_latin1(_clean_text(text))
    return cleaned.replace("*/", "* /")


def _a2l_string(text: str) -> str:
    cleaned = _sanitize_latin1(_clean_text(text))
    cleaned = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + cleaned + '"'


def latin1_replacements(text: str) -> list[str]:
    return sorted({ch for ch in (text or "") if ord(ch) > 0xFF})


def _num(x: float) -> str:
    """Format a finite float for A2L without losing round-trip precision."""
    x = float(x)
    if not math.isfinite(x):
        raise ValueError(f"cannot emit non-finite float {x!r} to A2L")
    if x == int(x) and abs(x) < 1e16:
        return f"{int(x)}.0"
    return repr(x)


# ---------------------------------------------------------------------------
# Conversion + record-layout tables (deduplicated, named)
# ---------------------------------------------------------------------------

@dataclass
class _CompuVtab:
    name: str
    longid: str
    entries: list[tuple[int, str]]


@dataclass
class _Conversion:
    name: str
    kind: str            # IDENTICAL | LINEAR | TAB_VERB
    slope: float
    offset: float
    unit: str
    source_equation: str
    fmt: str = "%10.2"
    compu_tab_ref: Optional[str] = None


class _ConversionTable:
    def __init__(self, registry: NameRegistry, log: list[LogEntry], owner: str):
        self._registry = registry
        self._log = log
        self._owner = owner
        self._by_key: dict[tuple, str] = {}
        self._flag_cm_name: Optional[str] = None
        self.items: list[_Conversion] = []
        self.vtabs: list[_CompuVtab] = []

    def get(self, slope: float, offset: float, unit: str, equation_source: str) -> str:
        clean_unit = _sanitize_latin1(_clean_text(unit))
        key = (float(slope), float(offset), clean_unit)
        existing = self._by_key.get(key)
        if existing:
            return existing
        base = clean_unit or "raw"
        name = self._registry.make(base, prefix="CM_")
        kind = "IDENTICAL" if (slope == 1.0 and offset == 0.0) else "LINEAR"
        self._by_key[key] = name
        self.items.append(
            _Conversion(name=name, kind=kind, slope=slope, offset=offset,
                        unit=clean_unit, source_equation=equation_source)
        )
        return name

    def flag_conversion(self) -> str:
        if self._flag_cm_name is not None:
            return self._flag_cm_name
        vtab_name = self._registry.make("FLAG", prefix="VT_")
        self.vtabs.append(
            _CompuVtab(
                name=vtab_name,
                longid="Boolean flag states (0 = Off, 1 = On)",
                entries=[(0, "Off"), (1, "On")],
            )
        )
        cm_name = self._registry.make("FLAG", prefix="CM_")
        self.items.append(
            _Conversion(
                name=cm_name,
                kind="TAB_VERB",
                slope=1.0,
                offset=0.0,
                unit="",
                source_equation="X",
                fmt="%1.0",
                compu_tab_ref=vtab_name,
            )
        )
        self._flag_cm_name = cm_name
        return cm_name

    def raw_fallback(self, equation_source: str, unit: str) -> str:
        return self.get(1.0, 0.0, unit, equation_source)


@dataclass
class _RecordLayout:
    name: str
    lines: list[str]


class _RecordLayoutTable:
    def __init__(self, registry: NameRegistry):
        self._registry = registry
        self._by_key: dict[tuple, str] = {}
        self.items: list[_RecordLayout] = []

    def _emit(self, key, base, lines):
        existing = self._by_key.get(key)
        if existing:
            return existing
        name = self._registry.make(base)
        self._by_key[key] = name
        self.items.append(_RecordLayout(name=name, lines=lines))
        return name

    def value_layout(self, datatype: str, column_major: bool) -> str:
        direction = "COLUMN_DIR" if column_major else "ROW_DIR"
        return self._emit(
            ("fnc", datatype, direction),
            f"RL_FNC_{datatype}_{direction}",
            [f"FNC_VALUES 1 {datatype} {direction} DIRECT"],
        )

    def axis_layout(self, datatype: str, index_incr: bool) -> str:
        order = "INDEX_INCR" if index_incr else "INDEX_DECR"
        return self._emit(
            ("axis", datatype, order),
            f"RL_AXIS_{datatype}_{order}",
            [f"AXIS_PTS_X 1 {datatype} {order} DIRECT"],
        )


# ---------------------------------------------------------------------------
# The emitter
# ---------------------------------------------------------------------------

class _A2LEmitter:
    def __init__(self, doc: XdfDocument, opts: EmitOptions):
        self.doc = doc
        self.opts = opts
        self.log: list[LogEntry] = []
        self.registry = NameRegistry()
        self.conv = _ConversionTable(self.registry, self.log, "")
        self.layouts = _RecordLayoutTable(self.registry)
        self._axis_pts_by_sig: dict[tuple, str] = {}
        self._char_names: dict[int, str] = {}
        self._pending_axis_pts: list[str] = []
        self._emitted_spans: list[tuple[int, int, str, str, Optional[int], CellType]] = []
        self._emitted_axis_spans: list[tuple[int, int]] = []
        self.stats = {
            "definitions": 0, "characteristics": 0, "flags": 0, "axis_pts": 0,
            "compu_methods": 0, "compu_vtabs": 0, "record_layouts": 0, "groups": 0,
            "lossy": 0, "unsupported": 0, "omitted": 0, "renames": 0,
            "degraded_axes": 0, "unresolved_axes": 0, "overlaps": 0,
        }

    def _log(self, severity: str, definition: str, detail: str) -> None:
        self.log.append(LogEntry(severity=severity, definition=definition, detail=detail))
        if severity in ("lossy", "unsupported", "omitted"):
            self.stats[severity] += 1

    def _check_latin1(self, text: str, owner: str, field_name: str) -> None:
        bad = latin1_replacements(text)
        if bad:
            chars = ", ".join(repr(c) for c in bad)
            self._log("lossy", owner,
                      f"{field_name} contains non-ISO-8859-1 character(s) ({chars}); "
                      "replaced with '?' in A2L string")

    def _resolve_limits(
        self,
        minimum: Optional[float],
        maximum: Optional[float],
        owner: str,
        log_missing: bool = True,
    ) -> tuple[float, float]:
        if minimum is not None and not math.isfinite(minimum):
            minimum = None
        if maximum is not None and not math.isfinite(maximum):
            maximum = None
        if minimum is not None and maximum is not None:
            if minimum > maximum:
                self._log("lossy", owner,
                          f"inverted limits in source XDF (min={minimum} > max={maximum}); "
                          "swapped to satisfy ASAP2 LowerLimit <= UpperLimit")
                return maximum, minimum
            return minimum, maximum
        if minimum is None and maximum is None:
            if log_missing:
                self._log("omitted", owner,
                          "no min/max limits in source XDF; emitted 0.0 0.0 placeholder "
                          "limits to satisfy ASAP2 syntax (not fabricated)")
            return 0.0, 0.0
        if minimum is not None:
            if log_missing:
                self._log("omitted", owner,
                          "no max limit in source XDF; UpperLimit set to LowerLimit "
                          "placeholder to satisfy ASAP2 syntax")
            return minimum, minimum
        assert maximum is not None
        if log_missing:
            self._log("omitted", owner,
                      "no min limit in source XDF; LowerLimit set to UpperLimit "
                      "placeholder to satisfy ASAP2 syntax")
        return maximum, maximum

    def _conversion_for(
        self,
        equation_source: str,
        unit: str,
        owner: str,
        has_cell_scoped: bool = False,
        has_external_var: bool = False,
        allow_fallback: bool = True,
        check_unit_latin1: bool = True,
    ) -> Optional[str]:
        """Return a COMPU_METHOD name for an XDF equation, or None if unrepresentable."""
        if check_unit_latin1:
            self._check_latin1(unit, owner, "unit")
        if has_cell_scoped:
            self._log("lossy", owner,
                      "cell-scoped MATH equations cannot be represented by a single "
                      "COMPU_METHOD; definition/axis not emitted as valid conversion")
            if not allow_fallback:
                return None
            return self.conv.raw_fallback("X", unit)
        if has_external_var:
            self._log("lossy", owner,
                      "MATH <VAR> references an external address/object/non-X variable; "
                      "cannot be represented as a single COMPU_METHOD")
            if not allow_fallback:
                return None
            return self.conv.raw_fallback("X", unit)
        if not equation_source or equation_source.strip() == "":
            return self.conv.raw_fallback("X", unit)
        try:
            affine = Equation(equation_source).affine()
        except EquationError as exc:
            self._log("lossy", owner,
                      f"equation {equation_source!r} is not affine ({exc}); cannot be "
                      "represented as a valid LINEAR COMPU_METHOD")
            if not allow_fallback:
                return None
            return self.conv.raw_fallback(equation_source, unit)
        if affine.slope == 0.0:
            self._log("lossy", owner,
                      f"constant equation {equation_source!r} has slope 0.0; "
                      "COEFFS_LINEAR is non-invertible in ASAP2 and not emitted")
            if not allow_fallback:
                return None
            return self.conv.raw_fallback("X", unit)
        return self.conv.get(affine.slope, affine.offset, unit, equation_source)

    def _emit_axis_pts(
        self, definition: Definition, which: str, axis: AxisDef
    ) -> tuple[Optional[str], Optional[str], Optional[tuple[float, float]]]:
        if not axis.has_numeric_storage:
            return None, None, None
        cell = axis.cell
        address = axis.address
        if cell is None or address is None:  # pragma: no cover
            return None, None, None
        datatype = cell.a2l_datatype()
        if datatype is None:
            self._log("unsupported", definition.title,
                      f"{which}-axis element type ({cell.bits}-bit) has no A2L datatype")
            return None, None, None

        if axis.stride_bytes == cell.size_bytes:
            index_incr = True
            low_addr = address
        elif axis.stride_bytes == -cell.size_bytes:
            index_incr = False
            low_addr = address - (axis.count - 1) * cell.size_bytes
        else:
            self._log("lossy", definition.title,
                      f"{which}-axis is strided (stride {axis.stride_bytes} != +/-{cell.size_bytes}); "
                      "not emitted as a contiguous AXIS_PTS")
            return None, None, None

        if self.opts.binary is not None:
            end = low_addr + axis.count * cell.size_bytes
            if end > len(self.opts.binary) or low_addr < 0:
                self._log("lossy", definition.title,
                          f"{which}-axis storage 0x{low_addr:X}..0x{end:X} is outside the "
                          "binary; AXIS_PTS not emitted")
                return None, None, None

        addr = low_addr + self.opts.address_base
        if addr < 0:
            self._log("unsupported", definition.title,
                      f"{which}-axis effective address {addr} is negative; AXIS_PTS not emitted")
            return None, None, None

        compu = self._conversion_for(
            axis.equation_source, axis.units,
            f"{definition.title} [{which}-axis]",
            has_cell_scoped=axis.has_cell_scoped_equations,
            has_external_var=axis.has_external_var,
            allow_fallback=False,
            check_unit_latin1=False,
        )
        if compu is None:
            return None, None, None

        lo, hi = self._resolve_limits(
            axis.minimum, axis.maximum, f"{definition.title} [{which}-axis]", log_missing=True
        )

        sig = (addr, datatype, axis.count, cell.byte_order(), compu, index_incr, lo, hi)
        if sig in self._axis_pts_by_sig:
            return self._axis_pts_by_sig[sig], compu, (lo, hi)

        layout = self.layouts.axis_layout(datatype, index_incr)
        name = self.registry.make(f"{_safe(definition.title)}_{which}", prefix="AXIS_")

        out = [f"  /begin AXIS_PTS {name}"]
        out.append(f"    {_a2l_string(definition.title + ' ' + which.upper() + '-axis (from ' + axis.origin + ')')}")
        out.append(f"    {addr}  /* address */")
        out.append("    NO_INPUT_QUANTITY  /* inputQuantity */")
        out.append(f"    {layout}  /* depositAttr */")
        out.append("    0  /* maxDiff */")
        out.append(f"    {compu}  /* conversion */")
        out.append(f"    {axis.count}  /* maxAxisPoints */")
        out.append(f"    {_num(lo)}  /* lowerLimit */")
        out.append(f"    {_num(hi)}  /* upperLimit */")
        out.append(f"    BYTE_ORDER {cell.byte_order()}")
        out.append("  /end AXIS_PTS")
        self._pending_axis_pts.append("\n".join(out))
        self._axis_pts_by_sig[sig] = name
        self._emitted_axis_spans.append((addr, addr + axis.count * cell.size_bytes))
        self.stats["axis_pts"] += 1
        return name, compu, (lo, hi)

    def _emit_characteristic(self, definition: Definition) -> str:
        self._check_latin1(definition.title, definition.title, "title")
        datatype = definition.cell.a2l_datatype()
        if datatype is None:
            self._log("unsupported", definition.title,
                      f"element type ({definition.cell.bits}-bit"
                      f"{' float' if definition.cell.is_float else ''}) has no A2L datatype; "
                      "definition skipped")
            return ""
        if not definition.storage_ok:
            self._log("unsupported", definition.title,
                      "value storage could not be located/laid out; definition skipped "
                      "(" + "; ".join(definition.reasons) + ")")
            return ""

        addr = definition.address + self.opts.address_base
        if addr < 0:
            self._log("unsupported", definition.title,
                      f"effective address {addr} is negative; definition skipped")
            return ""

        # Do not emit out-of-bounds definitions as valid calibration objects.
        if self.opts.binary is not None:
            lo_b, hi_b = definition.storage_bounds()
            if lo_b < 0 or hi_b > len(self.opts.binary):
                self._log("lossy", definition.title,
                          f"value storage 0x{lo_b:X}..0x{hi_b:X} is outside the binary "
                          f"({len(self.opts.binary)} bytes); definition skipped")
                return ""

        # Do not emit non-contiguous / negative-stride tables as contiguous RECORD_LAYOUTs.
        if not definition.is_contiguous():
            self._log("lossy", definition.title,
                      f"non-contiguous storage layout (row_stride={definition.row_stride}, "
                      f"col_stride={definition.col_stride}, origin_adjust={definition.origin_adjust}) "
                      "cannot be represented by a contiguous RECORD_LAYOUT; definition skipped")
            return ""

        if definition.is_flag:
            mask = definition.bit_mask
            if (
                mask is None
                or not is_single_bit_mask(mask)
                or mask >= (1 << definition.cell.bits)
                or mask > 0xFFFFFFFF
                or definition.cell.is_float
            ):
                self._log(
                    "unsupported",
                    definition.title,
                    "XDFFLAG mask/storage cannot be represented losslessly as an ASAP2 BIT_MASK; "
                    "definition skipped",
                )
                return ""
            compu = self.conv.flag_conversion()
            char_type = "VALUE"
            layout = self.layouts.value_layout(datatype, False)
            name = self.registry.make(definition.title)
            self._char_names[id(definition)] = name
            definition.a2l_name = name
            definition.compu_method_name = compu
            definition.record_layout_name = layout

            out = [f"  /begin CHARACTERISTIC {name}"]
            out.append(f"    {_a2l_string(definition.title)}")
            out.append("    VALUE  /* type */")
            out.append(f"    {addr}  /* address */")
            out.append(f"    {layout}  /* deposit */")
            out.append("    0  /* maxDiff */")
            out.append(f"    {compu}  /* conversion */")
            out.append("    0.0  /* lowerLimit */")
            out.append("    1.0  /* upperLimit */")
            out.append(f"    BIT_MASK 0x{mask:X}")
            out.append("    DISCRETE")
            out.append('    FORMAT "%1.0"')
            out.append(f"    BYTE_ORDER {definition.cell.byte_order()}")
            out.append("  /end CHARACTERISTIC")
            lo_s, hi_s = definition.storage_bounds()
            self._emitted_spans.append((
                lo_s + self.opts.address_base,
                hi_s + self.opts.address_base,
                definition.title,
                name,
                mask,
                definition.cell,
            ))
            self.stats["characteristics"] += 1
            self.stats["flags"] += 1
            return "\n".join(out)

        # Do not emit definitions with non-affine, zero-slope, cell-scoped, or external-VAR equations.
        compu = self._conversion_for(
            definition.equation_source,
            definition.units,
            definition.title,
            has_cell_scoped=definition.has_cell_scoped_equations,
            has_external_var=definition.has_external_var,
            allow_fallback=False,
        )
        if compu is None:
            return ""

        for reason in definition.reasons:
            if (
                "invalid lower limit" in reason
                or "invalid upper limit" in reason
                or "indexcount" in reason
            ):
                self._log("lossy", definition.title, reason)

        char_type = definition.a2l_type()
        layout = self.layouts.value_layout(datatype, definition.cell.column_major)
        name = self.registry.make(definition.title)
        self._char_names[id(definition)] = name
        definition.a2l_name = name
        definition.compu_method_name = compu
        definition.record_layout_name = layout

        lo, hi = self._resolve_limits(definition.minimum, definition.maximum, definition.title)

        out = [f"  /begin CHARACTERISTIC {name}"]
        out.append(f"    {_a2l_string(definition.title)}")
        out.append(f"    {char_type}  /* type */")
        out.append(f"    {addr}  /* address */")
        out.append(f"    {layout}  /* deposit */")
        out.append("    0  /* maxDiff */")
        out.append(f"    {compu}  /* conversion */")
        out.append(f"    {_num(lo)}  /* lowerLimit */")
        out.append(f"    {_num(hi)}  /* upperLimit */")

        if char_type in ("CURVE", "MAP"):
            if char_type == "CURVE":
                order = ("y",) if definition.cols == 1 else ("x",)
            else:
                order = ("x", "y")
            for which in order:
                axis = definition.axes.get(which)
                if axis is None:
                    count = definition.cols if which == "x" else definition.rows
                    axis = AxisDef(
                        which=which,
                        count=count,
                        source=AXIS_INDEX,
                        notes=["axis omitted in source XDF; synthesized index FIX_AXIS"],
                    )
                out.extend(self._axis_descr(definition, which, axis))

        fmt = self._format_string(definition)
        if fmt:
            out.append(f"    FORMAT {_a2l_string(fmt)}")

        out.append(f"    BYTE_ORDER {definition.cell.byte_order()}")
        out.append("  /end CHARACTERISTIC")
        lo_s, hi_s = definition.storage_bounds()
        self._emitted_spans.append((
            lo_s + self.opts.address_base,
            hi_s + self.opts.address_base,
            definition.title,
            name,
            None,
            definition.cell,
        ))
        self.stats["characteristics"] += 1
        return "\n".join(out)

    def _axis_descr(self, definition: Definition, which: str, axis: AxisDef) -> list[str]:
        self._check_latin1(axis.units, f"{definition.title} [{which}-axis]", "unit")
        pts_name, pts_compu, pts_limits = self._emit_axis_pts(definition, which, axis)
        out = ["    /begin AXIS_DESCR"]
        if pts_name is not None and pts_compu is not None and pts_limits is not None:
            lo, hi = pts_limits
            out.append("      COM_AXIS  /* attribute */")
            out.append("      NO_INPUT_QUANTITY  /* inputQuantity */")
            out.append(f"      {pts_compu}  /* conversion */")
            out.append(f"      {axis.count}  /* maxAxisPoints */")
            out.append(f"      {_num(lo)}  /* lowerLimit */")
            out.append(f"      {_num(hi)}  /* upperLimit */")
            out.append(f"      AXIS_PTS_REF {pts_name}")
        else:
            if axis.has_numeric_storage:
                self.stats["degraded_axes"] += 1
            elif axis.source == AXIS_UNRESOLVED:
                self.stats["unresolved_axes"] += 1
            # FIX_AXIS emits synthetic indices 0..N-1; never apply a raw-byte MATH
            # equation to synthetic indices.
            compu = self.conv.raw_fallback("X", axis.units)
            lo, hi = self._resolve_limits(
                axis.minimum, axis.maximum, f"{definition.title} [{which}-axis]", log_missing=True
            )
            out.append("      FIX_AXIS  /* attribute */")
            out.append("      NO_INPUT_QUANTITY  /* inputQuantity */")
            out.append(f"      {compu}  /* conversion */")
            out.append(f"      {axis.count}  /* maxAxisPoints */")
            out.append(f"      {_num(lo)}  /* lowerLimit */")
            out.append(f"      {_num(hi)}  /* upperLimit */")
            out.append(f"      FIX_AXIS_PAR_DIST 0 1 {axis.count}")
            for note in axis.notes:
                self._log("lossy", definition.title, f"{which}-axis: {note}")
        out.append("    /end AXIS_DESCR")
        return out

    def _format_string(self, definition: Definition) -> str:
        decimals = definition.decimals
        if definition.output_type == 1:
            return f"%10.{decimals}"
        if definition.output_type == 2:
            return "%10.0"
        return ""

    @staticmethod
    def _flag_byte_masks(lo: int, bit_mask: int, cell: CellType) -> dict[int, int]:
        size = cell.size_bytes
        masks: dict[int, int] = {}
        for k in range(size):
            shift = 8 * k if cell.little_endian else 8 * (size - 1 - k)
            bm = (bit_mask >> shift) & 0xFF
            if bm:
                masks[lo + k] = bm
        return masks

    def _detect_overlaps(self) -> None:
        spans = sorted(self._emitted_spans, key=lambda x: (x[0], x[1], x[3]))
        for i in range(len(spans)):
            lo_a, hi_a, title_a, name_a, mask_a, cell_a = spans[i]
            for j in range(i + 1, len(spans)):
                lo_b, hi_b, title_b, name_b, mask_b, cell_b = spans[j]
                if lo_b >= hi_a:
                    break
                if mask_a is not None and mask_b is not None:
                    bm_a = self._flag_byte_masks(lo_a, mask_a, cell_a)
                    bm_b = self._flag_byte_masks(lo_b, mask_b, cell_b)
                    colliding = [
                        (addr, ma & bm_b[addr])
                        for addr, ma in bm_a.items()
                        if addr in bm_b and (ma & bm_b[addr])
                    ]
                    if not colliding:
                        # Intentional shared-byte / shared-word packing of disjoint flags.
                        continue
                    self.stats["overlaps"] += 1
                    if lo_a == lo_b and hi_a == hi_b and mask_a == mask_b:
                        self._log(
                            "info", title_b,
                            f"exact bit-mask alias with {title_a!r} ({name_a} and {name_b} both cover "
                            f"0x{lo_a:X}..0x{hi_a:X} mask=0x{mask_a:X})",
                        )
                    else:
                        self._log(
                            "info", title_b,
                            f"bit-mask overlap with {title_a!r} ({name_a} 0x{lo_a:X}..0x{hi_a:X} "
                            f"mask=0x{mask_a:X} overlaps {name_b} 0x{lo_b:X}..0x{hi_b:X} mask=0x{mask_b:X})",
                        )
                    continue
                self.stats["overlaps"] += 1
                if lo_a == lo_b and hi_a == hi_b:
                    self._log(
                        "info", title_b,
                        f"exact storage alias with {title_a!r} ({name_a} and {name_b} both cover "
                        f"0x{lo_a:X}..0x{hi_a:X})",
                    )
                else:
                    self._log(
                        "info", title_b,
                        f"partial storage overlap with {title_a!r} ({name_a} 0x{lo_a:X}..0x{hi_a:X} "
                        f"overlaps {name_b} 0x{lo_b:X}..0x{hi_b:X})",
                    )

    def _check_region_size(self) -> None:
        if self.opts.binary is None or self.doc.region_size is None:
            return
        bin_len = len(self.opts.binary)
        reg = self.doc.region_size
        if reg == bin_len:
            return
        if reg == bin_len - 1:
            self._log(
                "info", "",
                f"XDF <REGION size=0x{reg:X}> is BIN size - 1 (0x{bin_len:X}); "
                "using actual BIN size for MEMORY_SEGMENT",
            )
        else:
            self._log(
                "info", "",
                f"XDF <REGION size=0x{reg:X}> ({reg} bytes) differs from supplied BIN size "
                f"0x{bin_len:X} ({bin_len} bytes); using actual BIN size for MEMORY_SEGMENT",
            )

    def emit(self) -> EmitResult:
        self._pending_axis_pts = []
        self._emitted_spans = []
        self._emitted_axis_spans = []
        char_blocks: list[str] = []

        for warning in self.doc.warnings:
            self._log("info", "", warning)
        self._check_region_size()
        for tag, title in self.doc.ignored_elements:
            self._log("unsupported", title,
                      f"XDF element <{tag}> has no A2L representation and was not converted")
        for patch in self.doc.patches:
            self._log("lossy", patch.title,
                      f"XDFPATCH ({len(patch.entries)} entr{'y' if len(patch.entries) == 1 else 'ies'}) "
                      "has no A2L representation; preserved in conversion report")

        for definition in self.doc.definitions:
            block = self._emit_characteristic(definition)
            if block:
                char_blocks.append(block)
            self.stats["definitions"] += 1

        self._detect_overlaps()

        project_ident = sanitize_identifier(self.opts.project_name)
        module_ident = sanitize_identifier(self.opts.module_name)

        result_lines: list[str] = []
        result_lines.append(f"ASAP2_VERSION {self.opts.asap2_version}")
        result_lines.extend(self._header_comment())
        result_lines.append(f"/begin PROJECT {project_ident} "
                            f"{_a2l_string(self.doc.title or 'Converted from XDF')}")
        result_lines.append("  /begin HEADER")
        result_lines.append(f"    {_a2l_string('Converted from TunerPro XDF by xdf2a2l ' + __version__)}")
        result_lines.append("    VERSION")
        result_lines.append(f"      {_a2l_string('xdf2a2l ' + __version__)}")
        result_lines.append("    /end HEADER")
        result_lines.append(f"  /begin MODULE {module_ident} "
                            f"{_a2l_string(self.doc.title or '')}")
        result_lines.extend(self._mod_common())
        result_lines.extend(self._mod_par(module_ident))
        result_lines.extend(self._compu_methods())
        result_lines.extend(self._compu_vtabs())
        result_lines.extend(self._record_layouts())
        result_lines.extend(self._pending_axis_pts)
        result_lines.extend(char_blocks)
        if self.opts.emit_groups:
            result_lines.extend(self._groups())
        result_lines.append("  /end MODULE")
        result_lines.append("/end PROJECT")

        self.stats["compu_methods"] = len(self.conv.items)
        self.stats["compu_vtabs"] = len(self.conv.vtabs)
        self.stats["record_layouts"] = len(self.layouts.items)
        self.stats["renames"] = len(self.registry.renames)
        for original, emitted in self.registry.renames:
            self._log("rename", "", f"identifier {original!r} -> {emitted!r}")
        return EmitResult(text="\n".join(result_lines) + "\n",
                          log=self.log, stats=self.stats)

    def _header_comment(self) -> list[str]:
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        base = self.opts.address_base
        return [
            "/*",
            f" * Converted from a TunerPro XDF definition by xdf2a2l {__version__}.",
            f" * Source XDF : {_safe_comment_text(self.doc.path)}",
            f" * XDF title  : {_safe_comment_text(self.doc.title)}",
            f" * XDF author : {_safe_comment_text(self.doc.author or '(not stated)')}",
            f" * Generated  : {now}",
            f" * Addressing : emitted addresses = XDF file offsets + {base} (0x{base:X}).",
            "",
            " * PROVENANCE: this A2L was converted from a COMMUNITY-CREATED XDF. It is",
            " * NOT a manufacturer-original A2L and has NOT been independently verified",
            " * against manufacturer data. Definitions, addresses and conversions are",
            " * reproduced as stated in the source XDF. Lossy/unsupported conversions are",
            " * itemised in the companion conversion report; consult it before use.",
            " */",
        ]

    def _mod_common(self) -> list[str]:
        be = sum(1 for d in self.doc.definitions if d.storage_ok and not d.cell.little_endian)
        le = sum(1 for d in self.doc.definitions if d.storage_ok and d.cell.little_endian)
        default_order = "MSB_LAST" if le > be else "MSB_FIRST"
        return [
            "    /begin MOD_COMMON",
            f"      {_a2l_string('Default byte order; per-object BYTE_ORDER overrides where mixed')}",
            "      ALIGNMENT_BYTE",
            "        1",
            "      ALIGNMENT_WORD",
            "        2",
            "      ALIGNMENT_LONG",
            "        4",
            "      ALIGNMENT_INT64",
            "        8",
            "      ALIGNMENT_FLOAT32_IEEE",
            "        4",
            "      ALIGNMENT_FLOAT64_IEEE",
            "        8",
            "      BYTE_ORDER",
            f"        {default_order}",
            "    /end MOD_COMMON",
        ]

    def _mod_par(self, module_ident: str) -> list[str]:
        base = self.opts.address_base
        if self.opts.binary is not None:
            seg_start = max(0, base)
            seg_end = max(seg_start, len(self.opts.binary) + base)
            seg_addr, seg_size = seg_start, seg_end - seg_start
        else:
            spans: list[tuple[int, int]] = [
                (lo, hi) for lo, hi, _, _, _, _ in self._emitted_spans if lo >= 0
            ]
            spans.extend(
                (lo, hi) for lo, hi in self._emitted_axis_spans if lo >= 0
            )
            if spans:
                seg_addr = min(s for s, _ in spans)
                seg_size = max(e for _, e in spans) - seg_addr
            else:
                seg_addr, seg_size = max(0, base), 0
        seg_name = sanitize_identifier(f"{module_ident}_SEG")
        return [
            "    /begin MOD_PAR",
            f"      {_a2l_string('Memory segment for converted calibration definitions')}",
            "      /begin MEMORY_SEGMENT",
            f"        {seg_name}",
            f"        {_a2l_string('Converter-defined segment (not from source XDF)')}",
            f"        {self.opts.memory_prg_type}  /* prgType */",
            f"        {self.opts.memory_type}  /* memoryType */",
            f"        {self.opts.memory_attribute}  /* attribute */",
            f"        {seg_addr}  /* address */",
            f"        {seg_size}  /* size */",
            "        -1  /* offset_0 */",
            "        -1  /* offset_1 */",
            "        -1  /* offset_2 */",
            "        -1  /* offset_3 */",
            "        -1  /* offset_4 */",
            "      /end MEMORY_SEGMENT",
            "    /end MOD_PAR",
        ]

    def _compu_methods(self) -> list[str]:
        out = []
        for c in self.conv.items:
            out.append(f"    /begin COMPU_METHOD {c.name}")
            if c.kind == "TAB_VERB":
                note = "Boolean flag (0 = Off, 1 = On)"
            elif c.kind == "LINEAR":
                note = f"phys = {c.slope}*int + {c.offset}"
            else:
                note = "phys = int"
            if c.source_equation and c.source_equation != "X":
                note += f"  (XDF equation: {c.source_equation})"
            out.append(f"      {_a2l_string(note)}")
            out.append(f"      {c.kind}  /* conversionType */")
            out.append(f"      {_a2l_string(c.fmt)}  /* format */")
            out.append(f"      {_a2l_string(c.unit)}  /* unit */")
            if c.kind == "LINEAR":
                out.append("      COEFFS_LINEAR")
                out.append(f"        {_num(c.slope)}  /* a */")
                out.append(f"        {_num(c.offset)}  /* b */")
            elif c.kind == "TAB_VERB" and c.compu_tab_ref:
                out.append("      COMPU_TAB_REF")
                out.append(f"        {c.compu_tab_ref}")
            out.append("    /end COMPU_METHOD")
        return out

    def _compu_vtabs(self) -> list[str]:
        out = []
        for vt in self.conv.vtabs:
            out.append(f"    /begin COMPU_VTAB {vt.name}")
            out.append(f"      {_a2l_string(vt.longid)}")
            out.append("      TAB_VERB  /* conversionType */")
            out.append(f"      {len(vt.entries)}  /* numberValuePairs */")
            for val, label in vt.entries:
                out.append(f"      {val} {_a2l_string(label)}")
            out.append("    /end COMPU_VTAB")
        return out

    def _record_layouts(self) -> list[str]:
        out = []
        for rl in self.layouts.items:
            out.append(f"    /begin RECORD_LAYOUT {rl.name}")
            for line in rl.lines:
                out.append(f"      {line}")
            out.append("    /end RECORD_LAYOUT")
        return out

    def _groups(self) -> list[str]:
        by_cat: dict[str, list[str]] = {}
        seen_per_cat: dict[str, set[str]] = {}
        for definition in self.doc.definitions:
            if not definition.a2l_name:
                continue
            cats = definition.categories or ["Uncategorized"]
            for cat in cats:
                seen = seen_per_cat.setdefault(cat, set())
                if definition.a2l_name not in seen:
                    seen.add(definition.a2l_name)
                    by_cat.setdefault(cat, []).append(definition.a2l_name)
        out = []
        for cat, names in by_cat.items():
            gname = self.registry.make(cat, prefix="GRP_")
            self.stats["groups"] += 1
            out.append(f"    /begin GROUP {gname}")
            out.append(f"      {_a2l_string(cat)}")
            out.append("      /begin REF_CHARACTERISTIC")
            for n in names:
                out.append(f"        {n}")
            out.append("      /end REF_CHARACTERISTIC")
            out.append("    /end GROUP")
        return out


def _safe(text: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9_]+", "_", text or "").strip("_")
    if not ident:
        ident = "x"
    if ident[0].isdigit():
        ident = "_" + ident
    return ident[:80]


def emit_a2l(doc: XdfDocument, opts: Optional[EmitOptions] = None) -> EmitResult:
    """Convert a parsed XDF document to A2L text."""
    return _A2LEmitter(doc, opts or EmitOptions()).emit()
