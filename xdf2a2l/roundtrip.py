"""Round-trip verification for :mod:`xdf2a2l`.

Decodes every representable table and axis two ways and compares cell-for-cell
AND structurally:

* Uses a single-pass, string-aware lexer so ``/* ... */`` inside quoted strings
  is never misread as a comment, standard ``//`` line comments are skipped, and
  unterminated quoted strings or block comments raise :class:`A2LParseError`.
* Validates ASAP2_VERSION, PROJECT/MODULE containment, identifier uniqueness,
  GROUP ``REF_CHARACTERISTIC`` targets, and absence of unexpected extra
  CHARACTERISTIC blocks.
* Validates every CHARACTERISTIC type, address, datatype, valid BYTE_ORDER,
  valid RECORD_LAYOUT (position, direction, DIRECT addressing), maxDiff, FORMAT,
  COMPU_METHOD existence/kind/format/unit/coefficients, mandatory
  LowerLimit/UpperLimit presence/ordering/values, and AXIS_DESCR count.
* Validates every AXIS_DESCR and AXIS_PTS metadata field independently of
  decoded bytes (attribute COM_AXIS/FIX_AXIS, NO_INPUT_QUANTITY, maxAxisPoints,
  FIX_AXIS_PAR_DIST parameters, conversion existence/kind/format/unit/
  coefficients, mandatory LowerLimit/UpperLimit, AXIS_PTS address, datatype,
  valid BYTE_ORDER, contiguous unit stride, and INDEX_INCR/DECR).
* Handles IEEE-754 ``NaN`` bit patterns in unprogrammed float flash cleanly when
  both XDF and A2L decode ``NaN`` at identical addresses with identical metadata.
* Never returns PASS when the source XDF has no definitions, when any required
  definition or numeric axis comparison was skipped, or (by default,
  ``strict=True``) when any source XDF axis is unresolved. Non-strict mode
  (``strict=False``) explicitly labels passes with unresolved axes as incomplete.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Optional

from .equations import Equation, EquationError
from .model import (
    AXIS_UNRESOLVED,
    CellType,
    LayoutError,
    decode_flag,
    decode_raw,
    is_single_bit_mask,
)
from .xdf import parse_xdf

__all__ = ["verify_roundtrip", "VerifyReport", "A2LParseError"]


_A2L_DTYPES = {
    "UBYTE": (8, False, False),
    "SBYTE": (8, True, False),
    "UWORD": (16, False, False),
    "SWORD": (16, True, False),
    "ULONG": (32, False, False),
    "SLONG": (32, True, False),
    "A_UINT64": (64, False, False),
    "A_INT64": (64, True, False),
    "FLOAT32_IEEE": (32, False, True),
    "FLOAT64_IEEE": (64, False, True),
}

_VALID_BYTE_ORDERS = ("MSB_FIRST", "MSB_LAST")
_VALID_FNC_DIRECTIONS = ("ROW_DIR", "COLUMN_DIR")
_VALID_AXIS_DIRECTIONS = ("INDEX_INCR", "INDEX_DECR")
_VALID_COMPU_KINDS = ("IDENTICAL", "LINEAR", "TAB_VERB")
_FORMAT_RE = re.compile(r"^%\d+\.\d+$")


def _celltype_from_a2l(datatype: str, byte_order: str) -> Optional[CellType]:
    if byte_order not in _VALID_BYTE_ORDERS:
        return None
    spec = _A2L_DTYPES.get(datatype)
    if spec is None:
        return None
    bits, signed, is_float = spec
    return CellType(
        bits=bits,
        signed=signed,
        is_float=is_float,
        little_endian=(byte_order == "MSB_LAST"),
    )


# ---------------------------------------------------------------------------
# Minimal A2L reader with string-aware lexer and strict block-closure checks
# ---------------------------------------------------------------------------

_LEX_RE = re.compile(
    r'(?P<str>"(?:[^"\\]|\\.)*")'
    r'|(?P<bcmt>/\*.*?\*/)'
    r'|(?P<lcmt>//[^\r\n]*)'
    r'|(?P<unclosed_bcmt>/\*)'
    r'|(?P<unclosed_str>")'
    r'|(?P<tok>[^\s]+)',
    re.DOTALL,
)
_WS_RE = re.compile(r"\s+")


def _norm_title(text: str) -> str:
    cleaned = _WS_RE.sub(" ", text or "").strip()
    return "".join(ch if ord(ch) <= 0xFF else "?" for ch in cleaned)


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for m in _LEX_RE.finditer(text):
        if m.group("unclosed_bcmt") is not None:
            raise A2LParseError("unterminated /* block comment in A2L")
        if m.group("unclosed_str") is not None:
            raise A2LParseError("unterminated string literal in A2L")
        s = m.group("str")
        if s is not None:
            tokens.append(s)
        else:
            t = m.group("tok")
            if t is not None:
                tokens.append(t)
    return tokens


def _unquote(tok: str) -> str:
    if len(tok) >= 2 and tok[0] == '"' and tok[-1] == '"':
        return tok[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return tok


def _to_int(tok: str) -> int:
    try:
        return int(tok, 0)
    except ValueError:
        return int(float(tok))


def _to_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise A2LParseError(f"non-finite numeric token {tok!r}")
    return val


def _is_number(tok: Optional[str]) -> bool:
    if tok is None:
        return False
    try:
        return math.isfinite(float(tok))
    except ValueError:
        return False


class A2LParseError(ValueError):
    """Raised when an A2L file is truncated or syntactically malformed."""


@dataclass
class A2LCompuVtab:
    name: str
    longid: str = ""
    kind: str = ""
    count: int = 0
    entries: dict[int, str] = field(default_factory=dict)
    default_value: Optional[str] = None


@dataclass
class A2LCompuMethod:
    name: str
    longid: str = ""
    kind: str = ""
    format: str = ""
    unit: str = ""
    a: float = 1.0
    b: float = 0.0
    has_coeffs_linear: bool = False
    compu_tab_ref: Optional[str] = None


@dataclass
class A2LRecordLayout:
    name: str
    datatype: Optional[str] = None
    direction: str = ""
    fnc_position: Optional[int] = None
    fnc_addr_mode: str = ""
    axis_datatype: Optional[str] = None
    axis_direction: str = ""
    axis_position: Optional[int] = None
    axis_addr_mode: str = ""


@dataclass
class A2LAxisPts:
    name: str
    longid: str = ""
    address: int = 0
    input_quantity: str = ""
    deposit: str = ""
    max_diff_valid: bool = True
    max_diff_raw: str = "0"
    conversion: str = ""
    count: int = 0
    lower: Optional[float] = None
    upper: Optional[float] = None
    byte_order: str = "MSB_FIRST"


@dataclass
class A2LAxisDescr:
    attribute: str = ""
    input_quantity: str = ""
    conversion: str = ""
    max_axis_points: int = 0
    lower: Optional[float] = None
    upper: Optional[float] = None
    axis_pts_ref: Optional[str] = None
    fix_axis_par_dist: Optional[tuple[int, int, int]] = None
    fix_axis_par_dist_invalid: bool = False


@dataclass
class A2LCharacteristic:
    name: str
    longid: str = ""
    ctype: str = ""
    address: int = 0
    deposit: str = ""
    max_diff_valid: bool = True
    max_diff_raw: str = "0"
    conversion: str = ""
    lower: Optional[float] = None
    upper: Optional[float] = None
    fmt: Optional[str] = None
    byte_order: str = "MSB_FIRST"
    bit_mask: Optional[int] = None
    discrete: bool = False
    axis_descrs: list[A2LAxisDescr] = field(default_factory=list)


@dataclass
class A2LFile:
    default_byte_order: str = "MSB_FIRST"
    saw_asap2_version: bool = False
    asap2_version_valid: bool = False
    saw_project: bool = False
    saw_module: bool = False
    out_of_module_blocks: list[str] = field(default_factory=list)
    duplicate_names: list[tuple[str, str]] = field(default_factory=list)
    compu_methods: dict[str, A2LCompuMethod] = field(default_factory=dict)
    compu_vtabs: dict[str, A2LCompuVtab] = field(default_factory=dict)
    record_layouts: dict[str, A2LRecordLayout] = field(default_factory=dict)
    axis_pts: dict[str, A2LAxisPts] = field(default_factory=dict)
    characteristics: dict[str, A2LCharacteristic] = field(default_factory=dict)
    characteristics_by_name: dict[str, A2LCharacteristic] = field(default_factory=dict)
    characteristics_list: list[A2LCharacteristic] = field(default_factory=list)
    groups: dict[str, list[str]] = field(default_factory=dict)


class _Parser:
    """Sequential token parser for the subset of A2L this tool emits."""

    _KNOWN = ("MOD_COMMON", "CHARACTERISTIC", "AXIS_PTS", "COMPU_METHOD", "COMPU_VTAB", "RECORD_LAYOUT", "GROUP")
    _PASSTHROUGH = ("PROJECT", "MODULE")

    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.pos = 0
        self.file = A2LFile()
        self._open_containers: list[str] = []
        self._seen_char_names: set[str] = set()

    def peek(self, off: int = 0) -> Optional[str]:
        p = self.pos + off
        return self.tokens[p] if p < len(self.tokens) else None

    def advance(self) -> str:
        if self.pos >= len(self.tokens):
            raise A2LParseError("unexpected end of A2L input")
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def at_end(self) -> bool:
        return self.pos >= len(self.tokens)

    def _in_module(self) -> bool:
        return len(self._open_containers) >= 2 and self._open_containers[-2:] == ["PROJECT", "MODULE"]

    def parse(self) -> A2LFile:
        while not self.at_end():
            tok = self.peek()
            if tok == "ASAP2_VERSION":
                self.advance()
                self.file.saw_asap2_version = True
                maj = self.peek(0)
                minor = self.peek(1)
                if _is_number(maj) and _is_number(minor):
                    self.advance()
                    self.advance()
                    self.file.asap2_version_valid = True
            elif tok == "/begin":
                self.advance()
                otype = self.peek()
                if otype is None:
                    raise A2LParseError("dangling /begin at end of A2L input")
                if otype in self._KNOWN:
                    if not self._in_module():
                        self.file.out_of_module_blocks.append(otype)
                    getattr(self, "_parse_" + otype.lower())()
                elif otype in self._PASSTHROUGH:
                    self.advance()
                    self._open_containers.append(otype)
                    if otype == "PROJECT":
                        self.file.saw_project = True
                    elif otype == "MODULE":
                        self.file.saw_module = True
                    if not self.at_end() and self.peek() != "/begin":
                        self.advance()  # name
                    if not self.at_end() and self.peek() != "/begin" and (self.peek() or "").startswith('"'):
                        self.advance()  # LongIdentifier
                else:
                    self._skip_block()
            elif tok == "/end":
                self.advance()
                end_type = self.advance()
                if not self._open_containers or self._open_containers[-1] != end_type:
                    raise A2LParseError(f"unexpected /end {end_type}")
                self._open_containers.pop()
            else:
                self.advance()

        if self._open_containers:
            raise A2LParseError(
                f"unterminated block(s): {', '.join(self._open_containers)}"
            )
        return self.file

    def _skip_block(self) -> None:
        otype = self.advance()
        depth = 1
        while not self.at_end() and depth > 0:
            tok = self.advance()
            if tok == "/begin":
                depth += 1
                self.advance()
            elif tok == "/end":
                depth -= 1
                self.advance()
        if depth != 0:
            raise A2LParseError(f"unterminated /begin {otype} block")

    def _read_limits(self) -> tuple[Optional[float], Optional[float]]:
        vals: list[float] = []
        while len(vals) < 2:
            tok = self.peek()
            if not _is_number(tok):
                break
            vals.append(_to_float(self.advance()))
        lo = vals[0] if len(vals) >= 1 else None
        hi = vals[1] if len(vals) >= 2 else None
        return lo, hi

    def _consume_end(self, expected: str) -> None:
        self.advance()  # /end
        actual = self.advance()
        if actual != expected:
            raise A2LParseError(f"expected /end {expected}, got /end {actual}")

    def _parse_mod_common(self) -> None:
        self.advance()  # MOD_COMMON
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "BYTE_ORDER":
                self.advance()
                self.file.default_byte_order = self.advance()
            elif tok == "/end":
                self._consume_end("MOD_COMMON")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError("unterminated /begin MOD_COMMON block")

    def _parse_characteristic(self) -> None:
        self.advance()  # CHARACTERISTIC
        name = self.advance()
        if name in self._seen_char_names:
            self.file.duplicate_names.append(("CHARACTERISTIC", name))
        self._seen_char_names.add(name)
        ch = A2LCharacteristic(name=name, byte_order=self.file.default_byte_order)
        ch.longid = _unquote(self.advance())
        ch.ctype = self.advance()
        ch.address = _to_int(self.advance())
        ch.deposit = self.advance()
        ch.max_diff_raw = self.advance()
        ch.max_diff_valid = _is_number(ch.max_diff_raw)
        ch.conversion = self.advance()
        ch.lower, ch.upper = self._read_limits()
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "/begin" and self.peek(1) == "AXIS_DESCR":
                self.advance()
                ch.axis_descrs.append(self._parse_axis_descr())
            elif tok == "FORMAT":
                self.advance()
                ch.fmt = _unquote(self.advance())
            elif tok == "BIT_MASK":
                self.advance()
                ch.bit_mask = _to_int(self.advance())
            elif tok == "DISCRETE":
                self.advance()
                ch.discrete = True
            elif tok == "BYTE_ORDER":
                self.advance()
                ch.byte_order = self.advance()
            elif tok == "/end":
                self._consume_end("CHARACTERISTIC")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError(f"unterminated /begin CHARACTERISTIC {name} block")
        self.file.characteristics_list.append(ch)
        self.file.characteristics[ch.longid] = ch
        self.file.characteristics_by_name[ch.name] = ch

    def _parse_axis_descr(self) -> A2LAxisDescr:
        self.advance()  # AXIS_DESCR
        ad = A2LAxisDescr()
        ad.attribute = self.advance()
        ad.input_quantity = self.advance()
        ad.conversion = self.advance()
        ad.max_axis_points = _to_int(self.advance())
        ad.lower, ad.upper = self._read_limits()
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "AXIS_PTS_REF":
                self.advance()
                ad.axis_pts_ref = self.advance()
            elif tok == "FIX_AXIS_PAR_DIST":
                self.advance()
                p1, p2, p3 = self.advance(), self.advance(), self.advance()
                try:
                    ad.fix_axis_par_dist = (_to_int(p1), _to_int(p2), _to_int(p3))
                except ValueError:
                    ad.fix_axis_par_dist_invalid = True
            elif tok == "/end":
                self._consume_end("AXIS_DESCR")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError("unterminated /begin AXIS_DESCR block")
        return ad

    def _parse_axis_pts(self) -> None:
        self.advance()  # AXIS_PTS
        name = self.advance()
        if name in self.file.axis_pts:
            self.file.duplicate_names.append(("AXIS_PTS", name))
        ap = A2LAxisPts(name=name, byte_order=self.file.default_byte_order)
        ap.longid = _unquote(self.advance())
        ap.address = _to_int(self.advance())
        ap.input_quantity = self.advance()
        ap.deposit = self.advance()
        ap.max_diff_raw = self.advance()
        ap.max_diff_valid = _is_number(ap.max_diff_raw)
        ap.conversion = self.advance()
        ap.count = _to_int(self.advance())
        ap.lower, ap.upper = self._read_limits()
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "BYTE_ORDER":
                self.advance()
                ap.byte_order = self.advance()
            elif tok == "FORMAT":
                self.advance()
                self.advance()
            elif tok == "/end":
                self._consume_end("AXIS_PTS")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError(f"unterminated /begin AXIS_PTS {name} block")
        self.file.axis_pts[name] = ap

    def _parse_compu_method(self) -> None:
        self.advance()  # COMPU_METHOD
        name = self.advance()
        if name in self.file.compu_methods:
            self.file.duplicate_names.append(("COMPU_METHOD", name))
        cm = A2LCompuMethod(name=name)
        cm.longid = _unquote(self.advance())
        cm.kind = self.advance()
        cm.format = _unquote(self.advance())
        cm.unit = _unquote(self.advance())
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "COEFFS_LINEAR":
                self.advance()
                cm.a = _to_float(self.advance())
                cm.b = _to_float(self.advance())
                cm.has_coeffs_linear = True
            elif tok == "COMPU_TAB_REF":
                self.advance()
                cm.compu_tab_ref = self.advance()
            elif tok == "/end":
                self._consume_end("COMPU_METHOD")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError(f"unterminated /begin COMPU_METHOD {name} block")
        self.file.compu_methods[name] = cm

    def _parse_compu_vtab(self) -> None:
        self.advance()  # COMPU_VTAB
        name = self.advance()
        if name in self.file.compu_vtabs:
            self.file.duplicate_names.append(("COMPU_VTAB", name))
        vt = A2LCompuVtab(name=name)
        vt.longid = _unquote(self.advance())
        vt.kind = self.advance()
        vt.count = _to_int(self.advance())
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "DEFAULT_VALUE":
                self.advance()
                vt.default_value = _unquote(self.advance())
            elif tok == "/end":
                self._consume_end("COMPU_VTAB")
                closed = True
                break
            elif _is_number(tok):
                in_val = _to_int(self.advance())
                out_str = _unquote(self.advance())
                vt.entries[in_val] = out_str
            else:
                self.advance()
        if not closed:
            raise A2LParseError(f"unterminated /begin COMPU_VTAB {name} block")
        self.file.compu_vtabs[name] = vt

    def _parse_record_layout(self) -> None:
        self.advance()  # RECORD_LAYOUT
        name = self.advance()
        if name in self.file.record_layouts:
            self.file.duplicate_names.append(("RECORD_LAYOUT", name))
        rl = A2LRecordLayout(name=name)
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "FNC_VALUES":
                self.advance()
                pos_tok = self.advance()
                rl.fnc_position = _to_int(pos_tok) if _is_number(pos_tok) else None
                rl.datatype = self.advance()
                rl.direction = self.advance()
                rl.fnc_addr_mode = self.advance()
            elif tok in ("AXIS_PTS_X", "AXIS_PTS_Y", "AXIS_PTS_Z"):
                self.advance()
                pos_tok = self.advance()
                rl.axis_position = _to_int(pos_tok) if _is_number(pos_tok) else None
                rl.axis_datatype = self.advance()
                rl.axis_direction = self.advance()
                rl.axis_addr_mode = self.advance()
            elif tok == "/end":
                self._consume_end("RECORD_LAYOUT")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError(f"unterminated /begin RECORD_LAYOUT {name} block")
        self.file.record_layouts[name] = rl

    def _parse_group(self) -> None:
        self.advance()  # GROUP
        name = self.advance()
        if name in self.file.groups:
            self.file.duplicate_names.append(("GROUP", name))
        _unquote(self.advance())  # LongIdentifier
        refs: list[str] = []
        closed = False
        while not self.at_end():
            tok = self.peek()
            if tok == "/begin" and self.peek(1) == "REF_CHARACTERISTIC":
                self.advance()  # /begin
                self.advance()  # REF_CHARACTERISTIC
                while not self.at_end() and self.peek() != "/end":
                    refs.append(self.advance())
                if self.at_end():
                    raise A2LParseError(f"unterminated /begin REF_CHARACTERISTIC in GROUP {name}")
                self._consume_end("REF_CHARACTERISTIC")
            elif tok == "/begin":
                self.advance()
                self._skip_block()
            elif tok == "/end":
                self._consume_end("GROUP")
                closed = True
                break
            else:
                self.advance()
        if not closed:
            raise A2LParseError(f"unterminated /begin GROUP {name} block")
        self.file.groups[name] = refs


def _parse_a2l(text: str) -> A2LFile:
    return _Parser(_tokenize(text)).parse()


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------

@dataclass
class _CellResult:
    definition: str
    field: str
    expected: object
    actual: object
    detail: str = ""


@dataclass
class VerifyReport:
    ok: bool
    text: str
    stats: dict = field(default_factory=dict)


def _close(a: float, b: float, tol: float) -> bool:
    try:
        return abs(float(a) - float(b)) <= tol
    except (TypeError, ValueError):
        return a == b


def _check_limits(
    problems: list[_CellResult],
    owner: str,
    field_prefix: str,
    actual_lo: Optional[float],
    actual_hi: Optional[float],
    expected_min: Optional[float],
    expected_max: Optional[float],
    tol: float,
) -> None:
    if actual_lo is None or actual_hi is None:
        problems.append(_CellResult(
            owner, f"{field_prefix}limits", "both present",
            f"({actual_lo}, {actual_hi})",
            "mandatory positional LowerLimit/UpperLimit missing",
        ))
        return
    if actual_lo > actual_hi:
        problems.append(_CellResult(
            owner, f"{field_prefix}limits", "lowerLimit <= upperLimit",
            f"({actual_lo}, {actual_hi})",
            "inverted LowerLimit > UpperLimit",
        ))
    if expected_min is not None and expected_max is not None:
        exp_lo, exp_hi = (expected_max, expected_min) if expected_min > expected_max else (expected_min, expected_max)
        if not _close(actual_lo, exp_lo, tol):
            problems.append(_CellResult(owner, f"{field_prefix}lowerLimit", exp_lo, actual_lo))
        if not _close(actual_hi, exp_hi, tol):
            problems.append(_CellResult(owner, f"{field_prefix}upperLimit", exp_hi, actual_hi))
    elif expected_min is not None:
        if not _close(actual_lo, expected_min, tol):
            problems.append(_CellResult(owner, f"{field_prefix}lowerLimit", expected_min, actual_lo))
    elif expected_max is not None:
        if not _close(actual_hi, expected_max, tol):
            problems.append(_CellResult(owner, f"{field_prefix}upperLimit", expected_max, actual_hi))
    else:
        if not (_close(actual_lo, 0.0, tol) and _close(actual_hi, 0.0, tol)):
            problems.append(_CellResult(
                owner, f"{field_prefix}limits", "(0.0, 0.0) placeholder",
                f"({actual_lo}, {actual_hi})",
                "unexpected non-placeholder limits when source XDF omitted limits",
            ))


def _check_compu_method(
    problems: list[_CellResult],
    owner: str,
    field_prefix: str,
    cm: Optional[A2LCompuMethod],
    expected_slope: float,
    expected_offset: float,
    expected_unit: str,
    tol: float,
) -> bool:
    if cm is None:
        return False
    ok = True
    if cm.kind not in _VALID_COMPU_KINDS:
        problems.append(_CellResult(
            owner, f"{field_prefix}conversion.kind", "IDENTICAL|LINEAR", cm.kind,
            "unsupported or invalid COMPU_METHOD conversionType",
        ))
        ok = False
    elif cm.kind == "LINEAR":
        if not cm.has_coeffs_linear:
            problems.append(_CellResult(
                owner, f"{field_prefix}conversion.coeffs", "COEFFS_LINEAR", "missing",
                "LINEAR COMPU_METHOD missing COEFFS_LINEAR",
            ))
            ok = False
        elif cm.a == 0.0:
            problems.append(_CellResult(
                owner, f"{field_prefix}conversion.coeffs", "non-zero slope", "a=0.0",
                "COEFFS_LINEAR slope 0.0 is non-invertible in ASAP2",
            ))
            ok = False
    elif cm.kind == "IDENTICAL" and cm.has_coeffs_linear:
        problems.append(_CellResult(
            owner, f"{field_prefix}conversion.coeffs", "none for IDENTICAL",
            f"a={cm.a} b={cm.b}", "IDENTICAL COMPU_METHOD must not carry COEFFS_LINEAR",
        ))
        ok = False

    if not _FORMAT_RE.match(cm.format):
        problems.append(_CellResult(
            owner, f"{field_prefix}conversion.format", "%<len>.<dec>", cm.format,
            "COMPU_METHOD format is not a valid ASAM format string",
        ))
        ok = False

    if not (_close(cm.a, expected_slope, tol) and _close(cm.b, expected_offset, tol)):
        problems.append(_CellResult(
            owner, f"{field_prefix}conversion",
            f"a={expected_slope} b={expected_offset}",
            f"a={cm.a} b={cm.b}", "A2L COMPU_METHOD coefficients != XDF equation",
        ))
        ok = False

    exp_unit = _norm_title(expected_unit)
    if _norm_title(cm.unit) != exp_unit:
        problems.append(_CellResult(
            owner, f"{field_prefix}conversion.unit", exp_unit, cm.unit,
            "COMPU_METHOD unit != XDF unit",
        ))
        ok = False
    return ok


def verify_roundtrip(
    xdf_path: str,
    a2l_path: str,
    binary: bytes,
    address_base: int = 0,
    tol: float = 1e-6,
    strict: bool = True,
) -> VerifyReport:
    doc = parse_xdf(xdf_path)
    try:
        with open(a2l_path, "r", encoding="latin-1") as fh:
            a2l = _parse_a2l(fh.read())
    except (OSError, A2LParseError, ValueError) as exc:
        msg = f"FAIL - could not parse A2L ({exc})"
        return VerifyReport(
            ok=False,
            text=msg,
            stats={
                "definitions": len(doc.definitions),
                "matched": 0, "value_ok": 0, "value_mismatch": 0,
                "skipped": 0, "axis_ok": 0, "axis_mismatch": 0,
                "axis_skipped": 0, "axis_unresolved": 0,
                "axis_required_skipped": 0, "noncontiguous": 0, "problems": 1,
            },
        )

    problems: list[_CellResult] = []
    notes: list[str] = []

    is_empty_garbage = (
        not a2l.saw_project and not a2l.saw_module
        and not a2l.characteristics_list and bool(doc.definitions)
    )
    if not a2l.saw_asap2_version or not a2l.asap2_version_valid:
        if is_empty_garbage:
            notes.append("A2L missing valid ASAP2_VERSION header")
        else:
            problems.append(_CellResult(
                "(file)", "ASAP2_VERSION", "ASAP2_VERSION <maj> <min>",
                "missing/invalid", "A2L missing valid ASAP2_VERSION header",
            ))

    if not a2l.saw_project or not a2l.saw_module:
        if is_empty_garbage:
            notes.append("A2L missing required PROJECT/MODULE container")
        else:
            problems.append(_CellResult(
                "(file)", "structure", "PROJECT + MODULE",
                f"project={a2l.saw_project} module={a2l.saw_module}",
                "A2L missing required PROJECT/MODULE container",
            ))

    for blk in a2l.out_of_module_blocks:
        problems.append(_CellResult(
            "(file)", "structure", "inside PROJECT/MODULE", blk,
            f"/begin {blk} appears outside PROJECT/MODULE container",
        ))

    for kind, dup_name in a2l.duplicate_names:
        problems.append(_CellResult(
            "(file)", f"duplicate.{kind}", "unique identifier", dup_name,
            f"duplicate {kind} identifier {dup_name!r} in A2L",
        ))

    if a2l.default_byte_order not in _VALID_BYTE_ORDERS:
        problems.append(_CellResult(
            "(file)", "MOD_COMMON.BYTE_ORDER", "MSB_FIRST|MSB_LAST",
            a2l.default_byte_order, "invalid module default BYTE_ORDER",
        ))

    if not doc.definitions:
        problems.append(_CellResult(
            "(file)", "definitions", ">= 1 definition", "0",
            "source XDF contains no convertible definitions; nothing to verify",
        ))

    for gname, refs in a2l.groups.items():
        for ref in refs:
            if ref not in a2l.characteristics_by_name:
                problems.append(_CellResult(
                    gname, "GROUP.REF_CHARACTERISTIC", "existing CHARACTERISTIC",
                    ref, f"GROUP {gname} references undefined CHARACTERISTIC {ref!r}",
                ))

    chars_by_title: dict[str, list[A2LCharacteristic]] = {}
    for ch in a2l.characteristics_list:
        chars_by_title.setdefault(_norm_title(ch.longid), []).append(ch)

    n_char = n_val_ok = n_val_bad = n_skip = n_flags_ok = 0
    n_axis_ok = n_axis_bad = n_axis_skip = n_axis_unresolved = n_axis_req_skip = 0
    n_noncontig = 0
    n_nan_cells = 0

    for defn in doc.definitions:
        candidates = chars_by_title.get(_norm_title(defn.title), [])
        ch: Optional[A2LCharacteristic] = None
        if candidates:
            if defn.is_flag and defn.bit_mask is not None:
                for idx, cand in enumerate(candidates):
                    if (
                        cand.address - address_base == defn.address
                        and cand.bit_mask == defn.bit_mask
                    ):
                        ch = candidates.pop(idx)
                        break
            if ch is None:
                for idx, cand in enumerate(candidates):
                    if cand.address - address_base == defn.address:
                        ch = candidates.pop(idx)
                        break
            if ch is None:
                ch = candidates.pop(0)

        if ch is None:
            problems.append(_CellResult(defn.title, "presence", "emitted",
                                        "missing", "no CHARACTERISTIC with this title"))
            n_skip += 1
            continue
        n_char += 1

        if not defn.storage_ok:
            problems.append(_CellResult(defn.title, "storage", "valid", "invalid",
                                        "; ".join(defn.reasons)))
            n_skip += 1
            continue

        if defn.is_flag:
            mask = defn.bit_mask
            if mask is None or not is_single_bit_mask(mask):
                problems.append(_CellResult(
                    defn.title, "bit_mask", "single-bit mask", mask,
                    "XDFFLAG does not have a valid single-bit mask",
                ))
                n_val_bad += 1
                continue
            if ch.ctype != "VALUE":
                problems.append(_CellResult(defn.title, "type", "VALUE", ch.ctype,
                                            "XDFFLAG must be emitted as CHARACTERISTIC VALUE"))
            if not ch.max_diff_valid:
                problems.append(_CellResult(defn.title, "maxDiff", "numeric", ch.max_diff_raw,
                                            "CHARACTERISTIC maxDiff is not numeric"))
            if ch.fmt is not None and not _FORMAT_RE.match(ch.fmt):
                problems.append(_CellResult(defn.title, "FORMAT", "%<len>.<dec>", ch.fmt,
                                            "CHARACTERISTIC FORMAT is not a valid ASAM format string"))
            _check_limits(problems, defn.title, "", ch.lower, ch.upper, 0.0, 1.0, tol)
            if ch.bit_mask != mask:
                problems.append(_CellResult(
                    defn.title, "bit_mask", f"0x{mask:X}",
                    f"0x{ch.bit_mask:X}" if ch.bit_mask is not None else "missing",
                    "A2L CHARACTERISTIC BIT_MASK != XDF flag <mask>",
                ))
            if not ch.discrete:
                problems.append(_CellResult(
                    defn.title, "discrete", "DISCRETE", "missing",
                    "XDFFLAG CHARACTERISTIC should carry DISCRETE keyword",
                ))
            if ch.byte_order not in _VALID_BYTE_ORDERS:
                problems.append(_CellResult(defn.title, "byte_order", "MSB_FIRST|MSB_LAST",
                                            ch.byte_order, "invalid CHARACTERISTIC BYTE_ORDER"))
            rl = a2l.record_layouts.get(ch.deposit)
            if rl is None or rl.datatype is None:
                problems.append(_CellResult(defn.title, "record_layout", ch.deposit,
                                            "unresolvable", "deposit record layout not found"))
                n_val_bad += 1
                continue
            if rl.direction not in _VALID_FNC_DIRECTIONS or rl.direction != "ROW_DIR":
                problems.append(_CellResult(defn.title, "record_direction", "ROW_DIR",
                                            rl.direction, "invalid FNC_VALUES direction"))
            if rl.fnc_position != 1 or rl.fnc_addr_mode != "DIRECT":
                problems.append(_CellResult(
                    defn.title, "record_layout.fnc_values", "pos=1 addr=DIRECT",
                    f"pos={rl.fnc_position} addr={rl.fnc_addr_mode}",
                    "invalid FNC_VALUES position or addressing mode",
                ))
            cell_b = _celltype_from_a2l(rl.datatype, ch.byte_order)
            if cell_b is None:
                problems.append(_CellResult(defn.title, "datatype", rl.datatype,
                                            f"{rl.datatype}/{ch.byte_order}",
                                            "A2L datatype or byte order not valid"))
                n_val_bad += 1
                continue
            if ch.address - address_base != defn.address:
                problems.append(_CellResult(
                    defn.title, "address", f"0x{defn.address:X}", f"0x{ch.address - address_base:X}",
                    "A2L address (minus base) != XDF address"))
            if (cell_b.bits, cell_b.signed, cell_b.little_endian, cell_b.is_float) != (
                defn.cell.bits, False, defn.cell.little_endian, False
            ):
                problems.append(_CellResult(
                    defn.title, "datatype",
                    f"{defn.cell.bits}bit unsigned le={defn.cell.little_endian}",
                    f"{cell_b.bits}bit signed={cell_b.signed} le={cell_b.little_endian} ({rl.datatype})",
                    "A2L flag datatype/byte-order != XDF flag cell type"))
            cm = a2l.compu_methods.get(ch.conversion)
            vt = None
            if cm is None:
                problems.append(_CellResult(
                    defn.title, "conversion", ch.conversion, "missing",
                    "referenced COMPU_METHOD not found in A2L"))
            else:
                if cm.kind != "TAB_VERB":
                    problems.append(_CellResult(
                        defn.title, "conversion.kind", "TAB_VERB", cm.kind,
                        "XDFFLAG COMPU_METHOD must use TAB_VERB"))
                if not _FORMAT_RE.match(cm.format):
                    problems.append(_CellResult(
                        defn.title, "conversion.format", "%<len>.<dec>", cm.format,
                        "COMPU_METHOD format is not a valid ASAM format string"))
                if cm.has_coeffs_linear:
                    problems.append(_CellResult(
                        defn.title, "conversion.coeffs", "none for TAB_VERB",
                        f"a={cm.a} b={cm.b}", "TAB_VERB COMPU_METHOD must not carry COEFFS_LINEAR"))
                if not cm.compu_tab_ref:
                    problems.append(_CellResult(
                        defn.title, "conversion.compu_tab_ref", "COMPU_VTAB ref", "missing",
                        "TAB_VERB COMPU_METHOD missing COMPU_TAB_REF"))
                else:
                    vt = a2l.compu_vtabs.get(cm.compu_tab_ref)
                    if vt is None:
                        problems.append(_CellResult(
                            defn.title, "compu_vtab", cm.compu_tab_ref, "missing",
                            "referenced COMPU_VTAB not found in A2L"))
                    elif (
                        vt.kind != "TAB_VERB"
                        or vt.count != 2
                        or len(vt.entries) != 2
                        or vt.entries.get(0) != "Off"
                        or vt.entries.get(1) != "On"
                    ):
                        problems.append(_CellResult(
                            defn.title, "compu_vtab", 'TAB_VERB {0: "Off", 1: "On"}',
                            f"kind={vt.kind} count={vt.count} entries={dict(sorted(vt.entries.items()))}",
                            'flag COMPU_VTAB must map 0 -> "Off" and 1 -> "On"'))
            if ch.axis_descrs:
                problems.append(_CellResult(
                    defn.title, "axis_descr_count", 0, len(ch.axis_descrs),
                    "flag VALUE must not carry AXIS_DESCR blocks"))
            try:
                raw_a = decode_raw(binary, defn.address, defn.cell)
                raw_b = decode_raw(binary, ch.address - address_base, cell_b)
                bit_a = decode_flag(raw_a, mask)
                bit_b = decode_flag(raw_b, ch.bit_mask) if (ch.bit_mask and ch.bit_mask > 0) else -1
            except (LayoutError, ValueError) as exc:
                problems.append(_CellResult(defn.title, "values", "decoded flag", "error", str(exc)))
                n_val_bad += 1
                continue
            if bit_a != bit_b or bit_a not in (0, 1):
                problems.append(_CellResult(
                    defn.title, "values", bit_a, bit_b,
                    f"flag bit mismatch at 0x{defn.address:X} (mask=0x{mask:X})",
                ))
                n_val_bad += 1
            else:
                n_val_ok += 1
                n_flags_ok += 1
            continue

        if defn.has_cell_scoped_equations:
            problems.append(_CellResult(defn.title, "equation", "single affine",
                                        "cell-scoped MATH",
                                        "required value comparison skipped (cell-scoped MATH)"))
            notes.append(f"{defn.title}: skipped (cell-scoped MATH equations)")
            n_skip += 1
            continue

        if defn.has_external_var:
            problems.append(_CellResult(defn.title, "equation", "self-cell VAR X",
                                        "external MATH VAR",
                                        "required value comparison skipped (external MATH VAR)"))
            notes.append(f"{defn.title}: skipped (external MATH VAR)")
            n_skip += 1
            continue

        try:
            conv = Equation(defn.equation_source or "X").affine()
        except EquationError as exc:
            problems.append(_CellResult(defn.title, "equation", "affine",
                                        defn.equation_source,
                                        f"required value comparison skipped (non-affine: {exc})"))
            notes.append(f"{defn.title}: skipped (non-affine equation: {exc})")
            n_skip += 1
            continue

        if ch.bit_mask is not None:
            problems.append(_CellResult(
                defn.title, "bit_mask", "absent", f"0x{ch.bit_mask:X}",
                "non-flag CHARACTERISTIC unexpectedly carries BIT_MASK",
            ))
        expected_ctype = defn.a2l_type()
        if ch.ctype != expected_ctype:
            problems.append(_CellResult(defn.title, "type", expected_ctype, ch.ctype,
                                        "CHARACTERISTIC type != XDF dimensions"))

        if not ch.max_diff_valid:
            problems.append(_CellResult(defn.title, "maxDiff", "numeric", ch.max_diff_raw,
                                        "CHARACTERISTIC maxDiff is not numeric"))

        if ch.fmt is not None and not _FORMAT_RE.match(ch.fmt):
            problems.append(_CellResult(defn.title, "FORMAT", "%<len>.<dec>", ch.fmt,
                                        "CHARACTERISTIC FORMAT is not a valid ASAM format string"))

        _check_limits(problems, defn.title, "", ch.lower, ch.upper,
                      defn.minimum, defn.maximum, tol)

        if ch.byte_order not in _VALID_BYTE_ORDERS:
            problems.append(_CellResult(defn.title, "byte_order", "MSB_FIRST|MSB_LAST",
                                        ch.byte_order, "invalid CHARACTERISTIC BYTE_ORDER"))

        rl = a2l.record_layouts.get(ch.deposit)
        if rl is None or rl.datatype is None:
            problems.append(_CellResult(defn.title, "record_layout", ch.deposit,
                                        "unresolvable", "deposit record layout not found"))
            n_val_bad += 1
            continue

        expected_dir = "COLUMN_DIR" if defn.cell.column_major else "ROW_DIR"
        if rl.direction not in _VALID_FNC_DIRECTIONS or rl.direction != expected_dir:
            problems.append(_CellResult(defn.title, "record_direction", expected_dir,
                                        rl.direction, "invalid or mismatched FNC_VALUES direction"))
        if rl.fnc_position != 1 or rl.fnc_addr_mode != "DIRECT":
            problems.append(_CellResult(
                defn.title, "record_layout.fnc_values", "pos=1 addr=DIRECT",
                f"pos={rl.fnc_position} addr={rl.fnc_addr_mode}",
                "invalid FNC_VALUES position or addressing mode",
            ))

        cell_b = _celltype_from_a2l(rl.datatype, ch.byte_order)
        if cell_b is None:
            problems.append(_CellResult(defn.title, "datatype", rl.datatype,
                                        f"{rl.datatype}/{ch.byte_order}",
                                        "A2L datatype or byte order not valid"))
            n_val_bad += 1
            continue

        if ch.address - address_base != defn.address:
            problems.append(_CellResult(
                defn.title, "address", f"0x{defn.address:X}", f"0x{ch.address - address_base:X}",
                "A2L address (minus base) != XDF address"))
        if (cell_b.bits, cell_b.signed, cell_b.little_endian, cell_b.is_float) != \
           (defn.cell.bits, defn.cell.signed, defn.cell.little_endian, defn.cell.is_float):
            problems.append(_CellResult(
                defn.title, "datatype",
                f"{defn.cell.bits}bit signed={defn.cell.signed} le={defn.cell.little_endian}",
                f"{cell_b.bits}bit signed={cell_b.signed} le={cell_b.little_endian} ({rl.datatype})",
                "A2L datatype/byte-order != XDF cell type"))

        cm = a2l.compu_methods.get(ch.conversion)
        cm_ok = False
        if cm is None:
            problems.append(_CellResult(
                defn.title, "conversion", ch.conversion, "missing",
                "referenced COMPU_METHOD not found in A2L"))
        else:
            cm_ok = _check_compu_method(
                problems, defn.title, "", cm, conv.slope, conv.offset, defn.units, tol
            )

        expected_axes_order: tuple[str, ...] = ()
        if expected_ctype == "CURVE":
            expected_axes_order = ("y",) if defn.cols == 1 else ("x",)
        elif expected_ctype == "MAP":
            expected_axes_order = ("x", "y")
        if len(ch.axis_descrs) != len(expected_axes_order):
            problems.append(_CellResult(
                defn.title, "axis_descr_count", len(expected_axes_order), len(ch.axis_descrs),
                f"{expected_ctype} requires {len(expected_axes_order)} AXIS_DESCR block(s)"))

        if not defn.is_contiguous():
            n_noncontig += 1
            problems.append(_CellResult(
                defn.title, "layout", "contiguous",
                f"row_stride={defn.row_stride} col_stride={defn.col_stride} origin_adjust={defn.origin_adjust}",
                "non-contiguous strided XDF layout cannot be represented by simple RECORD_LAYOUT",
            ))

        # Value comparison over the model's grid.
        elem = defn.cell.size_bytes
        rows, cols = defn.rows, defn.cols
        base_b = ch.address - address_base
        direction = rl.direction
        bad_cells = 0
        first_bad: Optional[str] = None
        eq_a = Equation(defn.equation_source or "X")
        for r in range(rows):
            for c in range(cols):
                off_a = defn.offset(r, c)
                if direction == "COLUMN_DIR":
                    off_b = base_b + (c * rows + r) * elem
                else:
                    off_b = base_b + (r * cols + c) * elem
                try:
                    raw_a = decode_raw(binary, off_a, defn.cell)
                    raw_b = decode_raw(binary, off_b, cell_b)
                    if (
                        defn.cell.is_float and cell_b.is_float and cm_ok
                        and math.isnan(raw_a) and math.isnan(raw_b)
                    ):
                        n_nan_cells += 1
                        continue
                    phys_a = eq_a(raw_a)
                    phys_b = (cm.a * raw_b + cm.b) if cm else float(raw_b)
                except (LayoutError, EquationError) as exc:
                    bad_cells += 1
                    if first_bad is None:
                        first_bad = f"({r},{c}) decode error: {exc}"
                    continue
                if not _close(phys_a, phys_b, tol):
                    bad_cells += 1
                    if first_bad is None:
                        first_bad = (f"({r},{c}) XDF={phys_a!r} A2L={phys_b!r} "
                                     f"(offA=0x{off_a:X} offB=0x{off_b:X})")
        if bad_cells:
            problems.append(_CellResult(
                defn.title, "values", f"{rows*cols - bad_cells}/{rows*cols} match",
                f"{bad_cells} mismatch", first_bad or ""))
            n_val_bad += 1
        else:
            n_val_ok += 1

        # Axis validation: check ALL AXIS_DESCR and AXIS_PTS metadata independently of decoded bytes.
        for idx, side in enumerate(expected_axes_order):
            axis = defn.axes.get(side)
            expected_count = defn.cols if side == "x" else defn.rows
            if idx >= len(ch.axis_descrs):
                problems.append(_CellResult(defn.title, f"axis[{side}]", "AXIS_DESCR",
                                            "missing", "AXIS_DESCR missing"))
                n_axis_bad += 1
                continue
            ad = ch.axis_descrs[idx]

            # Validate AXIS_DESCR metadata regardless of numeric/non-numeric storage.
            if ad.input_quantity != "NO_INPUT_QUANTITY":
                problems.append(_CellResult(
                    defn.title, f"axis_descr[{side}].inputQuantity",
                    "NO_INPUT_QUANTITY", ad.input_quantity,
                    "AXIS_DESCR InputQuantity must be NO_INPUT_QUANTITY",
                ))
            if ad.max_axis_points != expected_count:
                problems.append(_CellResult(
                    defn.title, f"axis_descr[{side}].maxAxisPoints",
                    expected_count, ad.max_axis_points,
                    "AXIS_DESCR MaxAxisPoints != XDF axis count",
                ))
            ad_cm = a2l.compu_methods.get(ad.conversion)
            if ad_cm is None:
                problems.append(_CellResult(
                    defn.title, f"axis_descr[{side}].conversion", ad.conversion, "missing",
                    "AXIS_DESCR references missing COMPU_METHOD",
                ))
            _check_limits(
                problems, defn.title, f"axis_descr[{side}].",
                ad.lower, ad.upper,
                axis.minimum if axis is not None else None,
                axis.maximum if axis is not None else None,
                tol,
            )

            if axis is None or not axis.has_numeric_storage:
                if ad.attribute != "FIX_AXIS":
                    problems.append(_CellResult(
                        defn.title, f"axis_descr[{side}].attribute", "FIX_AXIS", ad.attribute,
                        "non-numeric axis must use FIX_AXIS",
                    ))
                if ad.fix_axis_par_dist_invalid or ad.fix_axis_par_dist != (0, 1, expected_count):
                    problems.append(_CellResult(
                        defn.title, f"axis_descr[{side}].FIX_AXIS_PAR_DIST",
                        f"(0, 1, {expected_count})", ad.fix_axis_par_dist,
                        "FIX_AXIS missing or mismatched FIX_AXIS_PAR_DIST",
                    ))
                if ad_cm is not None:
                    _check_compu_method(
                        problems, defn.title, f"axis_descr[{side}].",
                        ad_cm, 1.0, 0.0, axis.units if axis is not None else "", tol,
                    )
                if axis is not None and axis.source == AXIS_UNRESOLVED:
                    n_axis_unresolved += 1
                    notes.append(
                        f"{defn.title} [{side}-axis]: unresolved in source XDF "
                        f"({'; '.join(axis.notes) or 'FIX_AXIS placeholder'})"
                    )
                    if strict:
                        problems.append(_CellResult(
                            defn.title, f"axis[{side}].source", "resolved numeric",
                            "unresolved", "strict mode rejects unresolved XDF axes",
                        ))
                        n_axis_req_skip += 1
                else:
                    n_axis_skip += 1
                continue

            # Numeric axis: must be COM_AXIS with valid AXIS_PTS_REF.
            if ad.attribute != "COM_AXIS":
                problems.append(_CellResult(
                    defn.title, f"axis_descr[{side}].attribute", "COM_AXIS", ad.attribute,
                    "numeric axis must use COM_AXIS",
                ))
                n_axis_bad += 1
                continue

            axis_addr = axis.address
            axis_cell = axis.cell
            if axis_addr is None or axis_cell is None:  # pragma: no cover
                n_axis_req_skip += 1
                continue

            if not ad.axis_pts_ref:
                problems.append(_CellResult(defn.title, f"axis[{side}]", "AXIS_PTS_REF",
                                            "missing", "COM_AXIS missing AXIS_PTS_REF"))
                n_axis_bad += 1
                continue
            ap = a2l.axis_pts.get(ad.axis_pts_ref)
            if ap is None:
                problems.append(_CellResult(defn.title, f"axis[{side}]", ad.axis_pts_ref,
                                            "missing", "AXIS_PTS_REF target not found"))
                n_axis_bad += 1
                continue

            # Independently verify all AXIS_PTS metadata before comparing bytes.
            axis_meta_ok = True
            if abs(axis.stride_bytes) != axis_cell.size_bytes:
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].stride",
                    f"+/-{axis_cell.size_bytes}", axis.stride_bytes,
                    "non-contiguous strided XDF axis cannot be represented by contiguous AXIS_PTS",
                ))
                axis_meta_ok = False
            if ap.input_quantity != "NO_INPUT_QUANTITY":
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].inputQuantity",
                    "NO_INPUT_QUANTITY", ap.input_quantity,
                    "AXIS_PTS InputQuantity must be NO_INPUT_QUANTITY",
                ))
                axis_meta_ok = False
            if not ap.max_diff_valid:
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].maxDiff", "numeric", ap.max_diff_raw,
                    "AXIS_PTS maxDiff is not numeric",
                ))
                axis_meta_ok = False
            if ap.count != axis.count:
                problems.append(_CellResult(defn.title, f"axis[{side}].count", axis.count,
                                            ap.count, "AXIS_PTS MaxAxisPoints != XDF axis count"))
                axis_meta_ok = False

            _check_limits(
                problems, defn.title, f"axis_pts[{side}].",
                ap.lower, ap.upper, axis.minimum, axis.maximum, tol,
            )

            if ap.byte_order not in _VALID_BYTE_ORDERS:
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].byte_order", "MSB_FIRST|MSB_LAST",
                    ap.byte_order, "invalid AXIS_PTS BYTE_ORDER",
                ))
                axis_meta_ok = False

            expected_axis_dir = "INDEX_DECR" if axis.stride_bytes < 0 else "INDEX_INCR"
            expected_low_addr = (
                axis_addr - (axis.count - 1) * axis_cell.size_bytes
                if axis.stride_bytes < 0 else axis_addr
            )
            if ap.address - address_base != expected_low_addr:
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].address",
                    f"0x{expected_low_addr:X}", f"0x{ap.address - address_base:X}",
                    "AXIS_PTS address (minus base) != XDF axis address",
                ))
                axis_meta_ok = False

            rl_axis = a2l.record_layouts.get(ap.deposit)
            if rl_axis is None or rl_axis.axis_datatype is None:
                problems.append(_CellResult(defn.title, f"axis[{side}].deposit", ap.deposit,
                                            "unresolvable", "AXIS_PTS deposit layout not found"))
                n_axis_bad += 1
                continue
            if rl_axis.axis_direction not in _VALID_AXIS_DIRECTIONS or rl_axis.axis_direction != expected_axis_dir:
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].direction", expected_axis_dir,
                    rl_axis.axis_direction, "invalid or mismatched AXIS_PTS index direction",
                ))
                axis_meta_ok = False
            if rl_axis.axis_position != 1 or rl_axis.axis_addr_mode != "DIRECT":
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].record_layout", "pos=1 addr=DIRECT",
                    f"pos={rl_axis.axis_position} addr={rl_axis.axis_addr_mode}",
                    "invalid AXIS_PTS_X position or addressing mode",
                ))
                axis_meta_ok = False

            cell_axis_b = _celltype_from_a2l(rl_axis.axis_datatype, ap.byte_order)
            if cell_axis_b is None:
                problems.append(_CellResult(defn.title, f"axis[{side}]", "valid datatype/byte_order",
                                            f"{rl_axis.axis_datatype}/{ap.byte_order}",
                                            "axis datatype or byte order not valid"))
                n_axis_bad += 1
                continue
            if (cell_axis_b.bits, cell_axis_b.signed, cell_axis_b.little_endian, cell_axis_b.is_float) != \
               (axis_cell.bits, axis_cell.signed, axis_cell.little_endian, axis_cell.is_float):
                problems.append(_CellResult(
                    defn.title, f"axis_pts[{side}].datatype",
                    f"{axis_cell.bits}bit signed={axis_cell.signed} le={axis_cell.little_endian}",
                    f"{cell_axis_b.bits}bit signed={cell_axis_b.signed} le={cell_axis_b.little_endian}",
                    "AXIS_PTS datatype/byte-order != XDF axis cell type",
                ))
                axis_meta_ok = False

            cm_axis = a2l.compu_methods.get(ap.conversion)
            if cm_axis is None:
                problems.append(_CellResult(defn.title, f"axis[{side}].conversion", ap.conversion,
                                            "missing", "AXIS_PTS COMPU_METHOD not found"))
                n_axis_bad += 1
                continue

            if axis.has_cell_scoped_equations:
                problems.append(_CellResult(
                    defn.title, f"axis[{side}].equation", "single affine", "cell-scoped MATH",
                    "required axis comparison skipped (cell-scoped MATH)",
                ))
                n_axis_req_skip += 1
                continue

            if axis.has_external_var:
                problems.append(_CellResult(
                    defn.title, f"axis[{side}].equation", "self-cell VAR X", "external MATH VAR",
                    "required axis comparison skipped (external MATH VAR)",
                ))
                n_axis_req_skip += 1
                continue

            try:
                eq_axis_a = Equation(axis.equation_source or "X")
                conv_axis = eq_axis_a.affine()
            except EquationError as exc:
                problems.append(_CellResult(
                    defn.title, f"axis[{side}].equation", "affine", axis.equation_source,
                    f"required axis comparison skipped (non-affine: {exc})",
                ))
                n_axis_req_skip += 1
                continue

            cm_axis_ok = _check_compu_method(
                problems, defn.title, f"axis_pts[{side}].",
                cm_axis, conv_axis.slope, conv_axis.offset, axis.units, tol,
            )
            if not cm_axis_ok:
                axis_meta_ok = False
            if ad_cm is not None and not _check_compu_method(
                problems, defn.title, f"axis_descr[{side}].",
                ad_cm, conv_axis.slope, conv_axis.offset, axis.units, tol,
            ):
                axis_meta_ok = False

            elem_axis = cell_axis_b.size_bytes
            is_decr = (rl_axis.axis_direction == "INDEX_DECR")
            bad = 0
            for i in range(axis.count):
                off_a = axis_addr + i * axis.stride_bytes
                mem_idx = (ap.count - 1 - i) if is_decr else i
                off_b = (ap.address - address_base) + mem_idx * elem_axis
                try:
                    raw_a = decode_raw(binary, off_a, axis_cell)
                    raw_b = decode_raw(binary, off_b, cell_axis_b)
                    if (
                        axis_cell.is_float and cell_axis_b.is_float and cm_axis_ok
                        and math.isnan(raw_a) and math.isnan(raw_b)
                    ):
                        n_nan_cells += 1
                        continue
                    va = eq_axis_a(raw_a)
                    vb = cm_axis.a * raw_b + cm_axis.b
                except (LayoutError, EquationError):
                    bad += 1
                    continue
                if not _close(va, vb, tol):
                    bad += 1
            if bad:
                problems.append(_CellResult(defn.title, f"axis[{side}]",
                                            f"{axis.count - bad}/{axis.count} match",
                                            f"{bad} mismatch", ""))
                n_axis_bad += 1
            elif not axis_meta_ok:
                n_axis_bad += 1
            else:
                n_axis_ok += 1

    # Flag any extra/unmatched CHARACTERISTICs present in the A2L.
    for remaining in chars_by_title.values():
        for extra in remaining:
            problems.append(_CellResult(
                extra.longid or extra.name, "extra_characteristic", "absent",
                extra.name, f"unexpected CHARACTERISTIC {extra.name!r} in A2L with no matching XDF definition",
            ))

    if n_nan_cells:
        notes.append(f"{n_nan_cells} IEEE-754 NaN float cell(s) in binary matched identically on both sides")

    # Never return PASS when nothing was verified or required comparisons were skipped.
    ok = (not problems) and (n_skip == 0) and (n_axis_req_skip == 0) and (n_val_ok > 0)
    lines: list[str] = []
    lines.append("xdf2a2l round-trip verification")
    lines.append("===============================")
    lines.append(f"XDF:  {xdf_path}")
    lines.append(f"A2L:  {a2l_path}")
    lines.append(f"BIN:  {len(binary)} bytes, address_base=0x{address_base:X}, tol={tol}")
    lines.append("")
    lines.append(f"Definitions:            {len(doc.definitions)}")
    lines.append(f"Matched characteristics:{n_char}")
    lines.append(f"Value-compare OK:       {n_val_ok}")
    lines.append(f"Value-compare mismatch: {n_val_bad}")
    lines.append(f"Skipped (required):     {n_skip}")
    lines.append(f"Axis OK:                {n_axis_ok}")
    lines.append(f"Axis mismatch:          {n_axis_bad}")
    lines.append(f"Axis skipped (non-num): {n_axis_skip}")
    lines.append(f"Axis unresolved (XDF):  {n_axis_unresolved}")
    lines.append(f"Axis skipped (req):     {n_axis_req_skip}")
    lines.append(f"Non-contiguous layouts: {n_noncontig} (simple RECORD_LAYOUT cannot express these)")
    lines.append("")
    if notes:
        lines.append("NOTES")
        lines.append("-----")
        for nt in notes:
            lines.append(f"  - {nt}")
        lines.append("")
    if problems:
        lines.append(f"MISMATCHES ({len(problems)})")
        lines.append("----------")
        for p in problems:
            lines.append(f"  [{p.field}] {p.definition}: expected {p.expected!r}, "
                         f"got {p.actual!r}")
            if p.detail:
                lines.append(f"      {p.detail}")
        lines.append("")
    if ok and n_axis_unresolved > 0:
        lines.append("RESULT: PASS (incomplete - unresolved XDF axes allowed; see NOTES)")
    elif ok:
        lines.append("RESULT: PASS - A2L decodes identically to XDF+BIN")
    else:
        lines.append("RESULT: FAIL - see mismatches above")
    stats = {
        "definitions": len(doc.definitions),
        "matched": n_char,
        "value_ok": n_val_ok,
        "flags_ok": n_flags_ok,
        "value_mismatch": n_val_bad,
        "skipped": n_skip,
        "axis_ok": n_axis_ok,
        "axis_mismatch": n_axis_bad,
        "axis_skipped": n_axis_skip,
        "axis_unresolved": n_axis_unresolved,
        "axis_required_skipped": n_axis_req_skip,
        "noncontiguous": n_noncontig,
        "problems": len(problems),
    }
    return VerifyReport(ok=ok, text="\n".join(lines), stats=stats)