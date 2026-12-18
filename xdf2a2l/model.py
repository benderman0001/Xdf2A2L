"""In-memory model of a parsed XDF definition file.

This module defines the intermediate representation (IR) that the XDF parser
produces and the A2L emitter consumes, plus the storage-layout arithmetic that
turns an XDF ``EMBEDDEDDATA`` element into concrete byte addresses.

The layout arithmetic (stride / pitch / origin adjustment, row vs column
direction, signedness, byte order) follows the algorithm in the gk-tuner
project (https://github.com/OpenGK/gk-tuner, Apache-2.0), ``gktuner/core.py``.
See ``THIRD_PARTY_NOTICES.md`` and ``docs/SURVEY.md`` for attribution.

Nothing in this module reads or writes files; it is pure data + arithmetic so
it is trivially unit-testable.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

__all__ = [
    "CellType",
    "AxisDef",
    "Definition",
    "XdfDocument",
    "PatchEntry",
    "XdfPatch",
    "LayoutError",
    "compute_layout",
    "cell_offset",
    "decode_raw",
    "is_single_bit_mask",
    "is_contiguous_mask",
    "bit_mask_shift",
    "decode_flag",
]


class LayoutError(ValueError):
    """Raised when an XDF storage layout cannot be represented or decoded."""


# ---------------------------------------------------------------------------
# Element type
# ---------------------------------------------------------------------------

#: Bits in the XDF ``mmedtypeflags`` field (matches gk-tuner / MapPackConverter).
FLAG_SIGNED = 0x0001       # value is signed
FLAG_LITTLE_ENDIAN = 0x0002  # lsb-first (little-endian) byte order
FLAG_COLUMN_MAJOR = 0x0004   # column-major storage
FLAG_FLOAT = 0x10000         # element is an IEEE float (32 or 64 bit)

#: The only flag bits gk-tuner accepts; anything else is unsupported.
_SUPPORTED_FLAGS_MASK = FLAG_SIGNED | FLAG_LITTLE_ENDIAN | FLAG_COLUMN_MAJOR | FLAG_FLOAT


@dataclass(frozen=True)
class CellType:
    """How a single stored element is laid out in the binary."""

    bits: int
    signed: bool = False
    little_endian: bool = False
    is_float: bool = False
    column_major: bool = False

    @property
    def size_bytes(self) -> int:
        return self.bits // 8

    @classmethod
    def from_flags(cls, bits: int, flags: int) -> "CellType":
        return cls(
            bits=bits,
            signed=bool(flags & FLAG_SIGNED),
            little_endian=bool(flags & FLAG_LITTLE_ENDIAN),
            is_float=bool(flags & FLAG_FLOAT),
            column_major=bool(flags & FLAG_COLUMN_MAJOR),
        )

    def a2l_datatype(self) -> Optional[str]:
        """Map to an ASAP2 ``Datatype`` keyword, or ``None`` if unrepresentable."""
        if self.is_float:
            return {32: "FLOAT32_IEEE", 64: "FLOAT64_IEEE"}.get(self.bits)
        return {
            (8, False): "UBYTE",
            (8, True): "SBYTE",
            (16, False): "UWORD",
            (16, True): "SWORD",
            (32, False): "ULONG",
            (32, True): "SLONG",
            (64, False): "A_UINT64",
            (64, True): "A_INT64",
        }.get((self.bits, self.signed))

    def byte_order(self) -> str:
        """ASAP2 ``BYTE_ORDER`` value for this element."""
        return "MSB_LAST" if self.little_endian else "MSB_FIRST"

    def struct_code(self) -> str:
        """A :mod:`struct` format character for raw (unconverted) decoding."""
        if self.is_float:
            endian = "<" if self.little_endian else ">"
            return endian + {32: "f", 64: "d"}[self.bits]
        endian = "<" if self.little_endian else ">"
        return endian + ("b" if self.signed else "B") if self.bits == 8 else \
               endian + ("h" if self.signed else "H") if self.bits == 16 else \
               endian + ("i" if self.signed else "I") if self.bits == 32 else \
               endian + ("q" if self.signed else "Q")


# ---------------------------------------------------------------------------
# Bit-mask helpers (XDFFLAG / ASAP2 BIT_MASK)
# ---------------------------------------------------------------------------

def is_single_bit_mask(mask: int) -> bool:
    """Return True iff ``mask`` has exactly one bit set (power of two)."""
    return mask > 0 and (mask & (mask - 1)) == 0


def bit_mask_shift(mask: int) -> int:
    """Number of trailing zero bits in a positive ``mask`` (ASAP2 right-shift)."""
    if mask <= 0:
        raise ValueError(f"bit mask must be positive, got {mask}")
    return (mask & -mask).bit_length() - 1


def is_contiguous_mask(mask: int) -> bool:
    """Return True iff all set bits in ``mask`` form a single contiguous run."""
    if mask <= 0:
        return False
    shifted = mask >> bit_mask_shift(mask)
    return (shifted & (shifted + 1)) == 0


def decode_flag(raw: int, mask: int) -> int:
    """Extract a masked value per ASAM MCD-2 MC ``BIT_MASK`` semantics."""
    return (raw & mask) >> bit_mask_shift(mask)


# ---------------------------------------------------------------------------
# Storage layout arithmetic
# ---------------------------------------------------------------------------

def compute_layout(
    bits: int,
    flags: int,
    rows: int,
    cols: int,
    major_stride_bits: int,
    minor_stride_bits: int,
) -> tuple[int, int, int]:
    """Compute ``(row_stride, col_stride, origin_adjust)`` in *bytes*.

    ``offset(row, col) = address + origin_adjust + row*row_stride +
    col*col_stride``.

    Raises :class:`LayoutError` for layouts that are unrepresentable
    (bit-level strides, overlapping elements, unsupported sizes/flags).
    """
    if flags & ~_SUPPORTED_FLAGS_MASK:
        raise LayoutError(f"unsupported data flags 0x{flags:X}")
    if bits not in (8, 16, 32, 64) or (flags & FLAG_FLOAT and bits not in (32, 64)):
        raise LayoutError(f"unsupported element storage size {bits} bits")
    if major_stride_bits % 8 or minor_stride_bits % 8:
        raise LayoutError("bit-level strides are not representable")

    element = bits // 8
    step = (major_stride_bits // 8) or element
    gap_setting = minor_stride_bits // 8
    column_major = bool(flags & FLAG_COLUMN_MAJOR)
    line_count, line_length = (cols, rows) if column_major else (rows, cols)

    if line_length > 1 and abs(step) < element:
        raise LayoutError("overlapping storage elements are not representable")

    gap = min(abs(gap_setting), abs(gap_setting - element))
    pitch = (line_length - 1) * abs(step) + element + gap
    position_stride = abs(step) * (-1 if step < 0 else 1)
    line_stride = pitch * (-1 if gap_setting < 0 else 1)
    origin_adjust = (
        (line_length - 1) * abs(step) if step < 0 else 0
    ) + ((line_count - 1) * pitch if gap_setting < 0 else 0)

    if column_major:
        return position_stride, line_stride, origin_adjust
    return line_stride, position_stride, origin_adjust


def cell_offset(
    address: int,
    origin_adjust: int,
    row_stride: int,
    col_stride: int,
    row: int,
    col: int,
) -> int:
    """Byte offset of cell ``(row, col)`` within a laid-out block."""
    return address + origin_adjust + row * row_stride + col * col_stride


def decode_raw(data: bytes, offset: int, cell: CellType):
    """Read one *raw* (unconverted) element from ``data`` at ``offset``."""
    size = cell.size_bytes
    if offset < 0 or offset + size > len(data):
        raise LayoutError(f"address 0x{offset:X} is outside the binary ({len(data)} bytes)")
    chunk = data[offset:offset + size]
    if cell.is_float:
        return struct.unpack(cell.struct_code(), chunk)[0]
    return int.from_bytes(chunk, "little" if cell.little_endian else "big", signed=cell.signed)


# ---------------------------------------------------------------------------
# Axis + definition
# ---------------------------------------------------------------------------

#: How an axis's numeric point values were (or were not) resolved.
AXIS_EMBEDDED = "embedded"    # axis has its own EMBEDDEDDATA storage
AXIS_LINKED = "linked"        # axis inherits storage from a linked target's z
AXIS_LABELS = "labels"        # axis carries text LABELs only (no numeric storage)
AXIS_INDEX = "index"          # pure index axis (1..N), no stored values
AXIS_UNRESOLVED = "unresolved"  # link present but could not be resolved


@dataclass
class AxisDef:
    """A resolved axis descriptor for a table (``x`` or ``y``)."""

    which: str                      # 'x' or 'y'
    count: int                      # number of axis points (indexcount)
    units: str = ""
    decimals: int = 2
    output_type: int = 1
    equation_source: str = "X"
    # Resolved numeric storage - all None when the axis has no numeric values.
    address: Optional[int] = None
    cell: Optional[CellType] = None
    stride_bytes: int = 1           # bytes between consecutive points (1-D axis)
    origin: str = ""                # source description, e.g. 'linked:0x7972'
    source: str = AXIS_INDEX
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    #: preserved text labels from <LABEL> elements (for reporting)
    labels: list[str] = field(default_factory=list)
    #: True if cell-scoped MATH overrides were present on this axis
    has_cell_scoped_equations: bool = False
    #: True if MATH <VAR> references an external address/object/row/col
    has_external_var: bool = False
    #: human-readable notes for the conversion report (lossy / placeholder).
    notes: list[str] = field(default_factory=list)

    @property
    def has_numeric_storage(self) -> bool:
        return self.address is not None and self.cell is not None


@dataclass
class Definition:
    """One XDF table, constant, or flag, fully resolved."""

    uid: str
    kind: str                       # 'XDFTABLE', 'XDFCONSTANT', or 'XDFFLAG'
    title: str
    description: str = ""
    categories: list[str] = field(default_factory=list)
    # Value storage (the z-axis for a table; the node itself for a constant/flag).
    address: int = 0
    cell: CellType = field(default_factory=lambda: CellType(bits=8))
    rows: int = 1
    cols: int = 1
    # Bit mask for XDFFLAG definitions (None for tables/constants).
    bit_mask: Optional[int] = None
    # Computed layout.
    row_stride: int = 1
    col_stride: int = 1
    origin_adjust: int = 0
    # Presentation / conversion metadata.
    units: str = ""
    decimals: int = 2
    output_type: int = 1
    equation_source: str = "X"
    has_cell_scoped_equations: bool = False
    has_external_var: bool = False
    minimum: Optional[float] = None
    maximum: Optional[float] = None
    # Axes (x/y). The z-axis *is* the value storage above.
    axes: dict[str, AxisDef] = field(default_factory=dict)
    #: parse / conversion diagnostics (empty when the definition is clean).
    reasons: list[str] = field(default_factory=list)
    #: False when the value storage could not be located / laid out.
    storage_ok: bool = True
    # A2L names assigned by the emitter (populated during conversion).
    a2l_name: str = ""
    compu_method_name: str = ""
    record_layout_name: str = ""

    @property
    def is_table(self) -> bool:
        return self.kind == "XDFTABLE"

    @property
    def is_flag(self) -> bool:
        return self.kind == "XDFFLAG"

    def cell_count(self) -> int:
        return self.rows * self.cols

    def offset(self, row: int, col: int) -> int:
        return cell_offset(
            self.address, self.origin_adjust, self.row_stride, self.col_stride, row, col
        )

    def storage_bounds(self) -> tuple[int, int]:
        corners = [
            self.offset(r, c)
            for r in (0, self.rows - 1)
            for c in (0, self.cols - 1)
        ]
        return min(corners), max(corners) + self.cell.size_bytes

    def is_contiguous(self) -> bool:
        """True iff storage matches a tight contiguous ROW_DIR or COLUMN_DIR layout."""
        if self.origin_adjust != 0:
            return False
        elem = self.cell.size_bytes
        if self.rows == 1 and self.cols == 1:
            return True
        if self.cell.column_major:
            row_ok = self.rows == 1 or self.row_stride == elem
            col_ok = self.cols == 1 or self.col_stride == self.rows * elem
            return row_ok and col_ok
        col_ok = self.cols == 1 or self.col_stride == elem
        row_ok = self.rows == 1 or self.row_stride == self.cols * elem
        return row_ok and col_ok

    def a2l_type(self) -> str:
        """ASAP2 CHARACTERISTIC type from the table dimensions."""
        if not self.is_table:
            return "VALUE"
        if self.rows == 1 and self.cols == 1:
            return "VALUE"
        if self.rows == 1 or self.cols == 1:
            return "CURVE"
        return "MAP"


@dataclass
class PatchEntry:
    name: str
    address: int
    data_size: int
    patch_data: str
    base_data: str


@dataclass
class XdfPatch:
    uid: str
    title: str
    description: str = ""
    categories: list[str] = field(default_factory=list)
    entries: list[PatchEntry] = field(default_factory=list)


@dataclass
class XdfDocument:
    """A parsed XDF file."""

    path: str
    title: str = ""
    author: str = ""
    description: str = ""
    version: str = ""
    base_offset: int = 0
    region_size: Optional[int] = None
    default_cell: CellType = field(default_factory=lambda: CellType(bits=8))
    default_bits: int = 8
    default_decimals: int = 2
    default_output_type: int = 1
    #: CATEGORY index (as written) -> name
    categories: dict[int, str] = field(default_factory=dict)
    definitions: list[Definition] = field(default_factory=list)
    patches: list[XdfPatch] = field(default_factory=list)
    by_uid: dict[str, Definition] = field(default_factory=dict)
    #: Normalized uniqueids seen on more than one definition (ambiguous link targets)
    duplicate_uids: set[str] = field(default_factory=set)
    #: Top-level XDF elements not convertible to A2L (e.g. XDFCHECKSUM)
    ignored_elements: list[tuple[str, str]] = field(default_factory=list)
    #: File-level parser warnings (encoding fallback, duplicate uniqueids, etc.)
    warnings: list[str] = field(default_factory=list)

    def resolve_category(self, raw_index: Optional[str]) -> Optional[str]:
        """Map a ``CATEGORYMEM category="N"`` value to a category name."""
        if raw_index in (None, "", "0"):
            return None
        try:
            value = int(raw_index, 16) if str(raw_index).lower().startswith("0x") else int(raw_index)
        except ValueError:
            return None
        return self.categories.get(value - 1)
