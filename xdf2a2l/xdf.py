"""Parser for TunerPro XDF definition files.

Reads an ``.xdf`` (an XML document rooted at ``<XDFFORMAT>``) into the
:class:`~xdf2a2l.model.XdfDocument` IR. The parser is deliberately conservative:

* it rejects XML with ``<!DOCTYPE``/``<!ENTITY`` across UTF-8, UTF-16, UTF-32,
  and legacy 8-bit encodings (XXE/entity guard),
* it preserves XML encoding declarations and valid leading comments, falling
  back to prelude slicing and CP1252/Latin-1 only when community Windows XDFs
  contain malformed TunerPro comment preludes or omit an XML encoding
  declaration,
* it rejects malformed hexadecimal addresses, malformed integer storage
  attributes, non-positive table dimensions, and non-finite limits rather than
  silently coercing them to 0, 1, or NaN,
* it inspects ``<MATH><VAR .../></MATH>`` attributes so external address/link/
  row/col variable bindings are never silently mis-scaled as self-cell ``X``,
* it flags ambiguous duplicate ``uniqueid`` link targets and unsupported
  ``embedinfo`` link types (such as ``type="2"`` normalized links),
* anything it cannot represent (unsupported flags, bit-level strides,
  unresolvable axis links, non-affine or cell-scoped equations, unrepresentable
  XDFFLAG masks, XDFCHECKSUM) is recorded as a diagnostic rather than silently dropped.
"""

from __future__ import annotations

import codecs
import math
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Optional

from .equations import Equation, EquationError
from .model import (
    AXIS_EMBEDDED,
    AXIS_INDEX,
    AXIS_LABELS,
    AXIS_LINKED,
    AXIS_UNRESOLVED,
    AxisDef,
    CellType,
    Definition,
    FLAG_FLOAT,
    FLAG_LITTLE_ENDIAN,
    FLAG_SIGNED,
    LayoutError,
    PatchEntry,
    XdfDocument,
    XdfPatch,
    bit_mask_shift,
    compute_layout,
    is_contiguous_mask,
    is_single_bit_mask,
)

__all__ = ["parse_xdf", "XdfParseError"]

_MAX_XDF_BYTES = 32 * 1024 * 1024  # same ceiling as the reference tooling
_XXE_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_LEADING_COMMENT_RE = re.compile(rb"^(?:\s*<!--.*?-->\s*)+", re.DOTALL)


class XdfParseError(ValueError):
    """Raised when a file is not a readable XDF definition."""


def _int(value, default: int = 0) -> int:
    """Parse an XDF integer attribute (hex ``0x..`` or decimal) with fallback."""
    if value is None or value == "":
        return default
    text = str(value).strip()
    try:
        return int(text, 16) if text.lower().startswith(("0x", "-0x")) else int(text)
    except ValueError:
        return default


def _parse_int_strict(value) -> tuple[Optional[int], Optional[str]]:
    """Parse an integer attribute strictly; returns ``(value, error_reason)``."""
    if value is None or str(value).strip() == "":
        return None, None
    text = str(value).strip()
    if "_" in text:
        return None, f"malformed integer value {text!r}"
    try:
        val = int(text, 16) if text.lower().startswith(("0x", "-0x", "+0x")) else int(text)
    except ValueError:
        return None, f"malformed integer value {text!r}"
    return val, None


def _parse_flag_strict(value, attr_name: str) -> int:
    """Parse a boolean XDF flag attribute (``0`` or ``1``); raise XdfParseError if malformed."""
    val, err = _parse_int_strict(value)
    if err is not None:
        raise XdfParseError(f"malformed {attr_name} {value!r} ({err})")
    if val is None:
        return 0
    if val not in (0, 1):
        raise XdfParseError(f"invalid {attr_name} {value!r}: expected 0 or 1")
    return val


def _uid_key(raw: Optional[str]) -> str:
    """Normalize an XDF uniqueid / linkobjid (e.g. ``0x0050`` == ``0x50``)."""
    text = (raw or "").strip()
    if not text:
        return ""
    try:
        if text.lower().startswith(("0x", "-0x")):
            return f"int:{int(text, 16)}"
        return f"int:{int(text, 16)}" if all(c in "0123456789abcdefABCDEF" for c in text) else text.lower()
    except ValueError:
        return text.lower()


def _parse_address(value) -> Optional[int]:
    """Parse an XDF hexadecimal address attribute, or return None if missing/malformed."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _address(value, default: int = 0) -> int:
    """Parse an XDF address attribute (always hexadecimal), with fallback for non-critical metadata."""
    parsed = _parse_address(value)
    return default if parsed is None else parsed


def _parse_float(value) -> tuple[Optional[float], Optional[str]]:
    """Parse a finite float; returns ``(value, error_reason)``."""
    if value is None or str(value).strip() == "":
        return None, None
    text = str(value).strip()
    try:
        val = float(text)
    except ValueError:
        return None, f"malformed numeric value {text!r}"
    if not math.isfinite(val):
        return None, f"non-finite numeric value {text!r}"
    return val, None


def _read_text(node: ET.Element, tag: str, default: str = "") -> str:
    text = node.findtext(tag)
    return default if text is None else text


def _find_axis(node: Optional[ET.Element], which: str) -> Optional[ET.Element]:
    """Find an ``<XDFAXIS id='x'|'y'|'z'>`` child case-insensitively."""
    if node is None:
        return None
    target = which.lower()
    for child in node.findall("XDFAXIS"):
        if (child.get("id") or "").strip().lower() == target:
            return child
    return None


def _decode_for_security_scan(data: bytes) -> str:
    """Decode raw XML bytes (including UTF-16/UTF-32 BOMs) for XXE/entity inspection."""
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors="replace")
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig", errors="replace")
    # Heuristic for BOM-less UTF-16LE / UTF-16BE
    sample = data[:128]
    if b"\x00" in sample:
        if len(sample) >= 2 and sample[1::2].count(0) > len(sample) // 4:
            return data.decode("utf-16-le", errors="replace")
        if len(sample) >= 2 and sample[0::2].count(0) > len(sample) // 4:
            return data.decode("utf-16-be", errors="replace")
    return data.decode("latin-1")


def _slice_xdf_prelude(data: bytes) -> bytes:
    """Strip broken TunerPro leading comments and slice to the ``<XDFFORMAT`` root tag."""
    stripped = _LEADING_COMMENT_RE.sub(b"", data.lstrip(b"\xef\xbb\xbf\r\n\t "))
    if stripped.upper().startswith(b"<XDFFORMAT"):
        return stripped
    # Fallback: find <XDFFORMAT outside comments
    pos = 0
    upper = data.upper()
    while pos < len(data):
        cmt_start = data.find(b"<!--", pos)
        tag_pos = upper.find(b"<XDFFORMAT", pos)
        if tag_pos == -1:
            return data
        if cmt_start != -1 and cmt_start < tag_pos:
            cmt_end = data.find(b"-->", cmt_start + 4)
            if cmt_end == -1:
                return data
            pos = cmt_end + 3
            continue
        return data[tag_pos:]
    return data


def parse_xdf(path) -> XdfDocument:
    """Parse the XDF file at ``path`` into an :class:`XdfDocument`."""
    path = Path(path)
    data = path.read_bytes()
    if len(data) > _MAX_XDF_BYTES:
        raise XdfParseError("definition exceeds the 32 MB limit")

    scanned = _decode_for_security_scan(data)
    if _XXE_RE.search(scanned):
        raise XdfParseError("XML entities and document types are not supported (XXE guard)")

    encoding_warning: Optional[str] = None
    root: Optional[ET.Element] = None
    first_exc: Optional[Exception] = None

    # 1) Try parsing verbatim first so valid XML declarations (ISO-8859-1, UTF-16, ...)
    #    and valid leading comments are honored natively without stripping.
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        first_exc = exc

    # 2) Fallback: slice broken community TunerPro comment preludes, then try CP1252.
    if root is None:
        payload = _slice_xdf_prelude(data)
        try:
            root = ET.fromstring(payload)
        except ET.ParseError as second_exc:
            try:
                root = ET.fromstring(payload.decode("cp1252"))
                encoding_warning = "source XDF was not valid UTF-8; parsed using CP1252/Latin-1 fallback"
            except (UnicodeDecodeError, ET.ParseError):
                raise XdfParseError(f"malformed XML: {first_exc or second_exc}") from None

    if root.tag != "XDFFORMAT":
        raise XdfParseError(f"expected <XDFFORMAT>, found <{root.tag}>")

    doc = XdfDocument(path=str(path.resolve()), version=root.get("version", ""))
    if encoding_warning:
        doc.warnings.append(encoding_warning)
    _parse_header(root, doc)
    _parse_definitions(root, doc)
    return doc


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

def _parse_header(root: ET.Element, doc: XdfDocument) -> None:
    header = root.find("XDFHEADER")
    if header is None:
        raise XdfParseError("XDF header is missing")

    doc.title = _read_text(header, "deftitle", Path(doc.path).stem)
    doc.description = _read_text(header, "description")
    doc.author = _read_text(header, "author")

    base = header.find("BASEOFFSET")
    if base is not None:
        subtract = _parse_flag_strict(base.get("subtract"), "BASEOFFSET subtract")
        off_val, off_err = _parse_int_strict(base.get("offset"))
        if off_err is not None:
            raise XdfParseError(f"malformed BASEOFFSET offset {base.get('offset')!r} ({off_err})")
        if off_val is not None:
            doc.base_offset = off_val * (-1 if subtract else 1)

    region = header.find("REGION")
    if region is not None:
        reg_val, reg_err = _parse_int_strict(region.get("size"))
        if reg_err is not None:
            raise XdfParseError(f"malformed REGION size {region.get('size')!r} ({reg_err})")
        if reg_val is not None:
            if reg_val < 0:
                raise XdfParseError(f"invalid REGION size {region.get('size')!r}: must be non-negative")
            if reg_val > 0:
                doc.region_size = reg_val

    defaults = header.find("DEFAULTS")
    flags = 0
    if defaults is not None:
        if _parse_flag_strict(defaults.get("signed"), "DEFAULTS signed"):
            flags |= 0x01
        if _parse_flag_strict(defaults.get("lsbfirst"), "DEFAULTS lsbfirst"):
            flags |= 0x02
        if _parse_flag_strict(defaults.get("float"), "DEFAULTS float"):
            flags |= 0x10000

        bits_val, bits_err = _parse_int_strict(defaults.get("datasizeinbits"))
        if bits_err is not None:
            raise XdfParseError(
                f"malformed DEFAULTS datasizeinbits {defaults.get('datasizeinbits')!r} ({bits_err})"
            )
        if bits_val is not None:
            if bits_val not in (8, 16, 32, 64):
                raise XdfParseError(
                    f"invalid DEFAULTS datasizeinbits {defaults.get('datasizeinbits')!r}: "
                    "expected 8, 16, 32, or 64"
                )
            doc.default_bits = bits_val

        if (flags & 0x10000) and doc.default_bits not in (32, 64):
            raise XdfParseError(
                f"invalid DEFAULTS: float=1 requires datasizeinbits in (32, 64), got {doc.default_bits}"
            )

        dec_val, dec_err = _parse_int_strict(defaults.get("sigdigits"))
        if dec_err is not None:
            raise XdfParseError(
                f"malformed DEFAULTS sigdigits {defaults.get('sigdigits')!r} ({dec_err})"
            )
        if dec_val is not None:
            if dec_val < 0:
                raise XdfParseError(
                    f"invalid DEFAULTS sigdigits {defaults.get('sigdigits')!r}: must be non-negative"
                )
            doc.default_decimals = dec_val

        out_val, out_err = _parse_int_strict(defaults.get("outputtype"))
        if out_err is not None:
            raise XdfParseError(
                f"malformed DEFAULTS outputtype {defaults.get('outputtype')!r} ({out_err})"
            )
        if out_val is not None:
            if out_val not in (1, 2, 3, 4):
                raise XdfParseError(
                    f"invalid DEFAULTS outputtype {defaults.get('outputtype')!r}: "
                    "expected 1, 2, 3, or 4"
                )
            doc.default_output_type = out_val
    doc.default_cell = CellType.from_flags(doc.default_bits, flags)

    for cat in header.findall("CATEGORY"):
        idx_val, idx_err = _parse_int_strict(cat.get("index"))
        if idx_err is not None or idx_val is None or idx_val < 0:
            raise XdfParseError(f"malformed CATEGORY index {cat.get('index')!r}")
        cat_name = (cat.get("name") or "").strip() or "Uncategorized"
        doc.categories[idx_val] = cat_name


# ---------------------------------------------------------------------------
# Definitions
# ---------------------------------------------------------------------------

def _parse_definitions(root: ET.Element, doc: XdfDocument) -> None:
    pending_axes: list[tuple[Definition, ET.Element]] = []
    for node in root:
        if node.tag == "XDFHEADER":
            continue
        if node.tag == "XDFPATCH":
            doc.patches.append(_parse_patch(node, doc))
        elif node.tag in ("XDFTABLE", "XDFCONSTANT", "XDFFLAG"):
            definition = _parse_definition(node, doc)
            doc.definitions.append(definition)
            uid_key = _uid_key(definition.uid)
            if uid_key:
                if uid_key in doc.by_uid:
                    doc.duplicate_uids.add(uid_key)
                    doc.warnings.append(
                        f"duplicate uniqueid {definition.uid!r} on {definition.title!r} "
                        f"(previously {doc.by_uid[uid_key].title!r})"
                    )
                doc.by_uid[uid_key] = definition
            if definition.is_table:
                pending_axes.append((definition, node))
        else:
            title = _read_text(node, "title", node.get("uniqueid", "(unnamed)")).strip() or "(unnamed)"
            doc.ignored_elements.append((node.tag, title))

    for definition, node in pending_axes:
        for which in ("x", "y"):
            axis_node = _find_axis(node, which)
            if axis_node is not None:
                definition.axes[which] = _parse_axis(which, axis_node, definition, doc)


def _parse_patch(node: ET.Element, doc: XdfDocument) -> XdfPatch:
    patch = XdfPatch(
        uid=node.get("uniqueid", ""),
        title=_read_text(node, "title", node.tag).strip() or node.tag,
        description=_read_text(node, "description"),
    )
    for mem in node.findall("CATEGORYMEM"):
        name = doc.resolve_category(mem.get("category"))
        if name:
            patch.categories.append(name)
    for entry in node.findall("XDFPATCHENTRY"):
        patch.entries.append(
            PatchEntry(
                name=entry.get("name", ""),
                address=_address(entry.get("address")),
                data_size=_int(entry.get("datasize")),
                patch_data=entry.get("patchdata", ""),
                base_data=entry.get("basedata", ""),
            )
        )
    return patch


def _parse_definition(node: ET.Element, doc: XdfDocument) -> Definition:
    uid = node.get("uniqueid", "")
    raw_title = _read_text(node, "title", "")
    if raw_title.strip():
        title = raw_title
    else:
        title = f"{node.tag}_{uid}" if uid else node.tag
        if node.find("title") is not None:
            doc.warnings.append(f"empty <title> on {node.tag} (uid={uid or 'none'}); using {title!r}")
    definition = Definition(
        uid=uid,
        kind=node.tag,
        title=title,
        description=_read_text(node, "description"),
    )
    for mem in node.findall("CATEGORYMEM"):
        name = doc.resolve_category(mem.get("category"))
        if name:
            definition.categories.append(name)

    if definition.is_flag:
        _parse_flag_storage(definition, node, doc)
        return definition

    if definition.is_table:
        z_axis = _find_axis(node, "z")
        store = z_axis if z_axis is not None else node
    else:
        store = node

    _parse_value_storage(definition, store, doc, table_node=node if definition.is_table else None)
    return definition


def _axis_indexcount(table_node: Optional[ET.Element], which: str) -> Optional[int]:
    if table_node is None:
        return None
    ax = _find_axis(table_node, which)
    if ax is None:
        return None
    raw = ax.findtext("indexcount")
    if raw is None or not raw.strip():
        return None
    val, err = _parse_int_strict(raw)
    if err is not None or val is None:
        return None
    return val if val >= 1 else None


def _parse_limit_pair(store: ET.Element, reasons: list[str]) -> tuple[Optional[float], Optional[float]]:
    raw_min = store.findtext("min")
    if raw_min is None or not raw_min.strip():
        raw_min = store.findtext("rangelow")
    raw_max = store.findtext("max")
    if raw_max is None or not raw_max.strip():
        raw_max = store.findtext("rangehigh")

    lo, err_lo = _parse_float(raw_min)
    if err_lo:
        reasons.append(f"invalid lower limit ({err_lo}); ignored")
    hi, err_hi = _parse_float(raw_max)
    if err_hi:
        reasons.append(f"invalid upper limit ({err_hi}); ignored")
    return lo, hi


def _parse_flag_storage(
    definition: Definition,
    store: ET.Element,
    doc: XdfDocument,
) -> None:
    """Populate address/cell/bit_mask for an ``<XDFFLAG>`` definition."""
    reasons = definition.reasons
    definition.minimum = 0.0
    definition.maximum = 1.0
    definition.decimals = 0
    definition.output_type = 2
    definition.equation_source = "X"

    embedded = store.find("EMBEDDEDDATA")
    if embedded is None or "mmedaddress" not in embedded.attrib:
        definition.storage_ok = False
        reasons.append("no embedded binary address; flag cannot be located")
    else:
        raw_addr = embedded.get("mmedaddress")
        parsed_addr = _parse_address(raw_addr)
        if parsed_addr is None:
            definition.storage_ok = False
            reasons.append(f"malformed embedded binary address {raw_addr!r}")
        else:
            definition.address = parsed_addr + doc.base_offset

        bits_val, err_bits = _parse_int_strict(embedded.get("mmedelementsizebits"))
        if err_bits:
            definition.storage_ok = False
            reasons.append(f"invalid mmedelementsizebits ({err_bits})")
            bits = doc.default_bits
        else:
            bits = doc.default_bits if bits_val is None else bits_val

        flags_val, err_flags = _parse_int_strict(embedded.get("mmedtypeflags"))
        if err_flags:
            definition.storage_ok = False
            reasons.append(f"invalid mmedtypeflags ({err_flags})")
            flags = FLAG_LITTLE_ENDIAN if doc.default_cell.little_endian else 0
        elif flags_val is None:
            # Flags are unsigned bitmasks; inherit byte order and float storage from DEFAULTS.
            flags = FLAG_LITTLE_ENDIAN if doc.default_cell.little_endian else 0
            if doc.default_cell.is_float:
                flags |= FLAG_FLOAT
                definition.storage_ok = False
                reasons.append("XDFFLAG cannot use floating-point storage (inherited from DEFAULTS float=1)")
        else:
            if flags_val & FLAG_FLOAT:
                definition.storage_ok = False
                reasons.append("XDFFLAG cannot use floating-point storage (mmedtypeflags float bit set)")
            # Bit masks operate on raw unsigned container bits.
            flags = flags_val & ~FLAG_SIGNED

        definition.cell = CellType.from_flags(bits, flags)

        for attr_name, target_attr in (("mmedrowcount", "rows"), ("mmedcolcount", "cols")):
            raw_dim = embedded.get(attr_name)
            dim_val, err_dim = _parse_int_strict(raw_dim)
            if err_dim:
                definition.storage_ok = False
                reasons.append(f"invalid {attr_name} ({err_dim})")
            elif dim_val is not None:
                if dim_val < 1:
                    definition.storage_ok = False
                    reasons.append(f"non-positive {attr_name} ({dim_val})")
                else:
                    setattr(definition, target_attr, dim_val)

        if definition.rows > 1 or definition.cols > 1:
            definition.storage_ok = False
            reasons.append(
                f"XDFFLAG has multi-cell dimensions ({definition.rows}x{definition.cols}); "
                "cannot be represented as a scalar flag"
            )

        major_val, err_major = _parse_int_strict(embedded.get("mmedmajorstridebits"))
        if err_major:
            definition.storage_ok = False
            reasons.append(f"invalid mmedmajorstridebits ({err_major})")
            major = 0
        else:
            major = 0 if major_val is None else major_val

        minor_val, err_minor = _parse_int_strict(embedded.get("mmedminorstridebits"))
        if err_minor:
            definition.storage_ok = False
            reasons.append(f"invalid mmedminorstridebits ({err_minor})")
            minor = 0
        else:
            minor = 0 if minor_val is None else minor_val

        if definition.storage_ok:
            try:
                definition.row_stride, definition.col_stride, definition.origin_adjust = compute_layout(
                    bits, flags, 1, 1, major, minor
                )
            except LayoutError as exc:
                definition.storage_ok = False
                reasons.append(f"storage layout not representable: {exc}")

    mask_nodes = store.findall("mask")
    if not mask_nodes:
        definition.storage_ok = False
        reasons.append("XDFFLAG is missing required <mask> element")
    else:
        parsed_masks: list[tuple[str, Optional[int], Optional[str]]] = []
        for mnode in mask_nodes:
            raw_m = mnode.text or ""
            if not raw_m.strip():
                parsed_masks.append((raw_m, None, "empty"))
            else:
                mval, merr = _parse_int_strict(raw_m)
                parsed_masks.append((raw_m, mval, merr))

        bad_masks = [(r, e) for r, v, e in parsed_masks if e is not None or v is None]
        valid_values = [v for _, v, e in parsed_masks if e is None and v is not None]
        distinct_values = list(dict.fromkeys(valid_values))

        if bad_masks:
            definition.storage_ok = False
            if len(mask_nodes) == 1 and bad_masks[0][1] == "empty":
                reasons.append("XDFFLAG is missing required <mask> element")
            else:
                details = ", ".join(f"{r!r} ({e or 'empty'})" for r, e in bad_masks)
                reasons.append(f"invalid XDFFLAG <mask> {details}")
        elif len(distinct_values) > 1:
            definition.storage_ok = False
            raws = ", ".join(repr(r.strip()) for r, _, _ in parsed_masks)
            reasons.append(f"XDFFLAG has conflicting duplicate <mask> elements ({raws})")
        else:
            raw_mask = parsed_masks[0][0]
            mask_val = distinct_values[0]
            if mask_val <= 0:
                definition.storage_ok = False
                reasons.append(f"XDFFLAG <mask> {raw_mask!r} selects no bits (must be > 0)")
            else:
                definition.bit_mask = mask_val
                bits = definition.cell.bits
                if bits in (8, 16, 32, 64) and mask_val >= (1 << bits):
                    definition.storage_ok = False
                    reasons.append(
                        f"XDFFLAG <mask> 0x{mask_val:X} exceeds {bits}-bit container width"
                    )
                elif mask_val > 0xFFFFFFFF:
                    definition.storage_ok = False
                    reasons.append(
                        f"XDFFLAG <mask> 0x{mask_val:X} exceeds ASAP2 32-bit BIT_MASK (ulong) limit"
                    )
                elif not is_single_bit_mask(mask_val):
                    definition.storage_ok = False
                    if is_contiguous_mask(mask_val):
                        max_val = mask_val >> bit_mask_shift(mask_val)
                        reasons.append(
                            f"multi-bit contiguous <mask> 0x{mask_val:X} cannot be represented "
                            "losslessly as a boolean ASAP2 flag (TunerPro toggles all mask bits "
                            f"together, whereas ASAP2 BIT_MASK extracts an integer bitfield 0..{max_val})"
                        )
                    else:
                        reasons.append(
                            f"non-contiguous multi-bit <mask> 0x{mask_val:X} cannot be represented "
                            "losslessly in ASAP2 BIT_MASK"
                        )

    if store.find("MATH") is not None:
        eq_src, has_cell_scoped, has_external_var, math_notes = _read_equations(store)
        if has_cell_scoped or has_external_var or (eq_src.strip() not in ("", "X", "x")):
            definition.storage_ok = False
            reasons.append(
                f"XDFFLAG carries non-identity <MATH> equation {eq_src!r}; "
                "cannot be combined with TAB_VERB boolean flag conversion"
            )
            reasons.extend(math_notes)


def _parse_value_storage(
    definition: Definition,
    store: ET.Element,
    doc: XdfDocument,
    table_node: Optional[ET.Element] = None,
) -> None:
    """Populate address/cell/layout/equation/limits from a value-storage node."""
    reasons = definition.reasons
    embedded = store.find("EMBEDDEDDATA")
    if embedded is None or "mmedaddress" not in embedded.attrib:
        definition.storage_ok = False
        reasons.append("no embedded binary address; values cannot be located")
        return

    raw_addr = embedded.get("mmedaddress")
    parsed_addr = _parse_address(raw_addr)
    if parsed_addr is None:
        definition.storage_ok = False
        reasons.append(f"malformed embedded binary address {raw_addr!r}")
        return

    definition.address = parsed_addr + doc.base_offset

    bits_val, err_bits = _parse_int_strict(embedded.get("mmedelementsizebits"))
    if err_bits:
        definition.storage_ok = False
        reasons.append(f"invalid mmedelementsizebits ({err_bits})")
        bits = doc.default_bits
    else:
        bits = doc.default_bits if bits_val is None else bits_val

    flags_val, err_flags = _parse_int_strict(embedded.get("mmedtypeflags"))
    if err_flags:
        definition.storage_ok = False
        reasons.append(f"invalid mmedtypeflags ({err_flags})")
        flags = _flags_from_cell(doc.default_cell)
    else:
        flags = _flags_from_cell(doc.default_cell) if flags_val is None else flags_val

    definition.cell = CellType.from_flags(bits, flags)

    raw_rows = embedded.get("mmedrowcount")
    raw_cols = embedded.get("mmedcolcount")
    y_idx = _axis_indexcount(table_node, "y")
    x_idx = _axis_indexcount(table_node, "x")

    rows_val, err_rows = _parse_int_strict(raw_rows)
    if err_rows:
        definition.storage_ok = False
        reasons.append(f"invalid mmedrowcount ({err_rows})")
        definition.rows = 1
    elif rows_val is not None:
        if rows_val < 1:
            definition.storage_ok = False
            reasons.append(f"non-positive mmedrowcount ({rows_val})")
            definition.rows = 1
        else:
            definition.rows = rows_val
            if y_idx is not None and y_idx != definition.rows:
                reasons.append(f"y-axis indexcount ({y_idx}) != mmedrowcount ({definition.rows})")
    elif y_idx is not None:
        definition.rows = y_idx
    else:
        definition.rows = 1

    cols_val, err_cols = _parse_int_strict(raw_cols)
    if err_cols:
        definition.storage_ok = False
        reasons.append(f"invalid mmedcolcount ({err_cols})")
        definition.cols = 1
    elif cols_val is not None:
        if cols_val < 1:
            definition.storage_ok = False
            reasons.append(f"non-positive mmedcolcount ({cols_val})")
            definition.cols = 1
        else:
            definition.cols = cols_val
            if x_idx is not None and x_idx != definition.cols:
                reasons.append(f"x-axis indexcount ({x_idx}) != mmedcolcount ({definition.cols})")
    elif x_idx is not None:
        definition.cols = x_idx
    else:
        definition.cols = 1

    if not definition.is_table and (definition.rows > 1 or definition.cols > 1):
        definition.storage_ok = False
        reasons.append(
            f"XDFCONSTANT has multi-cell dimensions ({definition.rows}x{definition.cols}); "
            "cannot be represented as a scalar VALUE"
        )

    major_val, err_major = _parse_int_strict(embedded.get("mmedmajorstridebits"))
    if err_major:
        definition.storage_ok = False
        reasons.append(f"invalid mmedmajorstridebits ({err_major})")
        major = 0
    else:
        major = 0 if major_val is None else major_val

    minor_val, err_minor = _parse_int_strict(embedded.get("mmedminorstridebits"))
    if err_minor:
        definition.storage_ok = False
        reasons.append(f"invalid mmedminorstridebits ({err_minor})")
        minor = 0
    else:
        minor = 0 if minor_val is None else minor_val

    if definition.storage_ok:
        try:
            definition.row_stride, definition.col_stride, definition.origin_adjust = compute_layout(
                bits, flags, definition.rows, definition.cols, major, minor
            )
        except LayoutError as exc:
            definition.storage_ok = False
            reasons.append(f"storage layout not representable: {exc}")

    definition.units = _read_text(store, "units", "")
    definition.decimals = max(0, min(8, _int(store.findtext("decimalpl"), doc.default_decimals)))
    definition.output_type = _int(store.findtext("outputtype"), doc.default_output_type)
    definition.minimum, definition.maximum = _parse_limit_pair(store, reasons)

    equation, has_cell_scoped, has_external_var, math_notes = _read_equations(store)
    definition.equation_source = equation
    definition.has_cell_scoped_equations = has_cell_scoped
    definition.has_external_var = has_external_var
    if has_cell_scoped:
        reasons.append("cell-scoped MATH equations cannot be represented by a single COMPU_METHOD")
    if has_external_var:
        for note in math_notes:
            reasons.append(note)
    if equation and equation.strip():
        try:
            Equation(equation).affine()
        except EquationError as exc:
            reasons.append(f"equation {equation!r} not convertible: {exc}")

    if definition.minimum is None and definition.maximum is None and definition.is_table:
        reasons.append("no min/max limits in source XDF")


def _extract_labels(axis_node: ET.Element) -> list[str]:
    result: list[str] = []
    for lbl in axis_node.findall("LABEL"):
        val = lbl.get("value")
        if val is None:
            val = (lbl.text or "").strip()
        result.append(val)
    return result


def _parse_axis(which: str, axis_node: ET.Element, parent: Definition, doc: XdfDocument) -> AxisDef:
    """Resolve an x/y axis to numeric storage, labels, or an index axis."""
    count = parent.cols if which == "x" else parent.rows
    eq_src, has_cell_scoped, has_external_var, math_notes = _read_equations(axis_node)
    notes: list[str] = []
    axis_min, axis_max = _parse_limit_pair(axis_node, notes)

    labels = _extract_labels(axis_node)
    axis = AxisDef(
        which=which,
        count=count,
        units=_read_text(axis_node, "units", ""),
        decimals=max(0, min(8, _int(axis_node.findtext("decimalpl"), doc.default_decimals))),
        output_type=_int(axis_node.findtext("outputtype"), doc.default_output_type),
        equation_source=eq_src,
        minimum=axis_min,
        maximum=axis_max,
        labels=labels,
        has_cell_scoped_equations=has_cell_scoped,
        has_external_var=has_external_var,
        notes=notes,
    )
    if has_cell_scoped:
        axis.notes.append("cell-scoped MATH equations on axis cannot be represented by a single COMPU_METHOD")
    if has_external_var:
        axis.notes.extend(math_notes)

    link = axis_node.find("embedinfo")
    link_type = (link.get("type") or "").strip() if link is not None else None
    embedded = axis_node.find("EMBEDDEDDATA")
    has_embedded_addr = embedded is not None and "mmedaddress" in embedded.attrib

    if link_type == "3":
        linkobjid = (link.get("linkobjid") or "") if link is not None else ""
        uid_key = _uid_key(linkobjid)
        if uid_key and uid_key in doc.duplicate_uids:
            axis.source = AXIS_UNRESOLVED
            axis.notes.append(
                f"ambiguous linkobjid {linkobjid!r}: multiple definitions share this uniqueid"
            )
            return axis
        target = doc.by_uid.get(uid_key)
        if target is None:
            axis.source = AXIS_UNRESOLVED
            axis.notes.append(f"link target {linkobjid!r} not found in this XDF")
            return axis
        if not target.storage_ok:
            axis.source = AXIS_UNRESOLVED
            axis.notes.append(
                f"link target {target.title!r} has unresolved storage "
                f"({'; '.join(target.reasons)})"
            )
            return axis
        target_cells = target.rows * target.cols
        if target_cells != count:
            axis.source = AXIS_UNRESOLVED
            axis.notes.append(
                f"link target {target.title!r} has {target_cells} points but the axis "
                f"expects {count}; numeric axis values not converted"
            )
            return axis
        _resolve_linked_axis(axis, target)
        if axis.has_numeric_storage:
            axis.source = AXIS_LINKED
            axis.origin = f"linked:{target.uid}"
            axis.equation_source = target.equation_source
            axis.has_cell_scoped_equations = target.has_cell_scoped_equations
            axis.has_external_var = target.has_external_var
            if not axis.units and target.units:
                axis.units = target.units
            if axis.minimum is None and target.minimum is not None:
                axis.minimum = target.minimum
            if axis.maximum is None and target.maximum is not None:
                axis.maximum = target.maximum
        else:
            axis.source = AXIS_UNRESOLVED
        return axis

    if link_type not in (None, "", "0", "1"):
        axis.source = AXIS_UNRESOLVED
        axis.notes.append(
            f"embedinfo type={link_type!r} linked/normalized axis is not supported; "
            "numeric axis values not converted"
        )
        return axis

    if has_embedded_addr and embedded is not None and link_type != "0":
        _resolve_embedded_axis(axis, embedded, doc)
        axis.source = AXIS_EMBEDDED if axis.has_numeric_storage else AXIS_UNRESOLVED
        if axis.has_numeric_storage:
            axis.origin = "embedded"
        return axis

    if labels:
        axis.source = AXIS_LABELS
        axis.notes.append(
            f"{len(labels)} text label(s); A2L has no numeric axis-point storage "
            "for text labels, values not converted"
        )
        return axis

    axis.source = AXIS_INDEX
    return axis


def _resolve_linked_axis(axis: AxisDef, target: Definition) -> None:
    if target.rows == 1 and target.cols == 1:
        axis.notes.append("link target is a single value; not a usable axis array")
        return
    if target.rows == 1:
        stride = target.col_stride
    elif target.cols == 1:
        stride = target.row_stride
    else:
        axis.notes.append(
            f"link target {target.title!r} z-storage is {target.rows}x{target.cols}; "
            "cannot linearise to a single-stride AXIS_PTS"
        )
        return
    axis.address = target.address + target.origin_adjust
    axis.cell = target.cell
    axis.stride_bytes = stride


def _resolve_embedded_axis(axis: AxisDef, embedded: ET.Element, doc: XdfDocument) -> None:
    which = axis.which
    count = axis.count
    raw_addr = embedded.get("mmedaddress")
    parsed_addr = _parse_address(raw_addr)
    if parsed_addr is None:
        axis.notes.append(f"malformed embedded axis address {raw_addr!r}")
        return

    bits_val, err_bits = _parse_int_strict(embedded.get("mmedelementsizebits"))
    if err_bits:
        axis.notes.append(f"invalid axis mmedelementsizebits ({err_bits})")
        return
    bits = doc.default_bits if bits_val is None else bits_val

    flags_val, err_flags = _parse_int_strict(embedded.get("mmedtypeflags"))
    if err_flags:
        axis.notes.append(f"invalid axis mmedtypeflags ({err_flags})")
        return
    flags = _flags_from_cell(doc.default_cell) if flags_val is None else flags_val

    major_val, err_major = _parse_int_strict(embedded.get("mmedmajorstridebits"))
    if err_major:
        axis.notes.append(f"invalid axis mmedmajorstridebits ({err_major})")
        return
    major = 0 if major_val is None else major_val

    if which == "y":
        flags |= 0x04
    else:
        flags &= ~0x04
    rows, cols = (1, count) if which == "x" else (count, 1)
    address = parsed_addr + doc.base_offset

    try:
        row_stride, col_stride, origin_adjust = compute_layout(bits, flags, rows, cols, major, 0)
    except LayoutError as exc:
        axis.notes.append(f"axis storage layout not representable: {exc}")
        return

    if rows == 1:
        stride = col_stride
    elif cols == 1:
        stride = row_stride
    else:  # pragma: no cover
        axis.notes.append("axis is 2-D; cannot linearise to a single-stride AXIS_PTS")
        return

    axis.address = address + origin_adjust
    axis.cell = CellType.from_flags(bits, flags)
    axis.stride_bytes = stride


def _check_math_vars(math_node: ET.Element) -> list[str]:
    """Return diagnostics for any ``<VAR>`` that binds to something other than self-cell ``X``."""
    notes: list[str] = []
    for var in math_node.findall("VAR"):
        vid = (var.get("id") or "").strip()
        vtype = (var.get("type") or "").strip().lower()
        addr = (var.get("address") or "").strip()
        linkid = (var.get("linkid") or var.get("linkobjid") or "").strip()
        if addr or linkid:
            notes.append(
                f"MATH <VAR id={vid!r}> references external address/object "
                f"({addr or linkid}); cannot be represented as a single COMPU_METHOD"
            )
        elif vtype not in ("", "0", "this"):
            notes.append(
                f"MATH <VAR id={vid!r} type={vtype!r}> is not a self-cell value; "
                "cannot be represented as a single COMPU_METHOD"
            )
        elif vid and vid.upper() != "X":
            notes.append(
                f"MATH <VAR id={vid!r}> references non-X variable; "
                "cannot be represented as a single COMPU_METHOD"
            )
    return notes


def _read_equations(node: ET.Element) -> tuple[str, bool, bool, list[str]]:
    maths = node.findall("MATH")
    global_eq: Optional[str] = None
    has_cell_scoped = False
    has_external_var = False
    var_notes: list[str] = []
    for math_node in maths:
        row_val, err_row = _parse_int_strict(math_node.get("row"))
        col_val, err_col = _parse_int_strict(math_node.get("col"))
        if err_row or err_col:
            has_cell_scoped = True
            continue
        row = -1 if row_val is None else row_val
        col = -1 if col_val is None else col_val
        if row == -1 and col == -1:
            eq_text = math_node.get("equation", "X")
            notes = _check_math_vars(math_node)
            if notes:
                has_external_var = True
                var_notes.extend(notes)
            if global_eq is None:
                global_eq = eq_text
            elif eq_text.strip() != global_eq.strip():
                has_cell_scoped = True
        else:
            has_cell_scoped = True
    if global_eq is not None:
        return global_eq, has_cell_scoped, has_external_var, var_notes
    if has_cell_scoped:
        return "", True, has_external_var, var_notes
    return "X", False, False, []


def _flags_from_cell(cell: CellType) -> int:
    flags = 0
    if cell.signed:
        flags |= 0x01
    if cell.little_endian:
        flags |= 0x02
    if cell.column_major:
        flags |= 0x04
    if cell.is_float:
        flags |= 0x10000
    return flags
