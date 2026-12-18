"""A2L identifier sanitisation and uniqueness.

ASAP2 ``Name`` fields are symbols: they must be valid identifiers and unique
within their scope. TunerPro XDF titles are free-form (spaces, ``/``, ``[``,
``]``, leading digits, ...), so they cannot always be used verbatim. This
module maps a title to a safe, deterministic, unique identifier while the
*original* title is preserved verbatim in the corresponding ``LongIdentifier``
string (so no information is lost - see ``docs/SURVEY.md``).

Sanitisation rules (conservative, C-identifier-like, which ASAP2 tools accept):

* every run of characters outside ``[A-Za-z0-9_]`` collapses to a single ``_``;
* leading/trailing ``_`` are stripped;
* an identifier that would start with a digit or collide with an ASAP2
  reserved keyword is prefixed with ``_``;
* the result is truncated (with a short content hash appended) if it exceeds
  ``MAX_LEN`` so two long titles cannot collide;
* duplicates are disambiguated with a ``_2``, ``_3``, ... suffix while staying
  within ``MAX_LEN``.

Every transformation is reported by the caller so nothing is silently renamed.
"""

from __future__ import annotations

import hashlib
import re

__all__ = ["sanitize_identifier", "NameRegistry"]

#: Maximum identifier length we emit before hashing (comfortably under the
#: practical limits of ASAP2 tooling; the original lives in LongIdentifier).
MAX_LEN = 96

_INVALID_RUN = re.compile(r"[^A-Za-z0-9_]+")

#: ASAP2 1.61 reserved keywords that cannot appear as bare identifiers.
_ASAP2_RESERVED = frozenset({
    "ASAP2_VERSION", "PROJECT", "HEADER", "VERSION", "MODULE",
    "MOD_COMMON", "MOD_PAR", "MEMORY_SEGMENT", "CHARACTERISTIC",
    "AXIS_PTS", "AXIS_DESCR", "COMPU_METHOD", "COMPU_TAB", "COMPU_VTAB",
    "COMPU_VTAB_RANGE", "COMPU_TAB_REF", "DEFAULT_VALUE",
    "RECORD_LAYOUT", "GROUP", "REF_CHARACTERISTIC", "REF_MEASUREMENT",
    "MEASUREMENT", "FUNCTION", "UNIT", "FRAME", "VARIANT_CODING",
    "VALUE", "CURVE", "MAP", "CUBOID", "CUBE_4", "CUBE_5", "VAL_BLK", "ASCII",
    "COM_AXIS", "FIX_AXIS", "STD_AXIS", "CURVE_AXIS", "RES_AXIS",
    "NO_INPUT_QUANTITY", "NO_COMPU_METHOD",
    "BIT_MASK", "BIT_OPERATION", "DISCRETE",
    "FORMAT", "BYTE_ORDER", "MSB_FIRST", "MSB_LAST",
    "ROW_DIR", "COLUMN_DIR", "INDEX_INCR", "INDEX_DECR", "DIRECT",
    "FNC_VALUES", "AXIS_PTS_X", "AXIS_PTS_Y", "AXIS_PTS_Z",
    "COEFFS", "COEFFS_LINEAR", "IDENTICAL", "LINEAR", "RAT_FUNC",
    "TAB_INTP", "TAB_NOINTP", "TAB_VERB", "FORM",
    "FIX_AXIS_PAR", "FIX_AXIS_PAR_DIST", "FIX_AXIS_PAR_LIST", "AXIS_PTS_REF",
    "UBYTE", "SBYTE", "UWORD", "SWORD", "ULONG", "SLONG",
    "A_UINT64", "A_INT64", "FLOAT16_IEEE", "FLOAT32_IEEE", "FLOAT64_IEEE",
    "BEGIN", "END",
})


def _base_identifier(text: str) -> str:
    ident = _INVALID_RUN.sub("_", text or "").strip("_")
    if not ident:
        ident = "def"
    if ident[0].isdigit() or ident.upper() in _ASAP2_RESERVED:
        ident = "_" + ident
    if len(ident) > MAX_LEN:
        digest = hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:8]
        ident = ident[: MAX_LEN - 9].rstrip("_") + "_" + digest
    return ident


def sanitize_identifier(text: str) -> str:
    """Collapse ``text`` into a single A2L-safe identifier (uniqueness aside).

    Public form of :func:`_base_identifier`; use :class:`NameRegistry` when the
    emitted names must also be unique within a file.
    """
    return _base_identifier(text)


def _with_suffix(base: str, num: int) -> str:
    suffix = f"_{num}"
    if len(base) + len(suffix) <= MAX_LEN:
        return base + suffix
    return base[: MAX_LEN - len(suffix)].rstrip("_") + suffix


class NameRegistry:
    """Assigns unique, valid A2L identifiers, remembering every rewrite."""

    def __init__(self) -> None:
        self._used: dict[str, int] = {}
        #: mapping original title -> emitted identifier (insertion ordered)
        self.renames: list[tuple[str, str]] = []

    def make(self, original: str, prefix: str = "") -> str:
        """Return a unique identifier derived from ``original``.

        ``prefix`` (e.g. ``"CM_"``) is prepended before sanitising so generated
        object names stay grouped and readable.
        """
        source = f"{prefix}{original}" if prefix else original
        base = _base_identifier(source)
        count = self._used.get(base, 0)
        if count == 0:
            candidate = base
            self._used[base] = 1
        else:
            candidate = _with_suffix(base, count + 1)
            # Ensure the suffixed candidate is not itself already taken.
            while candidate in self._used:
                count += 1
                candidate = _with_suffix(base, count + 1)
            self._used[base] = count + 1
            self._used[candidate] = 1
        emitted = candidate
        if emitted != source:
            self.renames.append((source, emitted))
        return emitted

    def used(self, name: str) -> bool:
        return name in self._used

    def all_names(self) -> list[str]:
        return list(self._used)
