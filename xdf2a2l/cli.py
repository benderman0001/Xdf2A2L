"""Command-line interface for :mod:`xdf2a2l`.

Two sub-commands:

``convert``
    Parse a TunerPro XDF and emit a standards-compliant ASAP2 (A2L) file,
    plus a plain-text conversion report that lists every lossy, unsupported,
    omitted, or unmapped item. Uses only the Python standard library.

``verify``
    Self-contained round-trip check: decode tables/axes from the original XDF +
    binary and from the converted A2L + binary, and compare cell-for-cell and
    structurally.

Examples::

    xdf2a2l convert "ca654021 2700.xdf" -o ca654021.a2l --bin firmware.bin
    xdf2a2l convert def.xdf -o out.a2l --bin firmware.bin --address-base 0x80000
    xdf2a2l verify def.xdf out.a2l --bin firmware.bin
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import os
import sys
from typing import Optional, Sequence

from . import __version__
from .emit import EmitOptions, EmitResult, emit_a2l
from .xdf import parse_xdf

__all__ = ["main", "cmd_convert", "cmd_verify", "format_report"]

_DISCLAIMER = [
    "PROVENANCE / DISCLAIMER",
    "-----------------------",
    "This A2L was mechanically converted from a community TunerPro XDF",
    "definition file.  It is NOT manufacturer-original data and has NOT been",
    "independently verified against the ECU vendor's calibration records.",
    "Use at your own risk; always cross-check critical values against a known-",
    "good reference before flashing any device.  Anything the XDF did not",
    "state is reported below as omitted or lossy - it is never invented.",
]


def _sha256(data: Optional[bytes]) -> str:
    return hashlib.sha256(data).hexdigest() if data else "(no binary provided)"


def format_report(
    result: EmitResult,
    xdf_path: str,
    bin_path: Optional[str],
    binary: Optional[bytes],
    opts: EmitOptions,
    doc=None,
) -> str:
    """Human-readable conversion report (honest, complete)."""
    lines: list[str] = []

    def w(text: str = "") -> None:
        lines.append(text)

    w("xdf2a2l conversion report")
    w("=========================")
    w(f"Generated:     {_dt.datetime.now().isoformat(timespec='seconds')}")
    w(f"Tool:          xdf2a2l {__version__}")
    w(f"Source XDF:    {xdf_path}")
    if doc is not None:
        w(f"XDF title:     {doc.title or '(none)'}   version: {doc.version or '(none)'}")
    w(f"Firmware BIN:  {bin_path or '(not provided)'}")
    w(f"BIN sha256:    {_sha256(binary)}")
    w(f"Address base:  0x{opts.address_base:X} "
      f"({'Ghidra CPU image' if opts.address_base else 'XDF file offsets'})")
    w(f"ASAP2 version: {opts.asap2_version}")
    w("")
    lines.extend(_DISCLAIMER)
    w("")
    w("CONVERSION SUMMARY")
    w("------------------")
    s = result.stats
    skipped_defs = s.get("definitions", 0) - s.get("characteristics", 0)
    incomplete = bool(
        s.get("definitions", 0) == 0
        or s.get("unsupported", 0)
        or skipped_defs > 0
        or s.get("degraded_axes", 0)
        or s.get("unresolved_axes", 0)
    )
    w(f"  Status:                  {'INCOMPLETE (review warnings below)' if incomplete else 'COMPLETE'}")
    w(f"  Definitions parsed:      {s.get('definitions', 0)}")
    w(f"  CHARACTERISTIC emitted:  {s.get('characteristics', 0)}")
    if s.get("flags", 0):
        w(f"    (of which BIT_MASK):   {s['flags']}")
    w(f"  AXIS_PTS emitted:        {s.get('axis_pts', 0)}")
    w(f"  COMPU_METHOD emitted:    {s.get('compu_methods', 0)}")
    if s.get("compu_vtabs", 0):
        w(f"  COMPU_VTAB emitted:      {s['compu_vtabs']}")
    w(f"  RECORD_LAYOUT emitted:   {s.get('record_layouts', 0)}")
    w(f"  GROUP emitted:           {s.get('groups', 0)}")
    if s.get("degraded_axes", 0):
        w(f"  Degraded numeric axes:   {s['degraded_axes']} (fell back to FIX_AXIS)")
    if s.get("unresolved_axes", 0):
        w(f"  Unresolved XDF axes:     {s['unresolved_axes']} (fell back to FIX_AXIS)")
    if s.get("overlaps", 0):
        w(f"  Storage overlaps:        {s['overlaps']} (see DIAGNOSTICS below)")
    if doc is not None:
        w(f"  XDFPATCH preserved here: {len(doc.patches)}")
        w(f"  Unmapped XDF elements:   {len(doc.ignored_elements)}")
    w("")

    def section(title: str, severity: str) -> None:
        entries = [e for e in result.log if e.severity == severity]
        w(f"{title} ({len(entries)})")
        w("-" * (len(title) + len(f" ({len(entries)})")))
        if not entries:
            w("  (none)")
        for e in entries:
            w(f"  [{severity}] {e.definition or '(file)'}: {e.detail}")
        w("")

    section("LOSSY / UNCONVERTED", "lossy")
    section("UNSUPPORTED", "unsupported")
    section("OMITTED METADATA (placeholder limits emitted)", "omitted")
    section("RENAMED IDENTIFIERS", "rename")

    info_entries = [e for e in result.log if e.severity == "info"]
    if info_entries:
        w(f"DIAGNOSTICS / OVERLAPS ({len(info_entries)})")
        w("-" * len(f"DIAGNOSTICS / OVERLAPS ({len(info_entries)})"))
        for e in info_entries:
            w(f"  [info] {e.definition or '(file)'}: {e.detail}")
        w("")

    if doc is not None:
        w(f"PRESERVED PATCHES ({len(doc.patches)})")
        w("-" * len(f"PRESERVED PATCHES ({len(doc.patches)})"))
        if not doc.patches:
            w("  (none)")
        for patch in doc.patches:
            w(f"  {patch.title} (uid={patch.uid or '(none)'}, {len(patch.entries)} entries)")
            for entry in patch.entries:
                w(f"    - {entry.name or '(entry)'} @ 0x{entry.address:X} "
                  f"size={entry.data_size} patch={entry.patch_data} base={entry.base_data}")
        w("")

        w(f"UNMAPPED XDF ELEMENTS ({len(doc.ignored_elements)})")
        w("-" * len(f"UNMAPPED XDF ELEMENTS ({len(doc.ignored_elements)})"))
        if not doc.ignored_elements:
            w("  (none)")
        for tag, title in doc.ignored_elements:
            w(f"  <{tag}> {title}")
        w("")

        label_axes = [
            (d.title, side, ax.labels)
            for d in doc.definitions
            for side, ax in d.axes.items()
            if ax.labels
        ]
        w(f"PRESERVED AXIS TEXT LABELS ({len(label_axes)})")
        w("-" * len(f"PRESERVED AXIS TEXT LABELS ({len(label_axes)})"))
        if not label_axes:
            w("  (none)")
        for title, side, labels in label_axes:
            w(f"  {title} [{side}-axis]: {', '.join(repr(lbl) for lbl in labels)}")
        w("")

        if doc.warnings:
            w(f"PARSER WARNINGS ({len(doc.warnings)})")
            w("-" * len(f"PARSER WARNINGS ({len(doc.warnings)})"))
            for warn in doc.warnings:
                w(f"  - {warn}")
            w("")

    w("LIMITATIONS")
    w("-----------")
    w("  - Text-label axes have no numeric A2L axis-point storage; they are")
    w("    emitted as FIX_AXIS placeholders carrying the point count, and their")
    w("    label texts are preserved in this report.")
    w("  - Objects the source XDF gave no limits for emit 0.0 0.0 placeholder")
    w("    limits to satisfy mandatory ASAP2 positional syntax (reported above).")
    w("  - Names preserve source titles for traceability; some exceed the ISO")
    w("    C90 31-char identifier limit (ASAP2 itself does not mandate it).")
    w("  - Non-affine, zero-slope, cell-scoped, external-VAR, non-contiguous,")
    w("    or out-of-bounds definitions (as well as multi-bit, >32-bit, float, or")
    w("    malformed XDFFLAG masks) are reported and NOT emitted as valid")
    w("    CHARACTERISTICs. See docs/FLAGS.md for manual workarounds.")
    w("  - InputQuantity uses the ASAP2 NO_INPUT_QUANTITY keyword.")
    w("")
    return "\n".join(lines)


def _default_output(xdf_path: str) -> str:
    base = os.path.splitext(xdf_path)[0]
    return base + ".a2l"


def cmd_convert(args: argparse.Namespace) -> int:
    try:
        doc = parse_xdf(args.xdf)
    except (OSError, ValueError) as exc:
        print(f"error: cannot parse XDF: {exc}", file=sys.stderr)
        return 2

    binary: Optional[bytes] = None
    if args.bin:
        try:
            with open(args.bin, "rb") as fh:
                binary = fh.read()
        except OSError as exc:
            print(f"error: cannot read binary: {exc}", file=sys.stderr)
            return 2

    opts = EmitOptions(
        project_name=args.project_name,
        module_name=args.module_name,
        address_base=args.address_base,
        binary=binary,
        emit_groups=not args.no_groups,
    )
    result = emit_a2l(doc, opts)

    out_path = args.output or _default_output(args.xdf)
    try:
        with open(out_path, "w", encoding="latin-1", newline="\n") as fh:
            fh.write(result.text)
    except (OSError, UnicodeEncodeError) as exc:
        print(f"error: cannot write A2L: {exc}", file=sys.stderr)
        return 2

    report = format_report(result, args.xdf, args.bin, binary, opts, doc)
    if args.report:
        try:
            with open(args.report, "w", encoding="utf-8") as fh:
                fh.write(report)
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return 2

    s = result.stats
    print(f"xdf2a2l {__version__}: converted {args.xdf}")
    print(f"  -> {out_path}  ({len(result.text)} bytes)")
    if args.report:
        print(f"  -> {args.report}")
    print(f"  {s.get('characteristics', 0)} CHARACTERISTIC, "
          f"{s.get('axis_pts', 0)} AXIS_PTS, "
          f"{s.get('compu_methods', 0)} COMPU_METHOD, "
          f"{s.get('groups', 0)} GROUP")
    counts = {sev: sum(1 for e in result.log if e.severity == sev)
              for sev in ("lossy", "unsupported", "omitted", "rename")}
    print(f"  report: {counts['lossy']} lossy, {counts['unsupported']} unsupported, "
          f"{counts['omitted']} omitted, {counts['rename']} renamed")
    defs_total = s.get("definitions", 0)
    skipped_defs = defs_total - s.get("characteristics", 0)
    degraded_axes = s.get("degraded_axes", 0)
    unresolved_axes = s.get("unresolved_axes", 0)
    if (
        defs_total == 0
        or counts["unsupported"]
        or skipped_defs > 0
        or degraded_axes > 0
        or unresolved_axes > 0
    ):
        print("  status: INCOMPLETE (exit 1) - see warnings and report.",
              file=sys.stderr)
        if defs_total == 0:
            print("  WARNING: source XDF contains no convertible definitions.",
                  file=sys.stderr)
        if counts["unsupported"]:
            print("  WARNING: unsupported constructs present - see report.",
                  file=sys.stderr)
        if skipped_defs > 0:
            print(f"  WARNING: {skipped_defs} definition(s) were skipped - see report.",
                  file=sys.stderr)
        if degraded_axes > 0:
            print(
                f"  WARNING: {degraded_axes} numeric axis(es) could not be emitted and "
                "fell back to FIX_AXIS - see report.",
                file=sys.stderr,
            )
        if unresolved_axes > 0:
            print(
                f"  WARNING: {unresolved_axes} XDF axis(es) could not be resolved and "
                "fell back to FIX_AXIS - see report.",
                file=sys.stderr,
            )
        return 1
    print("  status: COMPLETE")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        from .roundtrip import verify_roundtrip
    except ImportError as exc:  # pragma: no cover
        print(f"error: verify requires the roundtrip module: {exc}",
              file=sys.stderr)
        return 2
    try:
        with open(args.bin, "rb") as fh:
            binary = fh.read()
    except OSError as exc:
        print(f"error: cannot read binary: {exc}", file=sys.stderr)
        return 2

    try:
        report = verify_roundtrip(
            args.xdf, args.a2l, binary,
            address_base=args.address_base,
            tol=args.tol,
            strict=bool(getattr(args, "strict", True)),
        )
    except (OSError, ValueError) as exc:
        print(f"error: cannot verify: {exc}", file=sys.stderr)
        return 2

    print(report.text)
    if args.report:
        try:
            with open(args.report, "w", encoding="utf-8") as fh:
                fh.write(report.text)
        except OSError as exc:
            print(f"error: cannot write verify report: {exc}", file=sys.stderr)
            return 2
    return 0 if report.ok else 1


def _int_type(text: str) -> int:
    return int(text, 0)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xdf2a2l",
        description="Convert TunerPro XDF definition files to ASAM MCD-2 MC "
                    "(A2L). Preserves every representable definition and "
                    "reports anything lossy or unsupported.",
        epilog="License: MIT. See THIRD_PARTY_NOTICES.md and docs/SURVEY.md for upstream attribution.",
    )
    p.add_argument("--version", action="version",
                   version=f"xdf2a2l {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("convert", help="convert an XDF to A2L")
    c.add_argument("xdf", help="source TunerPro .xdf file")
    c.add_argument("-o", "--output", help="output .a2l path "
                                          "(default: <xdf>.a2l)")
    c.add_argument("--bin", help="firmware binary (enables bounds checks and "
                                 "address validation)")
    c.add_argument("--address-base", type=_int_type, default=0,
                   help="added to every emitted address (e.g. 0x80000 for a "
                        "Ghidra CPU image; default 0 = XDF file offsets)")
    c.add_argument("--report", help="write the conversion report to this path")
    c.add_argument("--project-name", default="XDF2A2L")
    c.add_argument("--module-name", default="CONVERTED")
    c.add_argument("--no-groups", action="store_true",
                   help="do not emit GROUP objects from XDF categories")
    c.set_defaults(func=cmd_convert)

    v = sub.add_parser("verify", help="round-trip verify an A2L against XDF+BIN")
    v.add_argument("xdf", help="original TunerPro .xdf file")
    v.add_argument("a2l", help="converted .a2l file")
    v.add_argument("--bin", required=True, help="firmware binary")
    v.add_argument("--address-base", type=_int_type, default=0)
    v.add_argument("--tol", type=float, default=1e-6,
                   help="absolute tolerance when comparing decoded values")
    strict_grp = v.add_mutually_exclusive_group()
    strict_grp.add_argument(
        "--strict", action="store_true", default=True,
        help="fail if any source XDF axis is unresolved (default)",
    )
    strict_grp.add_argument(
        "--allow-unresolved-axes", "--no-strict",
        dest="strict", action="store_false",
        help="allow unresolved source XDF axes (marks verification as incomplete)",
    )
    v.add_argument("--report", help="write the verify report to this path")
    v.set_defaults(func=cmd_verify)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())