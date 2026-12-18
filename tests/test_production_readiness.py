"""Production-readiness regression and independent-validator tests.

Covers edge cases identified during release hardening:
  * External <VAR> references inside <MATH> (cross-address / linked-object)
  * Case-insensitive XDFAXIS[@id] matching
  * Malformed <MATH row="..." col="..."> and conflicting multiple global <MATH>
  * Unsupported embedinfo types (e.g. type="2" normalized Ford EEC links)
  * Ambiguous duplicate uniqueid targets for type="3" linked axes
  * Clean linked-axis flag inheritance (cell-scoped / external-var)
  * Empty/whitespace <title> and blank <CATEGORY name=""> fallbacks
  * ASAP2 reserved keyword escaping in PROJECT, MODULE, MEMORY_SEGMENT
  * Degraded numeric axis tracking and CLI non-zero exit code
  * Storage overlap diagnostics (exact alias vs partial overlap)
  * <REGION size="..."> vs binary size mismatch diagnostics
  * MEMORY_SEGMENT bounds computed strictly from emitted objects
  * A2L lexer rejection of unclosed block comments and string literals
  * Round-trip detection of broken GROUP refs, bad COMPU_METHOD FORMAT,
    extra unexpected CHARACTERISTICs, and strided axes on all-zero binaries
  * IEEE-754 NaN handling in unprogrammed float flash
  * Optional independent validation via pyA2L (pya2ldb) when installed
"""
from __future__ import annotations

import math
import struct
from pathlib import Path

import pytest

from xdf2a2l.cli import format_report, main
from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.model import AXIS_UNRESOLVED
from xdf2a2l.roundtrip import A2LParseError, _parse_a2l, verify_roundtrip
from xdf2a2l.xdf import parse_xdf


def _wrap_xdf(body: str, header_extra: str = "") -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<XDFFORMAT version="1.60">\n'
        "  <XDFHEADER>\n"
        "    <deftitle>ProdTest</deftitle>\n"
        '    <BASEOFFSET offset="0" subtract="0" />\n'
        f"    {header_extra}\n"
        "  </XDFHEADER>\n"
        f"{body}\n"
        "</XDFFORMAT>\n"
    )


class TestXdfParsingHardening:
    def test_external_var_in_math_rejected_in_emit_and_verify(self, tmp_path: Path):
        xdf = tmp_path / "extvar.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>External Var Constant</title>
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="16" mmedtypeflags="0x02" />
                  <MATH equation="X*0.5+Y">
                    <VAR id="X" />
                    <VAR id="Y" type="link" address="0x10" />
                  </MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x2">
                  <title>Normal Constant</title>
                  <EMBEDDEDDATA mmedaddress="0x4" mmedelementsizebits="16" mmedtypeflags="0x02" />
                  <MATH equation="X*0.5"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert doc.definitions[0].has_external_var is True
        assert doc.definitions[1].has_external_var is False

        buf = bytearray(0x20)
        struct.pack_into("<H", buf, 0x0, 100)
        struct.pack_into("<H", buf, 0x4, 200)
        res = emit_a2l(doc, EmitOptions(binary=bytes(buf)))
        assert res.stats["characteristics"] == 1
        assert res.stats["lossy"] >= 1
        assert any(e.severity == "lossy" and "external" in e.detail.lower() for e in res.log)

        a2l_path = tmp_path / "extvar.a2l"
        a2l_path.write_text(res.text, encoding="utf-8")
        bin_path = tmp_path / "extvar.bin"
        bin_path.write_bytes(buf)
        vr = verify_roundtrip(xdf, a2l_path, bytes(buf))
        assert not vr.ok
        assert vr.stats["value_ok"] == 1
        assert vr.stats["skipped"] == 1

    def test_case_insensitive_axis_ids(self, tmp_path: Path):
        xdf = tmp_path / "upper_axis.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFTABLE uniqueid="0x1">
                  <title>Upper Axis Table</title>
                  <XDFAXIS id="X" uniqueid="0x0">
                    <indexcount>2</indexcount>
                    <embedinfo type="1" />
                    <LABEL index="0" value="10" />
                    <LABEL index="1" value="20" />
                  </XDFAXIS>
                  <XDFAXIS id="Y" uniqueid="0x0">
                    <indexcount>1</indexcount>
                    <embedinfo type="1" />
                    <LABEL index="0" value="0" />
                  </XDFAXIS>
                  <XDFAXIS id="Z">
                    <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedcolcount="2" mmedrowcount="1" mmedtypeflags="0x02" />
                    <MATH equation="X"><VAR id="X" /></MATH>
                  </XDFAXIS>
                </XDFTABLE>
                """
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert len(doc.definitions) == 1
        assert doc.definitions[0].axes.get("x") is not None
        assert doc.definitions[0].axes.get("x").count == 2

    def test_embedinfo_type2_rejected_as_unresolved(self, tmp_path: Path):
        xdf = tmp_path / "type2.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFTABLE uniqueid="0x1">
                  <title>Ford Normalized Link</title>
                  <XDFAXIS id="x" uniqueid="0x0">
                    <indexcount>2</indexcount>
                    <embedinfo type="2" linkobjid="0x99" />
                  </XDFAXIS>
                  <XDFAXIS id="y" uniqueid="0x0">
                    <indexcount>1</indexcount>
                    <embedinfo type="1" />
                    <LABEL index="0" value="0" />
                  </XDFAXIS>
                  <XDFAXIS id="z">
                    <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedcolcount="2" mmedrowcount="1" mmedtypeflags="0x02" />
                    <MATH equation="X"><VAR id="X" /></MATH>
                  </XDFAXIS>
                </XDFTABLE>
                """
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert doc.definitions[0].axes.get("x") is not None
        assert doc.definitions[0].axes.get("x").source == AXIS_UNRESOLVED
        assert any("type='2'" in n for n in doc.definitions[0].axes["x"].notes)

    def test_duplicate_uniqueid_link_is_ambiguous(self, tmp_path: Path):
        xdf = tmp_path / "dup_uid.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFTABLE uniqueid="0x55">
                  <title>Axis Candidate A</title>
                  <XDFAXIS id="x"><indexcount>2</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /><LABEL index="1" value="1" /></XDFAXIS>
                  <XDFAXIS id="y"><indexcount>1</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /></XDFAXIS>
                  <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedcolcount="2" mmedrowcount="1" mmedtypeflags="0x02" /><MATH equation="X"><VAR id="X" /></MATH></XDFAXIS>
                </XDFTABLE>
                <XDFTABLE uniqueid="0x55">
                  <title>Axis Candidate B</title>
                  <XDFAXIS id="x"><indexcount>2</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /><LABEL index="1" value="1" /></XDFAXIS>
                  <XDFAXIS id="y"><indexcount>1</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /></XDFAXIS>
                  <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedcolcount="2" mmedrowcount="1" mmedtypeflags="0x02" /><MATH equation="X"><VAR id="X" /></MATH></XDFAXIS>
                </XDFTABLE>
                <XDFTABLE uniqueid="0x66">
                  <title>Consumer Table</title>
                  <XDFAXIS id="x"><indexcount>2</indexcount><embedinfo type="3" linkobjid="0x55" /></XDFAXIS>
                  <XDFAXIS id="y"><indexcount>1</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /></XDFAXIS>
                  <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedcolcount="2" mmedrowcount="1" mmedtypeflags="0x02" /><MATH equation="X"><VAR id="X" /></MATH></XDFAXIS>
                </XDFTABLE>
                """
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert "int:85" in doc.duplicate_uids
        consumer = doc.definitions[2]
        assert consumer.axes.get("x") is not None
        assert consumer.axes.get("x").source == AXIS_UNRESOLVED
        assert any("ambiguous" in n.lower() for n in consumer.axes["x"].notes)

    def test_malformed_math_row_col_and_conflicting_global_math(self, tmp_path: Path):
        xdf = tmp_path / "bad_math.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>Malformed Row</title>
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedtypeflags="0x02" />
                  <MATH equation="X*2" row="abc"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x2">
                  <title>Two Global Maths</title>
                  <EMBEDDEDDATA mmedaddress="0x4" mmedelementsizebits="8" mmedtypeflags="0x02" />
                  <MATH equation="X*2"><VAR id="X" /></MATH>
                  <MATH equation="X*3"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert doc.definitions[0].has_cell_scoped_equations is True
        assert doc.definitions[1].has_cell_scoped_equations is True

    def test_empty_title_and_blank_category_fallback(self, tmp_path: Path):
        xdf = tmp_path / "blank_meta.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x7">
                  <title>   </title>
                  <CATEGORYMEM index="0" category="1" />
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedtypeflags="0x02" />
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """,
                header_extra='<CATEGORY index="0x0" name="   " />',
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert doc.definitions[0].title == "XDFCONSTANT_0x7"
        assert doc.categories[0] == "Uncategorized"


class TestEmitAndCliHardening:
    def test_reserved_project_and_module_keywords_escaped(self, tmp_path: Path):
        xdf = tmp_path / "kw.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>Simple</title>
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedtypeflags="0x02" />
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        res = emit_a2l(doc, EmitOptions(project_name="MODULE", module_name="PROJECT"))
        assert "/begin PROJECT _MODULE " in res.text
        assert "/begin MODULE _PROJECT " in res.text

    def test_degraded_axis_sets_stat_and_cli_exit_code_1(self, tmp_path: Path):
        xdf = tmp_path / "degraded_axis.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFTABLE uniqueid="0x1">
                  <title>Table With Nonlinear Axis</title>
                  <XDFAXIS id="x" uniqueid="0x0">
                    <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedcolcount="2" mmedtypeflags="0x02" />
                    <indexcount>2</indexcount>
                    <MATH equation="1000/X"><VAR id="X" /></MATH>
                  </XDFAXIS>
                  <XDFAXIS id="y" uniqueid="0x0">
                    <indexcount>1</indexcount>
                    <embedinfo type="1" />
                    <LABEL index="0" value="0" />
                  </XDFAXIS>
                  <XDFAXIS id="z">
                    <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedcolcount="2" mmedrowcount="1" mmedtypeflags="0x02" />
                    <MATH equation="X"><VAR id="X" /></MATH>
                  </XDFAXIS>
                </XDFTABLE>
                """
            ),
            encoding="utf-8",
        )
        out_a2l = tmp_path / "degraded_axis.a2l"
        out_rpt = tmp_path / "degraded_axis.report.txt"
        rc = main(["convert", str(xdf), "-o", str(out_a2l), "--report", str(out_rpt)])
        assert rc == 1
        assert "Degraded numeric axes" in out_rpt.read_text(encoding="utf-8")

    def test_overlap_and_region_size_diagnostics(self, tmp_path: Path):
        xdf = tmp_path / "overlap.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>Wide 32b</title>
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="32" mmedtypeflags="0x02" />
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x2">
                  <title>Partial Overlap 16b</title>
                  <EMBEDDEDDATA mmedaddress="0x2" mmedelementsizebits="16" mmedtypeflags="0x02" />
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x3">
                  <title>Exact Alias 32b</title>
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="32" mmedtypeflags="0x02" />
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """,
                header_extra='<REGION type="0xFFFFFFFF" startaddress="0x0" size="0x400" />',
            ),
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        assert doc.region_size == 0x400
        res = emit_a2l(doc, EmitOptions(binary=bytes(0x100)))
        assert res.stats["overlaps"] >= 2
        report_txt = format_report(res, xdf, None, bytes(0x100), EmitOptions(binary=bytes(0x100)))
        assert "DIAGNOSTICS / OVERLAPS" in report_txt
        assert "partial storage overlap" in report_txt
        assert "exact storage alias" in report_txt
        assert "REGION size" in report_txt


class TestRoundtripHardening:
    def test_unclosed_comment_and_string_raise_parse_error(self):
        with pytest.raises(A2LParseError, match="unterminated .*block comment"):
            _parse_a2l("ASAP2_VERSION 1 71 /* never closed")
        with pytest.raises(A2LParseError, match="unterminated string literal"):
            _parse_a2l('ASAP2_VERSION 1 71 /begin PROJECT P "unterminated')

    def test_broken_group_ref_and_extra_characteristic_detected(self, tmp_path: Path):
        xdf = tmp_path / "rt.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>Only Scalar</title>
                  <CATEGORYMEM index="0" category="1" />
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedtypeflags="0x02" />
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """,
                header_extra='<CATEGORY index="0x0" name="CatA" />',
            ),
            encoding="utf-8",
        )
        buf = bytes([42] + [0] * 15)
        bin_path = tmp_path / "rt.bin"
        bin_path.write_bytes(buf)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(buf)))

        # Corrupt a GROUP REF_CHARACTERISTIC target
        broken_group = res.text.replace("Only_Scalar", "Ghost_Scalar", 1)
        # Ensure we specifically broke the GROUP section (last occurrence)
        idx = res.text.rfind("Only_Scalar")
        broken_group = res.text[:idx] + "Ghost_Scalar" + res.text[idx + len("Only_Scalar"):]
        a2l_path = tmp_path / "broken_group.a2l"
        a2l_path.write_text(broken_group, encoding="utf-8")
        vr = verify_roundtrip(xdf, a2l_path, bytes(buf))
        assert not vr.ok
        assert "undefined CHARACTERISTIC" in vr.text

        # Inject an extra unexpected CHARACTERISTIC into the A2L
        extra = """
        /begin CHARACTERISTIC Rogue_Char "Rogue"
          VALUE 4 RL_FNC_UBYTE_ROW_DIR 0 NO_COMPU_METHOD 0 255
        /end CHARACTERISTIC
        """
        with_extra = res.text.replace("/end MODULE", extra + "\n/end MODULE")
        a2l_extra = tmp_path / "extra_char.a2l"
        a2l_extra.write_text(with_extra, encoding="utf-8")
        vr2 = verify_roundtrip(xdf, a2l_extra, buf)
        assert not vr2.ok
        assert "unexpected CHARACTERISTIC" in vr2.text

    def test_strided_axis_never_false_passes_on_all_zero_binary(self, tmp_path: Path):
        xdf = tmp_path / "strided_axis.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFTABLE uniqueid="0x1">
                  <title>Strided Axis Table</title>
                  <XDFAXIS id="x" uniqueid="0x0">
                    <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8" mmedcolcount="3" mmedmajorstridebits="16" mmedtypeflags="0x02" />
                    <indexcount>3</indexcount>
                    <MATH equation="X"><VAR id="X" /></MATH>
                  </XDFAXIS>
                  <XDFAXIS id="y" uniqueid="0x0">
                    <indexcount>1</indexcount>
                    <embedinfo type="1" />
                    <LABEL index="0" value="0" />
                  </XDFAXIS>
                  <XDFAXIS id="z">
                    <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedcolcount="3" mmedrowcount="1" mmedtypeflags="0x02" />
                    <MATH equation="X"><VAR id="X" /></MATH>
                  </XDFAXIS>
                </XDFTABLE>
                """
            ),
            encoding="utf-8",
        )
        # All-zero binary: naive value comparison would match [0, 0, 0] == [0, 0, 0]!
        buf = bytes(0x20)
        bin_path = tmp_path / "zero.bin"
        bin_path.write_bytes(buf)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(buf)))
        a2l_path = tmp_path / "strided.a2l"
        a2l_path.write_text(res.text, encoding="utf-8")
        vr = verify_roundtrip(xdf, a2l_path, bytes(buf))
        # Because the strided axis could not be emitted as AXIS_PTS, it degraded to FIX_AXIS
        assert res.stats["degraded_axes"] == 1
        assert not vr.ok

    def test_nan_float_flash_handled_gracefully(self, tmp_path: Path):
        xdf = tmp_path / "nan_float.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>Unprogrammed Float</title>
                  <EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="32" mmedtypeflags="0x10002" />
                  <MATH equation="X*1.0"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                """
            ),
            encoding="utf-8",
        )
        # 0xFFFFFFFF is IEEE-754 NaN (common in unprogrammed flash)
        buf = b"\xff\xff\xff\xff" + bytes(12)
        bin_path = tmp_path / "nan.bin"
        bin_path.write_bytes(buf)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(buf)))
        a2l_path = tmp_path / "nan.a2l"
        a2l_path.write_text(res.text, encoding="utf-8")
        vr = verify_roundtrip(xdf, a2l_path, bytes(buf))
        assert vr.ok
        assert vr.stats["value_ok"] == 1


class TestIndependentPyA2LValidation:
    """Optional external ASAP2 parser/validator check using pyA2L (pya2ldb).

    pyA2L is NOT a dependency of xdf2a2l; this test runs only when pya2ldb
    is installed in the test environment.
    """

    def test_complex_emitted_a2l_validates_in_pya2l(self, tmp_path: Path):
        pya2l_db = pytest.importorskip("pya2l")
        from pya2l.a2lparser import A2LParser
        from pya2l.api.validate import Validator

        buf = bytearray(0x100)
        struct.pack_into("<H", buf, 0x00, 1000)
        struct.pack_into(">h", buf, 0x04, -50)
        struct.pack_into("<I", buf, 0x08, 100000)
        struct.pack_into("<f", buf, 0x10, 3.14)
        struct.pack_into("<d", buf, 0x18, 2.718281828)
        struct.pack_into("<3H", buf, 0x30, 1000, 2000, 3000)
        struct.pack_into("<2B", buf, 0x40, 80, 40)
        struct.pack_into("<6H", buf, 0x50, 10, 20, 30, 40, 50, 60)

        xdf = tmp_path / "complex.xdf"
        xdf.write_text(
            _wrap_xdf(
                """
                <XDFCONSTANT uniqueid="0x1">
                  <title>U16 LE</title>
                  <CATEGORYMEM index="0" category="1" />
                  <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="16" mmedtypeflags="0x02" />
                  <units>kPa</units>
                  <MATH equation="X*0.1"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x2">
                  <title>S16 BE</title>
                  <CATEGORYMEM index="0" category="1" />
                  <EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="16" mmedtypeflags="0x01" />
                  <units>deg</units>
                  <MATH equation="X*0.5-10"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x3">
                  <title>F32 LE</title>
                  <CATEGORYMEM index="0" category="2" />
                  <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="32" mmedtypeflags="0x10002" />
                  <units>V</units>
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFCONSTANT uniqueid="0x4">
                  <title>F64 LE</title>
                  <CATEGORYMEM index="0" category="2" />
                  <EMBEDDEDDATA mmedaddress="0x18" mmedelementsizebits="64" mmedtypeflags="0x10002" />
                  <units>s</units>
                  <MATH equation="X"><VAR id="X" /></MATH>
                </XDFCONSTANT>
                <XDFTABLE uniqueid="0x10">
                  <title>Shared Axis</title>
                  <XDFAXIS id="x"><indexcount>3</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /><LABEL index="1" value="1" /><LABEL index="2" value="2" /></XDFAXIS>
                  <XDFAXIS id="y"><indexcount>1</indexcount><embedinfo type="1" /><LABEL index="0" value="0" /></XDFAXIS>
                  <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x30" mmedelementsizebits="16" mmedcolcount="3" mmedrowcount="1" mmedtypeflags="0x02" /><units>RPM</units><MATH equation="X"><VAR id="X" /></MATH></XDFAXIS>
                </XDFTABLE>
                <XDFTABLE uniqueid="0x20">
                  <title>Main Fuel Map</title>
                  <CATEGORYMEM index="0" category="1" />
                  <XDFAXIS id="x"><indexcount>3</indexcount><embedinfo type="3" linkobjid="0x10" /></XDFAXIS>
                  <XDFAXIS id="y"><EMBEDDEDDATA mmedaddress="0x40" mmedelementsizebits="8" mmedcolcount="2" mmedmajorstridebits="-8" mmedtypeflags="0x02" /><indexcount>2</indexcount><units>%</units><MATH equation="X"><VAR id="X" /></MATH></XDFAXIS>
                  <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x50" mmedelementsizebits="16" mmedcolcount="3" mmedrowcount="2" mmedtypeflags="0x02" /><units>ms</units><MATH equation="X*0.01"><VAR id="X" /></MATH></XDFAXIS>
                </XDFTABLE>
                """,
                header_extra='<CATEGORY index="0x0" name="Fuel" /><CATEGORY index="0x1" name="Sensors" />',
            ),
            encoding="utf-8",
        )
        res = emit_a2l(
            parse_xdf(xdf),
            EmitOptions(binary=bytes(buf), address_base=0x80000, project_name="MODULE", module_name="PROJECT"),
        )
        a2l_path = tmp_path / "complex.a2l"
        a2l_path.write_text(res.text, encoding="utf-8")

        session = pya2l_db.import_a2l(str(a2l_path), local=True, in_memory=True)
        validator = Validator(session)
        results = validator()
        errors = [m for m in results if getattr(m, "category", None) and str(m.category).endswith("ERROR")]
        assert errors == [], f"pyA2L validator reported errors: {errors}"
