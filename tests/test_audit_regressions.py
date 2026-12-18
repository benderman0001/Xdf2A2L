"""Regression tests for every defect found during the independent release audit."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from xdf2a2l.cli import format_report, main as cli_main
from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.equations import Equation, EquationError
from xdf2a2l.model import AXIS_EMBEDDED
from xdf2a2l.names import NameRegistry
from xdf2a2l.roundtrip import _parse_a2l, verify_roundtrip
from xdf2a2l.xdf import parse_xdf


def _write_xdf(tmp_path: Path, name: str, body: str, header_extra: str = "", raw_prefix: bytes = b"") -> Path:
    xml = (
        '<XDFFORMAT version="1.80">'
        '<XDFHEADER>'
        '<deftitle>Regression Fixture</deftitle>'
        '<BASEOFFSET offset="0" subtract="0" />'
        '<DEFAULTS datasizeinbits="8" sigdigits="2" outputtype="1" signed="0" lsbfirst="0" float="0" />'
        f'{header_extra}'
        '</XDFHEADER>'
        f'{body}'
        '</XDFFORMAT>'
    )
    p = tmp_path / name
    p.write_bytes(raw_prefix + xml.encode("utf-8"))
    return p


class TestAsap2ComplianceFixes:
    def test_v01_mandatory_limits_always_emitted(self, tmp_path):
        p = _write_xdf(tmp_path, "limits.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>NoLimits</title>
            <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8" />
          </XDFCONSTANT>
          <XDFCONSTANT uniqueid="0x2">
            <title>OnlyMin</title>
            <EMBEDDEDDATA mmedaddress="0x01" mmedelementsizebits="8" />
            <min>10.0</min>
          </XDFCONSTANT>
          <XDFTABLE uniqueid="0x3">
            <title>CurveNoAxisLim</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>4</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        a2l = _parse_a2l(res.text)
        assert a2l.characteristics["NoLimits"].lower == 0.0
        assert a2l.characteristics["NoLimits"].upper == 0.0
        assert a2l.characteristics["OnlyMin"].lower == 10.0
        assert a2l.characteristics["OnlyMin"].upper == 10.0
        for ap in a2l.axis_pts.values():
            assert ap.lower is not None and ap.upper is not None
        for ad in a2l.characteristics["CurveNoAxisLim"].axis_descrs:
            assert ad.lower is not None and ad.upper is not None

    def test_v02_descending_values_keep_index_incr(self, tmp_path):
        p = _write_xdf(tmp_path, "desc.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>DescVals</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>4</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        binary = bytearray(64)
        binary[0x10:0x14] = bytes([100, 80, 60, 40])
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(binary)))
        assert "INDEX_INCR" in res.text
        assert "INDEX_DECR" not in res.text
        a2l_p = tmp_path / "desc.a2l"
        a2l_p.write_text(res.text, encoding="latin-1")
        assert verify_roundtrip(str(p), str(a2l_p), bytes(binary)).ok

    def test_v02_negative_unit_stride_axis_uses_index_decr(self, tmp_path):
        p = _write_xdf(tmp_path, "neg_axis.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>NegAxis</title>
            <XDFAXIS id="x">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedmajorstridebits="-8"/>
              <indexcount>4</indexcount>
            </XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        binary = bytearray(64)
        binary[0x10:0x14] = bytes([40, 30, 20, 10])  # index 0 is at 0x13 (10), index 3 at 0x10 (40)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(binary)))
        assert "INDEX_DECR" in res.text
        a2l_p = tmp_path / "neg_axis.a2l"
        a2l_p.write_text(res.text, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), bytes(binary))
        assert vr.ok, vr.text

    def test_v03_v04_v06_format_fix_axis_and_no_input_quantity(self, tmp_path):
        p = _write_xdf(tmp_path, "fmt.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>LblCurve</title>
            <XDFAXIS id="x"><indexcount>3</indexcount><LABEL value="A"/><LABEL value="B"/><LABEL value="C"/></XDFAXIS>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="3"/>
              <outputtype>1</outputtype><decimalpl>3</decimalpl>
            </XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        assert 'FORMAT "%10.3"' in res.text
        assert "%.3f" not in res.text
        assert "FIX_AXIS" in res.text
        assert "FIX_AXIS_PAR_DIST 0 1 3" in res.text
        assert "STD_AXIS" not in res.text
        assert "NO_INPUT_QUANTITY" in res.text
        assert "IQ_" not in res.text

    def test_v05_name_registry_no_collision(self):
        reg = NameRegistry()
        a = reg.make("Foo")
        b = reg.make("Foo")
        c = reg.make("Foo_2")
        assert len({a, b, c}) == 3
        assert reg.used(b) and reg.used(c)

    def test_v07_missing_xdfaxis_synthesizes_fix_axis(self, tmp_path):
        p = _write_xdf(tmp_path, "noaxis.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>BareMap</title>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="3"/></XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        a2l = _parse_a2l(res.text)
        assert len(a2l.characteristics["BareMap"].axis_descrs) == 2

    def test_v08_header_comment_escapes_close_token(self, tmp_path):
        p = _write_xdf(tmp_path, "cmt.xdf", "")
        p.write_text(p.read_text().replace("Regression Fixture", "ECU */ INJECTED"), encoding="utf-8")
        res = emit_a2l(parse_xdf(p))
        header = res.text.split("/begin PROJECT")[0]
        assert header.count("*/") == 1


class TestDataIntegrityFixes:
    def test_v09_strided_table_reported_lossy(self, tmp_path):
        p = _write_xdf(tmp_path, "stride.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>GappedMap</title>
            <XDFAXIS id="x"><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="y"><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="2"
                            mmedmajorstridebits="16" mmedminorstridebits="16" />
            </XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        assert any(e.severity == "lossy" and "non-contiguous" in e.detail for e in res.log)

    def test_v10_cell_scoped_math_reported_lossy(self, tmp_path):
        p = _write_xdf(tmp_path, "cellmath.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>CellScoped</title>
            <XDFAXIS id="x"><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/>
              <MATH row="0" col="0" equation="X*10"><VAR id="X"/></MATH>
              <MATH row="0" col="1" equation="X*20"><VAR id="X"/></MATH>
            </XDFAXIS>
          </XDFTABLE>
        """)
        doc = parse_xdf(p)
        assert doc.definitions[0].has_cell_scoped_equations is True
        res = emit_a2l(doc, EmitOptions(binary=bytes(64)))
        assert any(e.severity == "lossy" and "cell-scoped" in e.detail for e in res.log)

    def test_v11_rangelow_rangehigh_preserved(self, tmp_path):
        p = _write_xdf(tmp_path, "range.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>RangeConst</title>
            <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
            <rangelow>10.0</rangelow><rangehigh>500.0</rangehigh>
          </XDFCONSTANT>
        """)
        doc = parse_xdf(p)
        assert doc.definitions[0].minimum == 10.0
        assert doc.definitions[0].maximum == 500.0

    def test_v12_patches_flags_checksums_labels_in_report(self, tmp_path):
        p = _write_xdf(tmp_path, "report_items.xdf", """
          <XDFPATCH uniqueid="0x100">
            <title>GhostCamsPatch</title>
            <XDFPATCHENTRY name="step1" address="0x10" datasize="2" patchdata="AABB" basedata="0000"/>
          </XDFPATCH>
          <XDFFLAG uniqueid="0x101"><title>EnableLaunch</title></XDFFLAG>
          <XDFCHECKSUM uniqueid="0x102"><title>MainCsum</title></XDFCHECKSUM>
          <XDFTABLE uniqueid="0x103">
            <title>GearTbl</title>
            <XDFAXIS id="x"><indexcount>2</indexcount><LABEL value="FirstGear"/><LABEL value="SecondGear"/></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/></XDFAXIS>
          </XDFTABLE>
        """)
        doc = parse_xdf(p)
        res = emit_a2l(doc, EmitOptions(binary=bytes(64)))
        rep = format_report(res, str(p), None, None, EmitOptions(), doc)
        for needle in ("GhostCamsPatch", "EnableLaunch", "MainCsum", "FirstGear"):
            assert needle in rep

    def test_v13_embedded_axis_with_cached_labels_stays_embedded(self, tmp_path):
        p = _write_xdf(tmp_path, "emb_lbl.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>EmbLbl</title>
            <XDFAXIS id="x">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
              <indexcount>2</indexcount>
              <LABEL index="0" value="1000"/><LABEL index="1" value="2000"/>
            </XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/></XDFAXIS>
          </XDFTABLE>
        """)
        ax = parse_xdf(p).definitions[0].axes["x"]
        assert ax.source == AXIS_EMBEDDED
        assert ax.address == 0x10

    def test_v14_indexcount_fallback_when_mmedrowcount_omitted(self, tmp_path):
        p = _write_xdf(tmp_path, "idx.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>IdxOnly</title>
            <XDFAXIS id="x"><indexcount>4</indexcount></XDFAXIS>
            <XDFAXIS id="y"><indexcount>3</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/></XDFAXIS>
          </XDFTABLE>
        """)
        d = parse_xdf(p).definitions[0]
        assert (d.rows, d.cols) == (3, 4)
        assert d.a2l_type() == "MAP"

    def test_v15_missing_uniqueid_does_not_crosswire_axes(self, tmp_path):
        p = _write_xdf(tmp_path, "nouid.xdf", """
          <XDFTABLE>
            <title>TableA</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/></XDFAXIS>
          </XDFTABLE>
          <XDFTABLE>
            <title>TableB</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x30" mmedelementsizebits="8"/><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x40" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/></XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(128)))
        a2l = _parse_a2l(res.text)
        ref_a = a2l.characteristics["TableA"].axis_descrs[0].axis_pts_ref
        ref_b = a2l.characteristics["TableB"].axis_descrs[0].axis_pts_ref
        assert ref_a != ref_b
        assert a2l.axis_pts[ref_a].address == 0x10
        assert a2l.axis_pts[ref_b].address == 0x30

    def test_v16_small_slope_dedup_no_collision(self, tmp_path):
        p = _write_xdf(tmp_path, "small.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>SmallA</title><EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8"/><MATH equation="X*1e-13"/></XDFCONSTANT>
          <XDFCONSTANT uniqueid="0x2"><title>SmallB</title><EMBEDDEDDATA mmedaddress="0x1" mmedelementsizebits="8"/><MATH equation="X*2e-13"/></XDFCONSTANT>
        """)
        a2l = _parse_a2l(emit_a2l(parse_xdf(p)).text)
        assert a2l.compu_methods[a2l.characteristics["SmallA"].conversion].a == pytest.approx(1e-13)
        assert a2l.compu_methods[a2l.characteristics["SmallB"].conversion].a == pytest.approx(2e-13)

    def test_v17_negative_address_rejected(self, tmp_path):
        p = tmp_path / "neg.xdf"
        p.write_text(
            '<XDFFORMAT version="1.80"><XDFHEADER><deftitle>N</deftitle>'
            '<BASEOFFSET offset="0x200" subtract="1"/></XDFHEADER>'
            '<XDFCONSTANT uniqueid="0x1"><title>NegConst</title>'
            '<EMBEDDEDDATA mmedaddress="0x100" mmedelementsizebits="8"/></XDFCONSTANT></XDFFORMAT>',
            encoding="utf-8",
        )
        res = emit_a2l(parse_xdf(p))
        assert res.stats["characteristics"] == 0
        assert any(e.severity == "unsupported" and "negative" in e.detail for e in res.log)


class TestVerifierAndInputHardeningFixes:
    def test_v18_verifier_catches_structural_corruption(self, tmp_path):
        p = _write_xdf(tmp_path, "rt.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>MapOne</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>3</indexcount></XDFAXIS>
            <XDFAXIS id="y"><EMBEDDEDDATA mmedaddress="0x18" mmedelementsizebits="8"/><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="3"/><min>0</min><max>255</max></XDFAXIS>
          </XDFTABLE>
        """)
        binary = bytes(range(64))
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=binary))
        # Mutate: delete AXIS_DESCR, change MAP->VALUE, corrupt MaxAxisPoints, dangling CM
        mut = re.sub(r"/begin AXIS_DESCR.*?/end AXIS_DESCR", "", res.text, flags=re.DOTALL)
        mut = mut.replace("MAP  /* type */", "VALUE  /* type */")
        mut = mut.replace("3  /* maxAxisPoints */", "1  /* maxAxisPoints */")
        mut = re.sub(r"CM_\S+\s+/\* conversion \*/", "NONEXISTENT_CM  /* conversion */", mut)
        mut_p = tmp_path / "mut.a2l"
        mut_p.write_text(mut, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(mut_p), binary)
        assert not vr.ok
        assert vr.stats["problems"] >= 3

    def test_v18_duplicate_and_double_space_titles_roundtrip_pass(self, tmp_path):
        p = _write_xdf(tmp_path, "dups.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>DupConst</title><EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/></XDFCONSTANT>
          <XDFCONSTANT uniqueid="0x2"><title>DupConst</title><EMBEDDEDDATA mmedaddress="0x01" mmedelementsizebits="8"/></XDFCONSTANT>
          <XDFCONSTANT uniqueid="0x3"><title>Fuel  Map</title><EMBEDDEDDATA mmedaddress="0x02" mmedelementsizebits="8"/></XDFCONSTANT>
        """)
        binary = bytes([10, 20, 30] + [0] * 30)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=binary))
        a2l_p = tmp_path / "dups.a2l"
        a2l_p.write_text(res.text, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), binary)
        assert vr.ok, vr.text

    def test_v18_truncated_a2l_returns_fail_not_crash(self, tmp_path):
        p = _write_xdf(tmp_path, "one.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>C1</title><EMBEDDEDDATA mmedaddress="0x0" mmedelementsizebits="8"/></XDFCONSTANT>
        """)
        trunc = tmp_path / "trunc.a2l"
        trunc.write_text("/begin CHARACTERISTIC Broken", encoding="latin-1")
        vr = verify_roundtrip(str(p), str(trunc), bytes(16))
        assert not vr.ok

    def test_v19_non_latin1_sanitized_no_crash(self, tmp_path):
        p = _write_xdf(tmp_path, "uni.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>Resistance Ω</title>
            <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
            <units>Ω</units>
          </XDFCONSTANT>
        """)
        out = tmp_path / "uni.a2l"
        rc = cli_main(["convert", str(p), "-o", str(out)])
        assert rc == 0
        assert out.exists()

    def test_v20_equation_divzero_and_overflow_raise_equation_error(self):
        for expr in ("1/(X-1)", "X/0", "1e308*10"):
            with pytest.raises(EquationError):
                Equation(expr).affine()

    def test_v21_prelude_and_latin1_xdf_parse_cleanly(self, tmp_path):
        p1 = _write_xdf(tmp_path, "pre.xdf", "", raw_prefix=b"<!-- Written 01/01/2026 -- TunerPro -->\n")
        assert parse_xdf(p1).title == "Regression Fixture"
        p2 = tmp_path / "lat1.xdf"
        p2.write_bytes(b'<XDFFORMAT version="1.80"><XDFHEADER><deftitle>Temp \xb0C</deftitle></XDFHEADER></XDFFORMAT>')
        doc2 = parse_xdf(p2)
        assert doc2.title == "Temp \u00b0C"
        assert any("CP1252" in w for w in doc2.warnings)


class TestRecheckRegressions:
    """Separate regression tests for every failure reproduced by xdf2a2l-fixed-recheck.py
    and the strict emission / verifier soundness invariants."""

    @staticmethod
    def _curve_fixture(tmp_path, binary=None):
        p = _write_xdf(tmp_path, "curve.xdf", """
          <XDFTABLE>
            <title>Curve</title>
            <XDFAXIS id="x">
              <indexcount>4</indexcount>
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
              <min>10</min><max>20</max>
            </XDFAXIS>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/>
            </XDFAXIS>
          </XDFTABLE>
        """)
        b = bytes(range(128)) if binary is None else binary
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=b))
        return p, b, res

    def test_axis_descr_count_corrupt_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = re.sub(r"(/begin AXIS_DESCR.*?)4  /\* maxAxisPoints \*/", r"\g<1>1  /* maxAxisPoints */", res.text, flags=re.S)
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_axis_descr_ref_type_corrupt_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = res.text.replace("COM_AXIS  /* attribute */", "STD_AXIS  /* attribute */")
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_axis_descr_conversion_missing_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = re.sub(r"(/begin AXIS_DESCR.*?)CM_raw  /\* conversion \*/", r"\g<1>MISSING_CM /* conversion */", res.text, flags=re.S)
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_axis_descr_lower_missing_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = re.sub(r"(/begin AXIS_DESCR.*?)10\.0  /\* lowerLimit \*/", r"\1", res.text, flags=re.S)
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_axis_pts_limits_corrupt_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = re.sub(r"(/begin AXIS_PTS.*?)10\.0  /\* lowerLimit \*/", r"\g<1>999.0 /* lowerLimit */", res.text, flags=re.S)
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_a2l_missing_end_project_module_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = res.text.split("/end MODULE")[0]
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_invalid_byte_order_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = res.text.replace("MSB_FIRST", "NOT_BYTE_ORDER")
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_invalid_record_direction_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path)
        bad = res.text.replace("ROW_DIR DIRECT", "INVALID DIRECT")
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_nan_and_inf_limits_do_not_crash(self, tmp_path):
        p = _write_xdf(tmp_path, "badlimits.xdf", """
          <XDFCONSTANT>
            <title>Bits</title>
            <EMBEDDEDDATA mmedaddress="0x10"/>
            <min>NaN</min>
            <max>inf</max>
          </XDFCONSTANT>
        """)
        b = bytes(range(128))
        doc = parse_xdf(p)
        assert doc.definitions[0].minimum is None
        assert doc.definitions[0].maximum is None
        res = emit_a2l(doc, EmitOptions(binary=b))
        assert res.stats["characteristics"] == 1
        assert not re.search(r"\b(nan|inf)\b", res.text, re.I)

    def test_malformed_address_rejected_and_nonzero_cli_exit(self, tmp_path):
        p = _write_xdf(tmp_path, "badaddr.xdf", """
          <XDFCONSTANT>
            <title>Malformed</title>
            <EMBEDDEDDATA mmedaddress="garbage"/>
          </XDFCONSTANT>
        """)
        b = bytes(range(128))
        bp = tmp_path / "f.bin"
        bp.write_bytes(b)
        out = tmp_path / "f.a2l"
        doc = parse_xdf(p)
        assert not doc.definitions[0].storage_ok
        res = emit_a2l(doc, EmitOptions(binary=b))
        assert res.stats["characteristics"] == 0
        assert res.stats["unsupported"] >= 1
        rc = cli_main(["convert", str(p), "-o", str(out), "--bin", str(bp)])
        assert rc != 0

    def test_axis_address_corrupted_identical_zero_data_rejected(self, tmp_path):
        p, b, res = self._curve_fixture(tmp_path, binary=bytes(128))
        bad = re.sub(r"(/begin AXIS_PTS.*?)16  /\* address \*/", r"\g<1>24 /* address */", res.text, flags=re.S)
        a2l_p = tmp_path / "bad.a2l"
        a2l_p.write_text(bad, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_out_of_bounds_not_emitted_as_valid_characteristic(self, tmp_path):
        p = _write_xdf(tmp_path, "oob.xdf", """
          <XDFCONSTANT>
            <title>FarConst</title>
            <EMBEDDEDDATA mmedaddress="0x9999" mmedelementsizebits="8"/>
          </XDFCONSTANT>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0
        assert "/begin CHARACTERISTIC" not in res.text

    def test_non_contiguous_not_emitted_as_valid_characteristic(self, tmp_path):
        p = _write_xdf(tmp_path, "strided.xdf", """
          <XDFTABLE>
            <title>Strided</title>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"
                            mmedrowcount="2" mmedcolcount="2"
                            mmedmajorstridebits="16" mmedminorstridebits="16"/>
            </XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0
        assert "/begin CHARACTERISTIC" not in res.text

    def test_non_affine_not_emitted_as_valid_characteristic(self, tmp_path):
        p = _write_xdf(tmp_path, "nonaff.xdf", """
          <XDFCONSTANT>
            <title>QuadConst</title>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
            <MATH equation="X*X"/>
          </XDFCONSTANT>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0
        assert "/begin CHARACTERISTIC" not in res.text

    def test_cell_scoped_math_not_emitted_as_valid_characteristic(self, tmp_path):
        p = _write_xdf(tmp_path, "cellmath.xdf", """
          <XDFTABLE>
            <title>CellScoped</title>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/>
              <MATH equation="X" row="0" col="0"/>
              <MATH equation="X*2" row="0" col="1"/>
            </XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0
        assert "/begin CHARACTERISTIC" not in res.text

    def test_verify_never_passes_when_required_comparisons_skipped(self, tmp_path):
        p = _write_xdf(tmp_path, "nonaff_v.xdf", """
          <XDFCONSTANT>
            <title>QuadConst</title>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
            <MATH equation="X*X"/>
          </XDFCONSTANT>
        """)
        b = bytes(64)
        res = emit_a2l(parse_xdf(p), EmitOptions(binary=b))
        a2l_p = tmp_path / "out.a2l"
        a2l_p.write_text(res.text, encoding="latin-1")
        vr = verify_roundtrip(str(p), str(a2l_p), b)
        assert not vr.ok
        assert vr.stats["skipped"] >= 1
        assert vr.stats["problems"] >= 1
