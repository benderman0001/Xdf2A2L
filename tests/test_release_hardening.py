"""Release-hardening regression tests covering all independent audit findings."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from xdf2a2l.cli import main as cli_main
from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.model import AXIS_LINKED, AXIS_UNRESOLVED
from xdf2a2l.names import MAX_LEN, NameRegistry
from xdf2a2l.roundtrip import _parse_a2l, verify_roundtrip
from xdf2a2l.xdf import XdfParseError, parse_xdf


def _write_xdf(tmp_path: Path, name: str, body: str, header_extra: str = "", prefix: bytes = b"") -> Path:
    xml = (
        '<XDFFORMAT version="1.80">'
        '<XDFHEADER>'
        '<deftitle>Release Hardening</deftitle>'
        '<BASEOFFSET offset="0" subtract="0" />'
        '<DEFAULTS datasizeinbits="8" sigdigits="2" outputtype="1" signed="0" lsbfirst="0" float="0" />'
        f'{header_extra}'
        '</XDFHEADER>'
        f'{body}'
        '</XDFFORMAT>'
    )
    p = tmp_path / name
    p.write_bytes(prefix + xml.encode("utf-8"))
    return p


class TestHighSeverityFixes:
    def test_h1_verifier_noncontig_does_not_crash(self, tmp_path):
        xdf = _write_xdf(tmp_path, "strided.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>StridedMap</title>
            <XDFAXIS id="x"><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="y"><indexcount>2</indexcount></XDFAXIS>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="2"
                            mmedmajorstridebits="16" mmedminorstridebits="16" />
            </XDFAXIS>
          </XDFTABLE>
        """)
        a2l = tmp_path / "strided.a2l"
        a2l.write_text("""ASAP2_VERSION 1 61
/begin PROJECT P "Audit"
  /begin MODULE M "Audit"
    /begin MOD_COMMON "" BYTE_ORDER MSB_FIRST /end MOD_COMMON
    /begin COMPU_METHOD CM_raw "" IDENTICAL "%10.2" "" /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_FNC_UBYTE_ROW_DIR FNC_VALUES 1 UBYTE ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC StridedMap "StridedMap" MAP 16 RL_FNC_UBYTE_ROW_DIR 0 CM_raw 0.0 0.0
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_raw 2 0.0 0.0 FIX_AXIS_PAR_DIST 0 1 2 /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_raw 2 0.0 0.0 FIX_AXIS_PAR_DIST 0 1 2 /end AXIS_DESCR
      BYTE_ORDER MSB_FIRST
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
""", encoding="latin-1")
        vr = verify_roundtrip(str(xdf), str(a2l), bytes(64))
        assert not vr.ok
        assert vr.stats["noncontiguous"] == 1

    def test_h1_verifier_float16_does_not_crash(self, tmp_path):
        xdf = _write_xdf(tmp_path, "f16.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>F16Test</title>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="16"/>
          </XDFCONSTANT>
        """)
        a2l = tmp_path / "f16.a2l"
        a2l.write_text("""ASAP2_VERSION 1 61
/begin PROJECT P "W2"
  /begin MODULE M "W2"
    /begin MOD_COMMON "" BYTE_ORDER MSB_FIRST /end MOD_COMMON
    /begin COMPU_METHOD CM_raw "" IDENTICAL "%10.2" "" /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_F16 FNC_VALUES 1 FLOAT16_IEEE ROW_DIR DIRECT /end RECORD_LAYOUT
    /begin CHARACTERISTIC F16Test "F16Test" VALUE 16 RL_F16 0 CM_raw 0.0 0.0 BYTE_ORDER MSB_FIRST /end CHARACTERISTIC
  /end MODULE
/end PROJECT
""", encoding="latin-1")
        vr = verify_roundtrip(str(xdf), str(a2l), bytes(64))
        assert not vr.ok
        assert vr.stats["problems"] >= 1

    def test_h2_verifier_rejects_structural_and_semantic_corruptions(self, tmp_path):
        xdf = _write_xdf(tmp_path, "corrupt.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>CurveOne</title>
            <XDFAXIS id="x">
              <indexcount>3</indexcount>
              <LABEL value="A"/><LABEL value="B"/><LABEL value="C"/>
            </XDFAXIS>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="3" />
              <units>rpm</units>
            </XDFAXIS>
          </XDFTABLE>
          <XDFCONSTANT uniqueid="0x2">
            <title>ConstTwo</title>
            <EMBEDDEDDATA mmedaddress="0x30" mmedelementsizebits="8" />
            <units>degC</units>
          </XDFCONSTANT>
        """)
        binary = bytes(range(128))
        base_a2l = emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary)).text

        mutations = [
            base_a2l.replace("IDENTICAL  /* conversionType */", "BOGUS_KIND  /* conversionType */"),
            base_a2l.replace('"rpm"  /* unit */', '"WRONG_UNIT"  /* unit */'),
            base_a2l.replace("NO_INPUT_QUANTITY", "BOGUS_IQ"),
            base_a2l.replace("FIX_AXIS_PAR_DIST 0 1 3", ""),
            base_a2l.replace("FNC_VALUES 1 UBYTE ROW_DIR DIRECT", "FNC_VALUES 999 UBYTE ROW_DIR PBYTE"),
            base_a2l.replace('FORMAT "%10.2"', 'FORMAT "NOT_A_FORMAT"'),
            base_a2l.replace("0  /* maxDiff */", "GARBAGE_DIFF  /* maxDiff */"),
            base_a2l.replace("/begin CHARACTERISTIC ConstTwo", "/begin CHARACTERISTIC CurveOne"),
            base_a2l.replace("0.0  /* lowerLimit */\n    0.0  /* upperLimit */", "9999.0  /* lowerLimit */\n    -9999.0  /* upperLimit */"),
            base_a2l.replace("ASAP2_VERSION 1 61", ""),
        ]
        # Also test moving a CHARACTERISTIC outside MODULE/PROJECT
        m = re.search(r"  /begin CHARACTERISTIC ConstTwo.*?  /end CHARACTERISTIC", base_a2l, re.S)
        assert m is not None
        mutations.append(base_a2l.replace(m.group(0), "") + "\n" + m.group(0) + "\n")

        for idx, mut in enumerate(mutations):
            p = tmp_path / f"mut_{idx}.a2l"
            p.write_text(mut, encoding="latin-1")
            vr = verify_roundtrip(str(xdf), str(p), binary)
            assert not vr.ok, f"mutation {idx} falsely passed:\n{vr.text}"

    def test_h2_unresolved_axis_strict_mode_and_banner(self, tmp_path):
        xdf = _write_xdf(tmp_path, "unres.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>BrokenLink</title>
            <XDFAXIS id="x"><indexcount>4</indexcount><embedinfo type="3" linkobjid="0xDEAD"/></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        binary = bytes(range(64))
        a2l = tmp_path / "unres.a2l"
        a2l.write_text(emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary)).text, encoding="latin-1")
        vr_default = verify_roundtrip(str(xdf), str(a2l), binary)
        assert not vr_default.ok
        assert vr_default.stats["axis_unresolved"] == 1
        assert "unresolved XDF axes" in vr_default.text
        vr_lenient = verify_roundtrip(str(xdf), str(a2l), binary, strict=False)
        assert vr_lenient.ok
        assert "PASS (incomplete" in vr_lenient.text

    def test_h3_comment_token_in_string_and_line_comments(self, tmp_path):
        xdf = _write_xdf(tmp_path, "cmt_str.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>Fuel /* test */ ratio</title>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" />
            <min>0</min><max>255</max>
          </XDFCONSTANT>
        """)
        binary = bytes(range(64))
        text = emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary)).text
        # Also inject a standard ASAP2 // line comment inside the CHARACTERISTIC block
        text = text.replace("VALUE  /* type */", "VALUE // line comment")
        a2l = tmp_path / "cmt_str.a2l"
        a2l.write_text(text, encoding="latin-1")
        vr = verify_roundtrip(str(xdf), str(a2l), binary)
        assert vr.ok, vr.text

    def test_h4_axis_pts_dedup_preserves_distinct_limits(self, tmp_path):
        xdf = _write_xdf(tmp_path, "dedup.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>TableA</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>4</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
          <XDFTABLE uniqueid="0x2">
            <title>TableB</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>4</indexcount><min>0</min><max>6000</max></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x30" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        binary = bytes(range(128))
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary))
        assert res.stats["axis_pts"] == 2
        a2l = tmp_path / "dedup.a2l"
        a2l.write_text(res.text, encoding="latin-1")
        vr = verify_roundtrip(str(xdf), str(a2l), binary)
        assert vr.ok, vr.text

    def test_h5_malformed_embedded_attrs_rejected(self, tmp_path):
        xdf = _write_xdf(tmp_path, "badattrs.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>BadAttrs</title>
            <XDFAXIS id="z">
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="not_a_num"
                            mmedtypeflags="garbage" mmedrowcount="abc" mmedcolcount="-5"
                            mmedmajorstridebits="xyz" mmedminorstridebits="qqq" />
            </XDFAXIS>
          </XDFTABLE>
        """)
        doc = parse_xdf(xdf)
        assert not doc.definitions[0].storage_ok
        res = emit_a2l(doc, EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0
        assert res.stats["unsupported"] >= 1

    def test_h6_utf16_xxe_entity_guard_blocks_entities(self, tmp_path):
        xml_str = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<!DOCTYPE foo [<!ENTITY x "hello">]>'
            '<XDFFORMAT version="1.80"><XDFHEADER><deftitle>&x;</deftitle></XDFHEADER></XDFFORMAT>'
        )
        p = tmp_path / "utf16_xxe.xdf"
        p.write_bytes(xml_str.encode("utf-16"))
        with pytest.raises(XdfParseError):
            parse_xdf(p)


class TestMediumAndLowSeverityFixes:
    def test_m1_indexcount_mismatch_logged_in_emit(self, tmp_path):
        xdf = _write_xdf(tmp_path, "idx_mm.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>DimMismatch</title>
            <XDFAXIS id="x"><indexcount>8</indexcount></XDFAXIS>
            <XDFAXIS id="y"><indexcount>5</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="3"/><min>0</min><max>10</max></XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(64)))
        assert any("indexcount" in e.detail for e in res.log if e.severity == "lossy")

    def test_m2_omitted_axis_limits_logged(self, tmp_path):
        xdf = _write_xdf(tmp_path, "ax_lim.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>AxisNoLimits</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><indexcount>4</indexcount></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/><min>0</min><max>100</max></XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(64)))
        assert res.stats["omitted"] >= 1

    def test_m3_zero_slope_not_emitted_as_coeffs_linear(self, tmp_path):
        xdf = _write_xdf(tmp_path, "zero.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>ConstEq</title>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
            <MATH equation="42"/>
          </XDFCONSTANT>
        """)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0
        assert "COEFFS_LINEAR" not in res.text

    def test_m4_reserved_keywords_escaped(self, tmp_path):
        xdf = _write_xdf(tmp_path, "kw.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>FORMAT</title><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/></XDFCONSTANT>
          <XDFCONSTANT uniqueid="0x2"><title>BYTE_ORDER</title><EMBEDDEDDATA mmedaddress="0x11" mmedelementsizebits="8"/></XDFCONSTANT>
        """)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(64)))
        assert "/begin CHARACTERISTIC _FORMAT" in res.text
        assert "/begin CHARACTERISTIC _BYTE_ORDER" in res.text

    def test_m5_fix_axis_uses_identity_not_raw_math(self, tmp_path):
        xdf = _write_xdf(tmp_path, "fix_math.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>LabelWithMath</title>
            <XDFAXIS id="x">
              <indexcount>3</indexcount>
              <LABEL value="Low"/><LABEL value="Mid"/><LABEL value="High"/>
              <MATH equation="X*32+100"/>
            </XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="3"/></XDFAXIS>
          </XDFTABLE>
        """)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(64)))
        a2l = _parse_a2l(res.text)
        ad = a2l.characteristics["LabelWithMath"].axis_descrs[0]
        cm = a2l.compu_methods[ad.conversion]
        assert cm.kind == "IDENTICAL" and cm.a == 1.0 and cm.b == 0.0

    def test_m6_multicell_constant_rejected(self, tmp_path):
        xdf = _write_xdf(tmp_path, "mc.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>MultiCellConst</title>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="3"/>
          </XDFCONSTANT>
        """)
        doc = parse_xdf(xdf)
        assert not doc.definitions[0].storage_ok
        res = emit_a2l(doc, EmitOptions(binary=bytes(64)))
        assert res.stats["characteristics"] == 0

    def test_m7_negative_address_base_never_emits_negative_memory_segment(self, tmp_path):
        xdf = _write_xdf(tmp_path, "negbase.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>HighConst</title><EMBEDDEDDATA mmedaddress="0x100" mmedelementsizebits="8"/></XDFCONSTANT>
        """)
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(512), address_base=-0x80))
        assert "-128  /* address */" not in res.text

    def test_m8_comment_mentioning_xdfformat_and_iso8859_xml_decl(self, tmp_path):
        xdf1 = _write_xdf(tmp_path, "c1.xdf", "", prefix=b"<!-- Generated <XDFFORMAT> header -->\n")
        assert parse_xdf(xdf1).title == "Release Hardening"
        xdf2 = tmp_path / "c2.xdf"
        xdf2.write_bytes(
            b'<?xml version="1.0" encoding="ISO-8859-1"?>\n'
            b'<XDFFORMAT version="1.80"><XDFHEADER><deftitle>Temp \xb0C</deftitle></XDFHEADER></XDFFORMAT>'
        )
        doc2 = parse_xdf(xdf2)
        assert doc2.title == "Temp \u00b0C"
        assert doc2.warnings == []

    def test_m9_cli_exit_codes_for_skipped_defs_and_verify_bad_xdf(self, tmp_path):
        xdf = _write_xdf(tmp_path, "skipped.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>Quad</title><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><MATH equation="X*X"/></XDFCONSTANT>
        """)
        bp = tmp_path / "b.bin"
        bp.write_bytes(bytes(64))
        out = tmp_path / "out.a2l"
        assert cli_main(["convert", str(xdf), "-o", str(out), "--bin", str(bp)]) == 1

        bad_xdf = tmp_path / "bad.xdf"
        bad_xdf.write_text("<NOTXDF/>", encoding="utf-8")
        assert cli_main(["verify", str(bad_xdf), str(out), "--bin", str(bp)]) == 2

    def test_m10_linkobjid_hex_padding_and_non_clobbering_limits(self, tmp_path):
        xdf = _write_xdf(tmp_path, "link_pad.xdf", """
          <XDFTABLE uniqueid="0x0050">
            <title>Target</title>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/><min>10.0</min></XDFAXIS>
          </XDFTABLE>
          <XDFTABLE uniqueid="0x0060">
            <title>Linker</title>
            <XDFAXIS id="x"><indexcount>4</indexcount><min>0.0</min><max>500.0</max><embedinfo type="3" linkobjid="0x50"/></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        doc = parse_xdf(xdf)
        ax = doc.definitions[1].axes["x"]
        assert ax.source == AXIS_LINKED
        assert ax.minimum == 0.0 and ax.maximum == 500.0

    def test_m11_whitespace_math_roundtrips(self, tmp_path):
        xdf = _write_xdf(tmp_path, "ws_math.xdf", """
          <XDFCONSTANT uniqueid="0x1"><title>BlankMath</title><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/><MATH equation="   "/></XDFCONSTANT>
        """)
        binary = bytes(range(64))
        a2l = tmp_path / "ws_math.a2l"
        a2l.write_text(emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary)).text, encoding="latin-1")
        assert verify_roundtrip(str(xdf), str(a2l), binary).ok

    def test_l1_l2_l3_l4_l5_polish_fixes(self, tmp_path):
        # L1: COMPU_METHOD format non-empty, L2: inverted limits swapped & logged, L3: GROUP dedup
        xdf = _write_xdf(tmp_path, "polish.xdf", """
          <XDFCONSTANT uniqueid="0x1">
            <title>InvDup</title>
            <CATEGORYMEM index="0" category="1"/>
            <CATEGORYMEM index="1" category="1"/>
            <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
            <min>500.0</min><max>10.0</max>
          </XDFCONSTANT>
          <XDFTABLE uniqueid="0x2">
            <title>SingleLogAxis</title>
            <XDFAXIS id="x"><EMBEDDEDDATA mmedaddress="0x20" mmedelementsizebits="8"/><indexcount>2</indexcount><units>Ω</units><MATH equation="5"/></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x30" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="2"/></XDFAXIS>
          </XDFTABLE>
        """, header_extra='<CATEGORY index="0" name="Fuel"/>')
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(64)))
        assert '""  /* format */' not in res.text
        a2l = _parse_a2l(res.text)
        assert a2l.characteristics["InvDup"].lower == 10.0
        assert a2l.characteristics["InvDup"].upper == 500.0
        assert any("inverted limits" in e.detail for e in res.log if e.severity == "lossy")
        m = re.search(r"/begin REF_CHARACTERISTIC(.*?)/end REF_CHARACTERISTIC", res.text, re.S)
        assert m is not None and m.group(1).split() == ["InvDup"]
        # L5: unit non-latin1 logged only once for SingleLogAxis
        unit_logs = [e for e in res.log if "SingleLogAxis" in e.definition and "non-ISO-8859-1" in e.detail]
        assert len(unit_logs) == 1
        # L4: NameRegistry enforces MAX_LEN on duplicate suffixes
        reg = NameRegistry()
        n1 = reg.make("A" * MAX_LEN)
        n2 = reg.make("A" * MAX_LEN)
        assert n1 != n2 and len(n1) <= MAX_LEN and len(n2) <= MAX_LEN


class TestFinalCandidateFixes:
    """Regression tests for final release candidate requirements."""

    @pytest.mark.parametrize(
        "header_xml",
        [
            '<BASEOFFSET offset="0x100" subtract="yes"/>',
            '<BASEOFFSET offset="0x100" subtract="2"/>',
            '<BASEOFFSET offset="0x100" subtract="-1"/>',
            '<BASEOFFSET subtract="garbage"/>',
            '<BASEOFFSET offset="not_a_number" subtract="0"/>',
            '<DEFAULTS datasizeinbits="abc" signed="0" lsbfirst="0" float="0"/>',
            '<DEFAULTS datasizeinbits="12" signed="0" lsbfirst="0" float="0"/>',
            '<DEFAULTS datasizeinbits="0" signed="0" lsbfirst="0" float="0"/>',
            '<DEFAULTS datasizeinbits="-8" signed="0" lsbfirst="0" float="0"/>',
            '<DEFAULTS datasizeinbits="8" signed="true" lsbfirst="0" float="0"/>',
            '<DEFAULTS datasizeinbits="8" signed="2" lsbfirst="0" float="0"/>',
            '<DEFAULTS datasizeinbits="8" signed="0" lsbfirst="intel" float="0"/>',
            '<DEFAULTS datasizeinbits="8" signed="0" lsbfirst="2" float="0"/>',
            '<DEFAULTS datasizeinbits="32" signed="0" lsbfirst="0" float="yes"/>',
            '<DEFAULTS datasizeinbits="32" signed="0" lsbfirst="0" float="2"/>',
            '<DEFAULTS datasizeinbits="8" signed="0" lsbfirst="0" float="1"/>',
            '<DEFAULTS datasizeinbits="16" signed="0" lsbfirst="0" float="1"/>',
            '<DEFAULTS float="1"/>',
            '<DEFAULTS datasizeinbits="8" sigdigits="abc"/>',
            '<DEFAULTS datasizeinbits="8" sigdigits="-1"/>',
            '<DEFAULTS datasizeinbits="8" outputtype="decimal"/>',
            '<DEFAULTS datasizeinbits="8" outputtype="0"/>',
            '<DEFAULTS datasizeinbits="8" outputtype="99"/>',
            '<REGION size="garbage"/>',
            '<REGION size="-16"/>',
            '<CATEGORY index="bad" name="Fuel"/>',
            '<CATEGORY index="-1" name="Fuel"/>',
            '<CATEGORY name="MissingIndex"/>',
        ],
    )
    def test_malformed_header_attributes_raise_parse_error(self, tmp_path, header_xml):
        p = tmp_path / "bad_hdr.xdf"
        p.write_text(
            f'<XDFFORMAT version="1.80"><XDFHEADER><deftitle>BadHdr</deftitle>'
            f'{header_xml}</XDFHEADER></XDFFORMAT>',
            encoding="utf-8",
        )
        with pytest.raises(XdfParseError):
            parse_xdf(p)

    def test_valid_header_defaults_and_baseoffset_still_parse(self, tmp_path):
        p = tmp_path / "good_hdr.xdf"
        p.write_text(
            '<XDFFORMAT version="1.80"><XDFHEADER><deftitle>GoodHdr</deftitle>'
            '<BASEOFFSET offset="0x100" subtract="1"/>'
            '<REGION size="0x400"/>'
            '<DEFAULTS datasizeinbits="32" sigdigits="0" outputtype="2" signed="1" lsbfirst="1" float="1"/>'
            '<CATEGORY index="0x0" name="Fuel"/>'
            '</XDFHEADER></XDFFORMAT>',
            encoding="utf-8",
        )
        doc = parse_xdf(p)
        assert doc.base_offset == -0x100
        assert doc.region_size == 0x400
        assert doc.default_bits == 32
        assert doc.default_cell.is_float is True
        assert doc.default_cell.little_endian is True
        assert doc.default_decimals == 0
        assert doc.default_output_type == 2
        assert doc.categories == {0: "Fuel"}

    def test_empty_xdf_fails_verification_and_cli_convert(self, tmp_path):
        xdf = _write_xdf(tmp_path, "empty.xdf", "")
        bp = tmp_path / "b.bin"
        bp.write_bytes(bytes(64))
        a2l = tmp_path / "empty.a2l"

        # CLI convert treats an empty XDF as incomplete (exit 1) rather than clean success.
        rc_conv = cli_main(["convert", str(xdf), "-o", str(a2l), "--bin", str(bp)])
        assert rc_conv == 1
        assert a2l.exists()

        # Round-trip verification must FAIL on empty XDF in both strict and lenient modes.
        vr_strict = verify_roundtrip(str(xdf), str(a2l), bytes(64))
        assert not vr_strict.ok
        assert vr_strict.stats["definitions"] == 0
        assert vr_strict.stats["problems"] >= 1
        assert "nothing to verify" in vr_strict.text

        vr_lenient = verify_roundtrip(str(xdf), str(a2l), bytes(64), strict=False)
        assert not vr_lenient.ok

        rc_ver = cli_main(["verify", str(xdf), str(a2l), "--bin", str(bp)])
        assert rc_ver == 1

    def test_unresolved_axis_fails_convert_and_default_verify_cli(self, tmp_path):
        xdf = _write_xdf(tmp_path, "unres_cli.xdf", """
          <XDFTABLE uniqueid="0x1">
            <title>BrokenLink</title>
            <XDFAXIS id="x"><indexcount>4</indexcount><embedinfo type="3" linkobjid="0xDEAD"/></XDFAXIS>
            <XDFAXIS id="z"><EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/></XDFAXIS>
          </XDFTABLE>
        """)
        bp = tmp_path / "b.bin"
        bp.write_bytes(bytes(64))
        a2l = tmp_path / "unres.a2l"
        rpt = tmp_path / "unres.report.txt"

        rc_conv = cli_main(["convert", str(xdf), "-o", str(a2l), "--bin", str(bp), "--report", str(rpt)])
        assert rc_conv == 1
        rtext = rpt.read_text(encoding="utf-8")
        assert "Status:                  INCOMPLETE" in rtext
        assert "Unresolved XDF axes:     1" in rtext

        # Strict verification is default
        assert cli_main(["verify", str(xdf), str(a2l), "--bin", str(bp)]) == 1
        assert cli_main(["verify", str(xdf), str(a2l), "--bin", str(bp), "--strict"]) == 1
        # Opt-out flags succeed with incomplete pass
        assert cli_main(["verify", str(xdf), str(a2l), "--bin", str(bp), "--allow-unresolved-axes"]) == 0
        assert cli_main(["verify", str(xdf), str(a2l), "--bin", str(bp), "--no-strict"]) == 0

    def test_gkbitworks_metadata_and_attribution_independent_of_opengk(self):
        root = Path(__file__).resolve().parent.parent
        lic = (root / "LICENSE").read_text(encoding="utf-8")
        # Historical copyright notice preserved across the GKLabs -> GKBitworks
        # rebrand (2026-12-18): existing notices are not rewritten.
        assert "Copyright (c) 2026 GKLabs" in lic
        assert "OpenGK" not in lic

        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        assert 'authors = [{ name = "GKBitworks" }]' in pyproject
        assert "OpenGK" not in pyproject

        notices = (root / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        assert "independent project" in notices.lower()
        assert "gk-tuner" in notices
        assert "https://github.com/OpenGK/gk-tuner" in notices
