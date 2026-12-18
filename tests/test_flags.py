"""Comprehensive tests for lossless XDFFLAG support (parse, emit, verify, pyA2L)."""

from __future__ import annotations

from pathlib import Path

import pytest

from xdf2a2l.cli import format_report, main
from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.model import bit_mask_shift, decode_flag, is_contiguous_mask, is_single_bit_mask
from xdf2a2l.roundtrip import verify_roundtrip
from xdf2a2l.xdf import parse_xdf


def _write_xdf(tmp_path: Path, name: str, body: str, header_extra: str = "") -> Path:
    p = tmp_path / name
    p.write_text(
        "<?xml version='1.0' encoding='utf-8'?>\n"
        '<XDFFORMAT version="1.70">\n'
        "  <XDFHEADER>\n"
        "    <deftitle>FlagTest</deftitle>\n"
        f"{header_extra}\n"
        "  </XDFHEADER>\n"
        f"{body}\n"
        "</XDFFORMAT>\n",
        encoding="utf-8",
    )
    return p


class TestBitMaskHelpers:
    def test_single_bit_and_shift(self):
        for bit in range(32):
            m = 1 << bit
            assert is_single_bit_mask(m)
            assert is_contiguous_mask(m)
            assert bit_mask_shift(m) == bit
            assert decode_flag(m, m) == 1
            assert decode_flag(0, m) == 0
            assert decode_flag(0xFFFFFFFF ^ m, m) == 0

    def test_multi_bit_classification(self):
        assert not is_single_bit_mask(0)
        assert not is_single_bit_mask(-1)
        assert not is_single_bit_mask(0x03)
        assert is_contiguous_mask(0x03)
        assert is_contiguous_mask(0x0FF0)
        assert not is_contiguous_mask(0x05)
        assert not is_contiguous_mask(0x81)
        assert not is_contiguous_mask(0)


class TestSharedByteAndWordFlags:
    def test_shared_byte_8bit_flags_lossless_roundtrip_and_pya2l(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "shared_byte.xdf",
            """
            <XDFFLAG uniqueid="0x100">
              <title>Immo Enable</title>
              <CATEGORYMEM index="0" category="1"/>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x01</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x101">
              <title>Rear O2 Sensor</title>
              <CATEGORYMEM index="0" category="1"/>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x02</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x102">
              <title>Speed Density Mode</title>
              <CATEGORYMEM index="0" category="1"/>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x08</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x103">
              <title>Launch Control Armed</title>
              <CATEGORYMEM index="0" category="1"/>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x80</mask>
            </XDFFLAG>
            """,
            header_extra='<CATEGORY index="0x0" name="Configuration Flags"/>',
        )
        # Byte at 0x08 = 0b10001001 = 0x89 -> bit0=1, bit1=0, bit3=1, bit7=1
        binary = bytearray(32)
        binary[0x08] = 0x89

        doc = parse_xdf(xdf)
        assert len(doc.definitions) == 4
        assert all(d.is_flag and d.storage_ok for d in doc.definitions)

        res = emit_a2l(doc, EmitOptions(binary=bytes(binary), address_base=0x80000))
        assert res.stats["characteristics"] == 4
        assert res.stats["flags"] == 4
        assert res.stats["compu_vtabs"] == 1
        assert res.stats["overlaps"] == 0  # Disjoint shared-byte flags are NOT conflicts
        assert res.stats["unsupported"] == 0
        assert res.stats["omitted"] == 0
        assert "BIT_MASK 0x1" in res.text
        assert "BIT_MASK 0x2" in res.text
        assert "BIT_MASK 0x8" in res.text
        assert "BIT_MASK 0x80" in res.text
        assert "DISCRETE" in res.text
        assert "/begin COMPU_VTAB VT_FLAG" in res.text
        assert "TAB_VERB" in res.text

        a2l = tmp_path / "shared_byte.a2l"
        a2l.write_text(res.text, encoding="latin-1")

        # Self-contained round-trip check
        rep = verify_roundtrip(str(xdf), str(a2l), bytes(binary), address_base=0x80000)
        assert rep.ok, rep.text
        assert rep.stats["flags_ok"] == 4
        assert rep.stats["value_mismatch"] == 0

        # Independent pyA2L validation when installed
        pya2l = pytest.importorskip("pya2l")
        from pya2l.api.inspect import Characteristic
        from pya2l.api.validate import Validator

        session = pya2l.import_a2l(str(a2l), in_memory=True)
        diags = [d for d in Validator(session)() if d.diag_code.name != "MISSING_EPK"]
        assert not diags, diags
        for cname, expected_mask in [
            ("Immo_Enable", 0x01),
            ("Rear_O2_Sensor", 0x02),
            ("Speed_Density_Mode", 0x08),
            ("Launch_Control_Armed", 0x80),
        ]:
            ch = Characteristic.get(session, cname)
            assert ch.address == 0x80008
            assert ch.bitMask == expected_mask
            assert ch.discrete is True
            assert ch.compuMethod.conversionType == "TAB_VERB"
            assert ch.compuMethod.int_to_physical(0) == "Off"
            assert ch.compuMethod.int_to_physical(1) == "On"

    def test_16bit_le_and_be_flags_respect_byte_order(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "word_flags.xdf",
            """
            <XDFFLAG uniqueid="0x200">
              <title>LE_Bit0</title>
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="16" mmedtypeflags="0x02"/>
              <mask>0x0001</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x201">
              <title>LE_Bit15</title>
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="16" mmedtypeflags="0x02"/>
              <mask>0x8000</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x202">
              <title>BE_Bit8</title>
              <EMBEDDEDDATA mmedaddress="0x14" mmedelementsizebits="16" mmedtypeflags="0x00"/>
              <mask>0x0100</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x203">
              <title>BE_Bit7</title>
              <EMBEDDEDDATA mmedaddress="0x14" mmedelementsizebits="16" mmedtypeflags="0x00"/>
              <mask>0x0080</mask>
            </XDFFLAG>
            """,
        )
        binary = bytearray(32)
        # 0x10..0x11 = [0x01, 0x80] -> LE u16 = 0x8001 (bit0=1, bit15=1)
        binary[0x10] = 0x01
        binary[0x11] = 0x80
        # 0x14..0x15 = [0x01, 0x80] -> BE u16 = 0x0180 (bit8=1, bit7=1)
        binary[0x14] = 0x01
        binary[0x15] = 0x80

        doc = parse_xdf(xdf)
        res = emit_a2l(doc, EmitOptions(binary=bytes(binary)))
        assert res.stats["flags"] == 4
        assert res.stats["overlaps"] == 0
        assert "RL_FNC_UWORD_ROW_DIR" in res.text

        a2l = tmp_path / "word_flags.a2l"
        a2l.write_text(res.text, encoding="latin-1")
        rep = verify_roundtrip(str(xdf), str(a2l), bytes(binary))
        assert rep.ok, rep.text
        assert rep.stats["flags_ok"] == 4

    def test_32bit_bit31_and_64bit_lower32_flags(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "wide_flags.xdf",
            """
            <XDFFLAG uniqueid="0x300">
              <title>Long_Bit31_LE</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="32" mmedtypeflags="0x02"/>
              <mask>0x80000000</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x301">
              <title>QWord_Bit3_BE</title>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="64" mmedtypeflags="0x00"/>
              <mask>0x00000008</mask>
            </XDFFLAG>
            """,
        )
        binary = bytearray(32)
        binary[0x03] = 0x80  # LE u32 = 0x80000000
        binary[0x0F] = 0x08  # BE u64 = 0x0000000000000008

        doc = parse_xdf(xdf)
        res = emit_a2l(doc, EmitOptions(binary=bytes(binary)))
        assert res.stats["flags"] == 2
        assert "BIT_MASK 0x80000000" in res.text
        assert "RL_FNC_ULONG_ROW_DIR" in res.text
        assert "RL_FNC_A_UINT64_ROW_DIR" in res.text

        a2l = tmp_path / "wide_flags.a2l"
        a2l.write_text(res.text, encoding="latin-1")
        rep = verify_roundtrip(str(xdf), str(a2l), bytes(binary))
        assert rep.ok, rep.text

        pya2l = pytest.importorskip("pya2l")
        from pya2l.api.validate import Validator

        session = pya2l.import_a2l(str(a2l), in_memory=True)
        diags = [d for d in Validator(session)() if d.diag_code.name != "MISSING_EPK"]
        assert not diags, diags

    def test_defaults_signed_does_not_corrupt_flag_unsigned_type(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "signed_defaults.xdf",
            """
            <XDFFLAG uniqueid="0x400">
              <title>Bit7_DefaultInherited</title>
              <EMBEDDEDDATA mmedaddress="0x04"/>
              <mask>0x80</mask>
            </XDFFLAG>
            """,
            header_extra='<DEFAULTS datasizeinbits="8" signed="1" lsbfirst="1"/>',
        )
        binary = bytes([0, 0, 0, 0, 0x80, 0, 0, 0])
        doc = parse_xdf(xdf)
        assert doc.definitions[0].cell.signed is False
        assert doc.definitions[0].cell.little_endian is True

        res = emit_a2l(doc, EmitOptions(binary=binary))
        assert "RL_FNC_UBYTE_ROW_DIR" in res.text
        assert "SBYTE" not in res.text

        a2l = tmp_path / "signed_defaults.a2l"
        a2l.write_text(res.text, encoding="latin-1")
        assert verify_roundtrip(str(xdf), str(a2l), binary).ok


class TestBitMaskOverlapDetection:
    def test_duplicate_bit_mask_collision_reported(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "dup_bit.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>FlagA</title>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x08</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x2">
              <title>FlagB</title>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x08</mask>
            </XDFFLAG>
            """,
        )
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(16)))
        assert res.stats["overlaps"] == 1
        assert any("exact bit-mask alias" in e.detail for e in res.log)

    def test_cross_width_bit_collision_vs_disjoint(self, tmp_path):
        # 16-bit LE at 0x10 with mask 0x0100 targets byte 0x11 bit 0.
        # 8-bit at 0x11 with mask 0x01 collides; mask 0x02 is disjoint.
        xdf = _write_xdf(
            tmp_path,
            "cross_width.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>WordFlag</title>
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="16" mmedtypeflags="0x02"/>
              <mask>0x0100</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x2">
              <title>CollidingByteFlag</title>
              <EMBEDDEDDATA mmedaddress="0x11" mmedelementsizebits="8"/>
              <mask>0x01</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x3">
              <title>DisjointByteFlag</title>
              <EMBEDDEDDATA mmedaddress="0x11" mmedelementsizebits="8"/>
              <mask>0x02</mask>
            </XDFFLAG>
            """,
        )
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(32)))
        assert res.stats["overlaps"] == 1
        assert any("bit-mask overlap" in e.detail and e.definition == "CollidingByteFlag" for e in res.log)

    def test_flag_overlapping_constant_reported(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "flag_vs_const.xdf",
            """
            <XDFCONSTANT uniqueid="0x1">
              <title>RawConfigByte</title>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
            </XDFCONSTANT>
            <XDFFLAG uniqueid="0x2">
              <title>Bit3Flag</title>
              <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8"/>
              <mask>0x08</mask>
            </XDFFLAG>
            """,
        )
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(16)))
        assert res.stats["overlaps"] == 1


class TestUnrepresentableFlagConstructs:
    @pytest.mark.parametrize(
        "label,xml_fragment,expected_substr",
        [
            (
                "contiguous_multibit",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/><mask>0x0C</mask>',
                "multi-bit contiguous",
            ),
            (
                "noncontiguous_multibit",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/><mask>0x05</mask>',
                "non-contiguous multi-bit",
            ),
            (
                "zero_mask",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/><mask>0x00</mask>',
                "selects no bits",
            ),
            (
                "missing_mask",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/>',
                "missing required <mask>",
            ),
            (
                "malformed_mask",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/><mask>not_a_mask</mask>',
                "invalid XDFFLAG <mask>",
            ),
            (
                "mask_exceeds_width",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/><mask>0x100</mask>',
                "exceeds 8-bit container width",
            ),
            (
                "mask_exceeds_32bit_ulong",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="64"/><mask>0x100000000</mask>',
                "32-bit BIT_MASK (ulong) limit",
            ),
            (
                "float_flag",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="32" mmedtypeflags="0x10000"/><mask>0x01</mask>',
                "floating-point",
            ),
            (
                "multicell_flag",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8" mmedrowcount="2"/><mask>0x01</mask>',
                "multi-cell dimensions",
            ),
            (
                "math_on_flag",
                '<EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/><mask>0x01</mask><MATH equation="X*2"/>',
                "non-identity <MATH>",
            ),
        ],
    )
    def test_unrepresentable_flag_skipped_and_reported(self, tmp_path, label, xml_fragment, expected_substr):
        xdf = _write_xdf(
            tmp_path,
            f"{label}.xdf",
            f'<XDFFLAG uniqueid="0x1"><title>BadFlag_{label}</title>{xml_fragment}</XDFFLAG>',
        )
        binary = tmp_path / "fw.bin"
        binary.write_bytes(bytes(32))
        a2l = tmp_path / f"{label}.a2l"
        rep_path = tmp_path / f"{label}.report.txt"

        rc = main(["convert", str(xdf), "-o", str(a2l), "--bin", str(binary), "--report", str(rep_path)])
        assert rc == 1  # INCOMPLETE
        a2l_text = a2l.read_text(encoding="latin-1")
        assert f"BadFlag_{label}" not in a2l_text
        rep_text = rep_path.read_text(encoding="utf-8")
        assert expected_substr in rep_text


class TestRoundtripFlagTamperingAndMixedCli:
    def test_tampered_bit_mask_caught_by_verifier(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "tamper.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>BoostCut</title>
              <EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/>
              <mask>0x08</mask>
            </XDFFLAG>
            """,
        )
        binary = bytes([0, 0, 0, 0, 0x08, 0, 0, 0])
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary))
        a2l = tmp_path / "tamper.a2l"

        # Tamper BIT_MASK 0x8 -> 0x4
        a2l.write_text(res.text.replace("BIT_MASK 0x8", "BIT_MASK 0x4"), encoding="latin-1")
        rep = verify_roundtrip(str(xdf), str(a2l), binary)
        assert not rep.ok
        assert "bit_mask" in rep.text

        # Tamper: remove DISCRETE
        a2l.write_text(res.text.replace("    DISCRETE\n", ""), encoding="latin-1")
        rep2 = verify_roundtrip(str(xdf), str(a2l), binary)
        assert not rep2.ok
        assert "discrete" in rep2.text

    def test_mixed_representative_xdf_cli_complete_and_verify_pass(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "mixed_ecu.xdf",
            """
            <XDFCONSTANT uniqueid="0x10">
              <title>Rev Limiter</title>
              <CATEGORYMEM index="0" category="1"/>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="16" mmedtypeflags="0x02"/>
              <units>RPM</units>
              <rangelow>1000</rangelow><rangehigh>8000</rangehigh>
              <MATH equation="X*0.25"><VAR id="X"/></MATH>
            </XDFCONSTANT>
            <XDFTABLE uniqueid="0x20">
              <title>Fuel Trim</title>
              <CATEGORYMEM index="0" category="1"/>
              <XDFAXIS id="x">
                <EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="8"/>
                <indexcount>4</indexcount>
                <units>RPM</units>
                <MATH equation="X*40"><VAR id="X"/></MATH>
              </XDFAXIS>
              <XDFAXIS id="z">
                <EMBEDDEDDATA mmedaddress="0x08" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4"/>
                <min>0</min><max>255</max>
                <MATH equation="X"><VAR id="X"/></MATH>
              </XDFAXIS>
            </XDFTABLE>
            <XDFFLAG uniqueid="0x30">
              <title>Cat Heating</title>
              <CATEGORYMEM index="0" category="2"/>
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
              <mask>0x04</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x31">
              <title>EVAP Purge</title>
              <CATEGORYMEM index="0" category="2"/>
              <EMBEDDEDDATA mmedaddress="0x10" mmedelementsizebits="8"/>
              <mask>0x10</mask>
            </XDFFLAG>
            """,
            header_extra=(
                '<CATEGORY index="0x0" name="Fuel &amp; Limits"/>\n'
                '<CATEGORY index="0x1" name="Emissions Flags"/>'
            ),
        )
        binary = tmp_path / "ecu.bin"
        buf = bytearray(64)
        buf[0:2] = (24000).to_bytes(2, "little")  # 6000 RPM
        buf[4:8] = bytes([20, 40, 60, 80])
        buf[8:12] = bytes([128, 130, 132, 134])
        buf[0x10] = 0x14  # Cat Heating = On, EVAP Purge = On
        binary.write_bytes(bytes(buf))

        a2l = tmp_path / "mixed_ecu.a2l"
        rep_file = tmp_path / "mixed_ecu.report.txt"
        assert main(["convert", str(xdf), "-o", str(a2l), "--bin", str(binary), "--report", str(rep_file)]) == 0
        assert main(["verify", str(xdf), str(a2l), "--bin", str(binary)]) == 0

        rep_txt = rep_file.read_text(encoding="utf-8")
        assert "(of which BIT_MASK):   2" in rep_txt
        assert "COMPU_VTAB emitted:      1" in rep_txt

    def test_no_flags_emits_no_compu_vtab(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "no_flags.xdf",
            """
            <XDFCONSTANT uniqueid="0x1">
              <title>IdleTarget</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
            </XDFCONSTANT>
            """,
        )
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=bytes(8)))
        assert res.stats["flags"] == 0
        assert res.stats["compu_vtabs"] == 0
        assert "COMPU_VTAB" not in res.text
        assert "CM_FLAG" not in res.text


class TestFlagReviewRegressions:
    """Regression tests for review findings (labels, duplicate masks, inherited float)."""

    def test_reversed_on_off_labels_fail_roundtrip_verification(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "flag_polarity.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>Boost Cut</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
              <mask>0x04</mask>
            </XDFFLAG>
            """,
        )
        binary = bytes([0x04, 0x00, 0x00, 0x00])
        res = emit_a2l(parse_xdf(xdf), EmitOptions(binary=binary))
        a2l = tmp_path / "flag_polarity.a2l"

        # Baseline passes
        a2l.write_text(res.text, encoding="latin-1")
        assert verify_roundtrip(str(xdf), str(a2l), binary).ok

        # Reversed polarity: 0 "On" / 1 "Off" must fail verification
        reversed_a2l = (
            res.text
            .replace('0 "Off"', '0 "__TMP_ON__"')
            .replace('1 "On"', '1 "Off"')
            .replace('0 "__TMP_ON__"', '0 "On"')
        )
        assert reversed_a2l != res.text
        a2l.write_text(reversed_a2l, encoding="latin-1")
        rep = verify_roundtrip(str(xdf), str(a2l), binary)
        assert not rep.ok
        assert "compu_vtab" in rep.text

        # Arbitrary non-Off/On labels must also fail verification
        custom_a2l = res.text.replace('0 "Off"', '0 "Disabled"').replace('1 "On"', '1 "Enabled"')
        a2l.write_text(custom_a2l, encoding="latin-1")
        rep2 = verify_roundtrip(str(xdf), str(a2l), binary)
        assert not rep2.ok
        assert "compu_vtab" in rep2.text

    def test_conflicting_duplicate_masks_rejected(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "dup_mask_conflict.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>Conflicting Mask Flag</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
              <mask>0x01</mask>
              <mask>0x02</mask>
            </XDFFLAG>
            """,
        )
        doc = parse_xdf(xdf)
        flag = doc.definitions[0]
        assert not flag.storage_ok
        assert flag.bit_mask is None
        assert any("conflicting duplicate <mask>" in r for r in flag.reasons)

        res = emit_a2l(doc, EmitOptions(binary=bytes(4)))
        assert res.stats["characteristics"] == 0
        assert res.stats["unsupported"] == 1

        a2l = tmp_path / "out.a2l"
        assert main(["convert", str(xdf), "-o", str(a2l)]) == 1

    def test_duplicate_mask_with_malformed_or_empty_sibling_rejected(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "dup_mask_bad_sibling.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>Bad Sibling Mask</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
              <mask>0x01</mask>
              <mask>not_a_mask</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x2">
              <title>Empty Sibling Mask</title>
              <EMBEDDEDDATA mmedaddress="0x01" mmedelementsizebits="8"/>
              <mask>0x02</mask>
              <mask>   </mask>
            </XDFFLAG>
            """,
        )
        doc = parse_xdf(xdf)
        for defn in doc.definitions:
            assert not defn.storage_ok
            assert defn.bit_mask is None
            assert any("invalid XDFFLAG <mask>" in r for r in defn.reasons)

    def test_identical_duplicate_masks_accepted(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "dup_mask_same.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>Identical Mask Flag</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="8"/>
              <mask>0x04</mask>
              <mask>4</mask>
            </XDFFLAG>
            """,
        )
        doc = parse_xdf(xdf)
        flag = doc.definitions[0]
        assert flag.storage_ok
        assert flag.bit_mask == 0x04

    def test_inherited_defaults_float_rejected_for_flag_unless_explicitly_overridden(self, tmp_path):
        xdf = _write_xdf(
            tmp_path,
            "defaults_float.xdf",
            """
            <XDFFLAG uniqueid="0x1">
              <title>Inherited Float Flag</title>
              <EMBEDDEDDATA mmedaddress="0x00" mmedelementsizebits="32"/>
              <mask>0x01</mask>
            </XDFFLAG>
            <XDFFLAG uniqueid="0x2">
              <title>Explicit Int Override Flag</title>
              <EMBEDDEDDATA mmedaddress="0x04" mmedelementsizebits="32" mmedtypeflags="0x02"/>
              <mask>0x01</mask>
            </XDFFLAG>
            """,
            header_extra='<DEFAULTS datasizeinbits="32" float="1" lsbfirst="1"/>',
        )
        doc = parse_xdf(xdf)
        inherited_flag, override_flag = doc.definitions
        assert not inherited_flag.storage_ok
        assert inherited_flag.cell.is_float
        assert any("floating-point" in r and "DEFAULTS" in r for r in inherited_flag.reasons)

        assert override_flag.storage_ok
        assert not override_flag.cell.is_float
        assert override_flag.cell.little_endian
        assert override_flag.bit_mask == 0x01

        res = emit_a2l(doc, EmitOptions(binary=bytes(16)))
        assert res.stats["characteristics"] == 1
        assert res.stats["unsupported"] == 1
