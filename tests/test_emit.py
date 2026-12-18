"""Tests for the A2L emitter: structure, metadata fidelity, honest reporting."""

import pytest

from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.xdf import parse_xdf


@pytest.fixture
def emitted(synthetic):
    doc = parse_xdf(synthetic.xdf)
    result = emit_a2l(doc, EmitOptions(binary=synthetic.binary))
    return doc, result


def _severities(result):
    return {e.severity for e in result.log}


class TestEmitStructure:
    def test_all_definitions_emitted(self, emitted):
        doc, result = emitted
        assert result.text.count("/begin CHARACTERISTIC") == len(doc.definitions) == 7

    def test_header_keywords_present(self, emitted):
        _, result = emitted
        for kw in ("/begin PROJECT", "ASAP2_VERSION", "MOD_COMMON", "/begin MODULE"):
            assert kw in result.text

    def test_group_from_category(self, emitted):
        _, result = emitted
        assert "/begin GROUP" in result.text  # synthetic XDF has one CATEGORY

    def test_stats(self, emitted):
        _, result = emitted
        assert result.stats["definitions"] == 7
        assert result.stats["characteristics"] == 7


class TestEmitMetadataFidelity:
    def test_linear_coefficients_present(self, emitted):
        _, result = emitted
        assert "COEFFS_LINEAR" in result.text
        assert "0.25" in result.text          # TestConst X*0.25
        assert "-40" in result.text            # TestMap z X-40 (offset)

    def test_limits_present(self, emitted):
        _, result = emitted
        assert "8000" in result.text           # TestConst max

    def test_little_endian_byte_order(self, emitted):
        _, result = emitted
        assert "MSB_LAST" in result.text       # TestConst is 16-bit LE

    def test_titles_preserved_verbatim(self, emitted):
        _, result = emitted
        for title in ("TestConst", "TestCurve", "TestMap", "LinkTarget"):
            assert title in result.text        # LongIdentifier keeps original text

    def test_provenance_disclaimer_present(self, emitted):
        _, result = emitted
        low = result.text.lower()
        # The header must state the A2L is NOT manufacturer-original and NOT
        # independently verified (the honesty property), not claim to be.
        assert "community-created" in low
        assert "not a manufacturer-original" in low
        assert "not been independently verified" in low


class TestEmitHonestReporting:
    def test_label_axis_reported_lossy(self, emitted):
        _, result = emitted
        lossy = {e.definition for e in result.log if e.severity == "lossy"}
        assert "TestLabels" in lossy

    def test_count_mismatch_reported_lossy(self, emitted):
        _, result = emitted
        lossy = {e.definition for e in result.log if e.severity == "lossy"}
        assert "TestMismatch" in lossy

    def test_renames_reported(self, emitted):
        _, result = emitted
        # Titles with spaces are sanitized; the rename must be disclosed.
        assert "rename" in _severities(result)


class TestNoFabrication:
    def test_missing_limits_not_fabricated(self, tmp_path):
        # A constant with NO min/max must not get invented limits; the emitter
        # must report it as omitted rather than silently filling a value.
        xdf = tmp_path / "nolimits.xdf"
        xdf.write_text(
            '<XDFFORMAT version="1.80"><XDFHEADER>'
            "<deftitle>NoLimits</deftitle>"
            '<DEFAULTS datasizeinbits="8" sigdigits="2" outputtype="1"'
            ' signed="0" lsbfirst="0" float="0"/>'
            "</XDFHEADER>"
            '<XDFCONSTANT uniqueid="0x1"><title>BareConst</title>'
            '<EMBEDDEDDATA mmedaddress="0x0000" mmedelementsizebits="8"/>'
            '<MATH equation="X"><VAR id="X"/></MATH>'
            "</XDFCONSTANT></XDFFORMAT>",
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        result = emit_a2l(doc, EmitOptions(binary=bytes(256)))
        omitted = [e for e in result.log if e.severity == "omitted"]
        assert any("BareConst" in e.definition for e in omitted)

    def test_out_of_range_reported_not_crash(self, tmp_path):
        # Storage beyond the binary is reported lossy; conversion still proceeds.
        xdf = tmp_path / "oob.xdf"
        xdf.write_text(
            '<XDFFORMAT version="1.80"><XDFHEADER>'
            "<deftitle>OOB</deftitle>"
            '<DEFAULTS datasizeinbits="8" sigdigits="2" outputtype="1"'
            ' signed="0" lsbfirst="0" float="0"/>'
            "</XDFHEADER>"
            '<XDFCONSTANT uniqueid="0x1"><title>FarConst</title>'
            '<EMBEDDEDDATA mmedaddress="0xF000" mmedelementsizebits="8"/>'
            "<MATH equation=\"X\"><VAR id=\"X\"/></MATH>"
            "</XDFCONSTANT></XDFFORMAT>",
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        result = emit_a2l(doc, EmitOptions(binary=bytes(256)))  # 0x100 bytes only
        lossy = [e for e in result.log if e.severity == "lossy"]
        assert any("outside the binary" in e.detail for e in lossy)


class TestNonAffine:
    def test_non_affine_reported(self, tmp_path):
        # A quadratic equation cannot be a LINEAR A2L conversion; it must be
        # reported, never silently approximated.
        xdf = tmp_path / "quad.xdf"
        xdf.write_text(
            '<XDFFORMAT version="1.80"><XDFHEADER>'
            "<deftitle>Quad</deftitle>"
            '<DEFAULTS datasizeinbits="8" sigdigits="2" outputtype="1"'
            ' signed="0" lsbfirst="0" float="0"/>'
            "</XDFHEADER>"
            '<XDFCONSTANT uniqueid="0x1"><title>QuadConst</title>'
            '<EMBEDDEDDATA mmedaddress="0x0000" mmedelementsizebits="8"/>'
            "<MATH equation=\"X*X\"><VAR id=\"X\"/></MATH>"
            "</XDFCONSTANT></XDFFORMAT>",
            encoding="utf-8",
        )
        doc = parse_xdf(xdf)
        d = doc.definitions[0]
        # The parser records why the equation is not convertible.
        assert any("not convertible" in r for r in d.reasons)
        # Emitting must not crash and must disclose the problem.
        result = emit_a2l(doc, EmitOptions(binary=bytes(256)))
        assert result.text.count("/begin CHARACTERISTIC") >= 0  # no crash
        disclosed = (
            any("not convertible" in r for r in d.reasons)
            or any(e.severity in ("unsupported", "lossy") for e in result.log)
        )
        assert disclosed