"""Tests for the XDF parser: structure, axis resolution, diagnostics, guards."""

import pytest

from xdf2a2l.model import (
    AXIS_EMBEDDED,
    AXIS_LABELS,
    AXIS_LINKED,
    AXIS_UNRESOLVED,
)
from xdf2a2l.xdf import XdfParseError, parse_xdf


@pytest.fixture
def doc(synthetic):
    return parse_xdf(synthetic.xdf)


@pytest.fixture
def by_title(doc):
    return {d.title: d for d in doc.definitions}


class TestParseStructure:
    def test_definition_count(self, doc):
        assert len(doc.definitions) == 7

    def test_header_fields(self, doc):
        assert doc.title == "Synthetic Test XDF"
        assert doc.version == "1.80"
        assert doc.default_bits == 8
        assert doc.categories == {0: "Tests"}

    def test_constant(self, by_title):
        d = by_title["TestConst"]
        assert d.kind == "XDFCONSTANT"
        assert d.a2l_type() == "VALUE"
        assert d.address == 0x0000
        assert d.cell.bits == 16
        assert d.cell.little_endian          # mmedtypeflags=0x2 -> LE
        assert not d.cell.signed
        assert d.equation_source == "X*0.25"
        assert d.units == "rpm"
        assert d.minimum == 0.0 and d.maximum == 8000.0
        assert d.categories == ["Tests"]

    def test_curve(self, by_title):
        d = by_title["TestCurve"]
        assert d.a2l_type() == "CURVE"
        assert (d.rows, d.cols) == (1, 4)
        assert d.address == 0x0200
        assert d.equation_source == "X*0.5"

    def test_map(self, by_title):
        d = by_title["TestMap"]
        assert d.a2l_type() == "MAP"
        assert (d.rows, d.cols) == (2, 3)
        assert d.address == 0x0300
        assert d.equation_source == "X-40"


class TestAxisResolution:
    def test_embedded_axis(self, by_title):
        ax = by_title["TestCurve"].axes["x"]
        assert ax.source == AXIS_EMBEDDED
        assert ax.count == 4
        assert ax.address == 0x0100

    def test_linked_axis_forward_reference(self, by_title):
        # TestLinked appears BEFORE LinkTarget; its x-axis links to it (type=3).
        # Two-pass registration must resolve the forward reference.
        ax = by_title["TestLinked"].axes["x"]
        assert ax.source == AXIS_LINKED
        assert ax.count == 8
        assert ax.address == 0x0600            # LinkTarget z storage
        assert ax.equation_source == "X*32"    # inherits the target equation

    def test_label_axis_lossy(self, by_title):
        ax = by_title["TestLabels"].axes["y"]
        assert ax.source == AXIS_LABELS
        assert ax.address is None              # no numeric storage
        assert any("text label" in n for n in ax.notes)

    def test_count_mismatch_unresolved(self, by_title):
        ax = by_title["TestMismatch"].axes["x"]
        assert ax.source == AXIS_UNRESOLVED
        assert ax.address is None
        assert any("8 points" in n and "expects 5" in n for n in ax.notes)


class TestParserGuards:
    def test_xxe_rejected(self, tmp_path):
        p = tmp_path / "xxe.xdf"
        p.write_text(
            '<!DOCTYPE XDFFORMAT [<!ENTITY x "y">]>'
            '<XDFFORMAT version="1.0"><XDFHEADER/></XDFFORMAT>',
            encoding="utf-8",
        )
        with pytest.raises(XdfParseError):
            parse_xdf(p)

    def test_entity_rejected(self, tmp_path):
        p = tmp_path / "ent.xdf"
        p.write_text('<XDFFORMAT><!ENTITY x "y"><XDFHEADER/></XDFFORMAT>',
                     encoding="utf-8")
        with pytest.raises(XdfParseError):
            parse_xdf(p)

    def test_malformed_xml(self, tmp_path):
        p = tmp_path / "bad.xdf"
        p.write_text("<XDFFORMAT><XDFHEADER>", encoding="utf-8")  # unclosed
        with pytest.raises(XdfParseError):
            parse_xdf(p)

    def test_wrong_root(self, tmp_path):
        p = tmp_path / "root.xdf"
        p.write_text("<NOTXDF/>", encoding="utf-8")
        with pytest.raises(XdfParseError):
            parse_xdf(p)

    def test_missing_header(self, tmp_path):
        p = tmp_path / "nohdr.xdf"
        p.write_text("<XDFFORMAT version='1.0'></XDFFORMAT>", encoding="utf-8")
        with pytest.raises(XdfParseError):
            parse_xdf(p)

    def test_missing_file(self, tmp_path):
        # A missing file surfaces as an OSError subclass (not silently empty).
        with pytest.raises((XdfParseError, OSError)):
            parse_xdf(tmp_path / "does_not_exist.xdf")