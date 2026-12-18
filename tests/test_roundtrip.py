"""Round-trip fidelity: independent expected values + negative corruption tests.

The independent-value tests decode the BIN with the stdlib only
(``int.from_bytes`` / ``struct``) and apply the A2L's *own* emitted metadata
(address, datatype, byte-order, conversion coefficients).  They never call
xdf2a2l's decode path, so a layout bug shared by the emitter and the verifier
cannot hide behind two matching (wrong) decodes.
"""

import re

import pytest

from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.roundtrip import (
    _celltype_from_a2l,
    _parse_a2l,
    verify_roundtrip,
)
from xdf2a2l.xdf import parse_xdf


@pytest.fixture
def converted(synthetic):
    doc = parse_xdf(synthetic.xdf)
    result = emit_a2l(doc, EmitOptions(binary=synthetic.binary))
    a2l_path = synthetic.xdf.with_suffix(".a2l")
    a2l_path.write_text(result.text, encoding="latin-1")
    return synthetic, doc, result, a2l_path


# -- corruption helpers (target one object block via its /* comment */ tags) --

def _char_match(text, char_name):
    m = re.search(
        rf"(/begin CHARACTERISTIC {re.escape(char_name)}\b.*?/end CHARACTERISTIC)",
        text, re.DOTALL)
    assert m, f"characteristic {char_name!r} not found"
    return m


def _bump_characteristic_address(text, char_name, delta):
    m = _char_match(text, char_name)
    block = m.group(1)
    m2 = re.search(r"(\d+)(\s+/\* address \*/)", block)
    assert m2, "address parameter not found"
    new_block = block[:m2.start()] + str(int(m2.group(1)) + delta) + block[m2.end():]
    return text[:m.start()] + new_block + text[m.end():]


def _bump_compu_coeff(text, char_name, new_a):
    block = _char_match(text, char_name).group(1)
    mconv = re.search(r"([A-Za-z0-9_]+)\s+/\* conversion \*/", block)
    assert mconv, "conversion reference not found"
    m2 = re.search(
        rf"(/begin COMPU_METHOD {re.escape(mconv.group(1))}\b.*?/end COMPU_METHOD)",
        text, re.DOTALL)
    assert m2, f"COMPU_METHOD {mconv.group(1)!r} not found"
    cm_block = m2.group(1)
    m3 = re.search(r"([-+0-9.eE]+)(\s+/\* a \*/)", cm_block)
    assert m3, "COEFFS_LINEAR 'a' coefficient not found"
    new_cm = cm_block[:m3.start()] + repr(new_a) + cm_block[m3.end():]
    return text[:m2.start()] + new_cm + text[m2.end():]


class TestRoundTripPasses:
    def test_clean_roundtrip_ok(self, synthetic_clean):
        doc = parse_xdf(synthetic_clean.xdf)
        result = emit_a2l(doc, EmitOptions(binary=synthetic_clean.binary))
        a2l_path = synthetic_clean.xdf.with_suffix(".a2l")
        a2l_path.write_text(result.text, encoding="latin-1")
        report = verify_roundtrip(synthetic_clean.xdf, a2l_path, synthetic_clean.binary)
        assert report.ok, report.text
        assert report.stats["value_mismatch"] == 0
        assert report.stats["problems"] == 0
        assert report.stats["matched"] == len(doc.definitions)

    def test_synthetic_unresolved_axis_fails_strict_default_and_passes_lenient(self, converted):
        synthetic, doc, result, a2l_path = converted
        strict_report = verify_roundtrip(synthetic.xdf, a2l_path, synthetic.binary)
        assert not strict_report.ok
        assert strict_report.stats["axis_unresolved"] == 1
        assert strict_report.stats["value_mismatch"] == 0

        lenient_report = verify_roundtrip(synthetic.xdf, a2l_path, synthetic.binary, strict=False)
        assert lenient_report.ok, lenient_report.text
        assert "PASS (incomplete" in lenient_report.text
        assert lenient_report.stats["matched"] == len(doc.definitions)

    def test_numeric_axes_verified(self, converted):
        synthetic, doc, result, a2l_path = converted
        report = verify_roundtrip(synthetic.xdf, a2l_path, synthetic.binary, strict=False)
        # TestCurve x, TestMap x+y, TestLinked x, LinkTarget x, TestLabels z are
        # numeric; the label axis and the unresolved mismatch axis are skipped.
        assert report.stats["axis_ok"] >= 5
        assert report.stats["axis_mismatch"] == 0


class TestIndependentExpectedValues:
    """Hand-computed physical values from raw BIN bytes (stdlib decode only)."""

    def test_testconst_value(self, converted):
        synthetic, doc, result, a2l_path = converted
        b = synthetic.binary
        # TestConst: 16-bit little-endian at 0x0000, phys = raw * 0.25.
        raw = int.from_bytes(b[0x0000:0x0002], "little")   # independent decode
        raw_check = b[0x0000] + (b[0x0001] << 8)
        assert raw == raw_check                            # LE, low byte first
        expected = raw * 0.25

        a2l = _parse_a2l(result.text)
        ch = a2l.characteristics["TestConst"]
        cm = a2l.compu_methods[ch.conversion]
        rl = a2l.record_layouts[ch.deposit]
        # The A2L metadata must describe the very same 16-bit LE storage...
        assert ch.ctype == "VALUE"
        assert rl.datatype == "UWORD"
        assert ch.byte_order == "MSB_LAST"
        assert cm.kind == "LINEAR"
        assert cm.a == pytest.approx(0.25) and cm.b == pytest.approx(0.0)
        assert ch.lower == pytest.approx(0.0) and ch.upper == pytest.approx(8000.0)
        # ...and decoding through the A2L reproduces the hand-computed value.
        got = cm.a * int.from_bytes(b[ch.address:ch.address + 2], "little") + cm.b
        assert got == pytest.approx(expected)

    def test_testmap_cell_hand_computed(self, converted):
        synthetic, doc, result, a2l_path = converted
        b = synthetic.binary
        # TestMap: 2x3 8-bit row-major at 0x0300, phys = raw - 40.
        # Cell (row=1, col=2) sits at 0x0300 + (1*3 + 2) = 0x0305.
        off = 0x0305
        expected = b[off] - 40

        a2l = _parse_a2l(result.text)
        ch = a2l.characteristics["TestMap"]
        cm = a2l.compu_methods[ch.conversion]
        rl = a2l.record_layouts[ch.deposit]
        assert rl.direction == "ROW_DIR"                   # row-major as emitted
        assert cm.a == pytest.approx(1.0) and cm.b == pytest.approx(-40.0)
        assert rl.datatype is not None
        cell = _celltype_from_a2l(rl.datatype, ch.byte_order)
        assert cell is not None
        elem = cell.size_bytes
        off_b = ch.address + (1 * 3 + 2) * elem            # A2L-side offset
        assert off_b == off                                # same byte the calc used
        assert cm.a * b[off_b] + cm.b == pytest.approx(expected)

    def test_testcurve_value_cell(self, converted):
        synthetic, doc, result, a2l_path = converted
        b = synthetic.binary
        # TestCurve z: 1x4 at 0x0200, phys = raw * 0.5.  Cell 2 -> 0x0202.
        expected = b[0x0202] * 0.5
        a2l = _parse_a2l(result.text)
        ch = a2l.characteristics["TestCurve"]
        cm = a2l.compu_methods[ch.conversion]
        assert cm.a == pytest.approx(0.5) and cm.b == pytest.approx(0.0)
        assert cm.a * b[ch.address + 2] + cm.b == pytest.approx(expected)

    def test_linked_axis_inherits_target_conversion(self, converted):
        # TestLinked's x-axis links (type=3) to LinkTarget's z storage (X*32);
        # the emitted AXIS_PTS must carry a=32 so linked points decode identically.
        synthetic, doc, result, a2l_path = converted
        b = synthetic.binary
        a2l = _parse_a2l(result.text)
        linked = next((ap for ap in a2l.axis_pts.values() if ap.address == 0x0600), None)
        assert linked is not None, "no AXIS_PTS emitted at the linked target address"
        cm = a2l.compu_methods[linked.conversion]
        assert cm.a == pytest.approx(32.0)
        raw = b[0x0600]
        assert cm.a * raw == pytest.approx(32 * raw)       # independent check


class TestNegativeCorruption:
    """The verifier must REJECT a corrupted A2L - prove it has teeth."""

    def test_corrupted_address_detected(self, converted, tmp_path):
        synthetic, doc, result, a2l_path = converted
        corrupted = _bump_characteristic_address(result.text, "TestConst", 1)
        bad = tmp_path / "bad_addr.a2l"
        bad.write_text(corrupted, encoding="latin-1")
        report = verify_roundtrip(synthetic.xdf, bad, synthetic.binary)
        assert not report.ok
        assert report.stats["problems"] > 0

    def test_corrupted_coefficient_detected(self, converted, tmp_path):
        synthetic, doc, result, a2l_path = converted
        corrupted = _bump_compu_coeff(result.text, "TestConst", 0.5)
        bad = tmp_path / "bad_coeff.a2l"
        bad.write_text(corrupted, encoding="latin-1")
        report = verify_roundtrip(synthetic.xdf, bad, synthetic.binary)
        assert not report.ok
        assert report.stats["problems"] > 0

    def test_missing_characteristic_detected(self, converted, tmp_path):
        synthetic, doc, result, a2l_path = converted
        m = _char_match(result.text, "TestCurve")
        truncated = result.text[:m.start()] + result.text[m.end():]
        bad = tmp_path / "missing.a2l"
        bad.write_text(truncated, encoding="latin-1")
        report = verify_roundtrip(synthetic.xdf, bad, synthetic.binary)
        assert not report.ok
        assert report.stats["matched"] == len(doc.definitions) - 1

    def test_garbage_a2l_not_passing(self, converted, tmp_path):
        synthetic, doc, result, a2l_path = converted
        bad = tmp_path / "garbage.a2l"
        bad.write_text("this is not an a2l file at all", encoding="latin-1")
        report = verify_roundtrip(synthetic.xdf, bad, synthetic.binary)
        assert not report.ok
        assert report.stats["matched"] == 0
        assert report.stats["problems"] == len(doc.definitions)