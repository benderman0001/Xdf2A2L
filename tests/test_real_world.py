"""Real-world integration tests against the community XDFs + pinned firmware.

These are skipped automatically when the (read-only, external) opengk-simk
files are absent, so the suite stays self-contained and portable.  When the
files ARE present they exercise the converter on real, large community data
and round-trip it against the actual firmware images -- the "useful beyond one
file" evidence.
"""

import hashlib
from pathlib import Path

import pytest

from xdf2a2l.emit import EmitOptions, emit_a2l
from xdf2a2l.roundtrip import verify_roundtrip
from xdf2a2l.xdf import parse_xdf

_SIMK = Path.home() / "OpenGK" / "repos" / "opengk-simk"
_XDF_DIR = _SIMK / "XDF" / "Delta-27"
_EEP = _SIMK / "EEPROMS" / "GK-27"

XDF_654021 = _XDF_DIR / "ca654021 2700.xdf"
BIN_654021 = _EEP / ("ca654021_G5N7TS0B_KR77035116_5WY1842B_"
                     "0344642417-HMC04114612104359KR77037601B.bin")
PINNED_654021_SHA256 = ("078cd76e8e2c7cc8a531b607349f9a4fdd8350f"
                        "6ed29ee60688122350949fe5c")

XDF_652048 = _XDF_DIR / "ca652048 2700.xdf"
BIN_652048 = _EEP / ("ca652048_G2E7TM0C_6577715112_5WY1503C_"
                     "0521342096-HMC020313312341196577657601H.bin")


def _skipif(*paths):
    missing = [str(p) for p in paths if not p.exists()]
    return pytest.mark.skipif(
        bool(missing),
        reason="opengk-simk files not present: " + (", ".join(missing) or "(all found)"))


@_skipif(XDF_654021, BIN_654021)
class TestCa654021:
    def test_pinned_firmware_hash(self):
        # Guard: round-trip against the *pinned* image, nothing else.
        h = hashlib.sha256(BIN_654021.read_bytes()).hexdigest()
        assert h == PINNED_654021_SHA256

    def test_parses_to_56_definitions(self):
        doc = parse_xdf(XDF_654021)
        assert len(doc.definitions) == 56

    def test_convert_has_no_unsupported(self):
        doc = parse_xdf(XDF_654021)
        binary = BIN_654021.read_bytes()
        result = emit_a2l(doc, EmitOptions(binary=binary))
        unsupported = [e for e in result.log if e.severity == "unsupported"]
        assert not unsupported, [e.detail for e in unsupported]

    def test_roundtrip_strict_default_flags_source_axis_quirk(self, tmp_path):
        # The community XDF itself links 12-/16-point axes to the 8x8 DA08
        # tables (source-data quirk, not a converter defect). The hardened
        # verifier reports this honestly and -- strict-by-default, the RC
        # contract -- fails. This pins the known quirk count as a regression
        # guard: any change to it must be a deliberate, documented one.
        doc = parse_xdf(XDF_654021)
        binary = BIN_654021.read_bytes()
        result = emit_a2l(doc, EmitOptions(binary=binary))
        a2l = tmp_path / "ca654021.a2l"
        a2l.write_text(result.text, encoding="latin-1")
        report = verify_roundtrip(str(XDF_654021), str(a2l), binary)
        assert not report.ok, report.text
        assert report.stats["value_mismatch"] == 0
        assert report.stats["matched"] == len(doc.definitions)
        assert report.stats["axis_unresolved"] == 2
        assert "unresolved XDF axes" in report.text

    def test_roundtrip_lenient_passes_incomplete(self, tmp_path):
        # The documented opt-out: unresolved axes are tolerated but the pass
        # is explicitly labeled incomplete (never a silent full PASS).
        doc = parse_xdf(XDF_654021)
        binary = BIN_654021.read_bytes()
        result = emit_a2l(doc, EmitOptions(binary=binary))
        a2l = tmp_path / "ca654021.a2l"
        a2l.write_text(result.text, encoding="latin-1")
        report = verify_roundtrip(str(XDF_654021), str(a2l), binary, strict=False)
        assert report.ok, report.text
        assert "PASS (incomplete" in report.text
        assert report.stats["value_mismatch"] == 0
        assert report.stats["matched"] == len(doc.definitions)


@_skipif(XDF_652048, BIN_652048)
class TestCa652048:
    def test_large_scale_roundtrip(self, tmp_path):
        doc = parse_xdf(XDF_652048)
        binary = BIN_652048.read_bytes()
        result = emit_a2l(doc, EmitOptions(binary=binary))
        a2l = tmp_path / "ca652048.a2l"
        a2l.write_text(result.text, encoding="latin-1")
        report = verify_roundtrip(str(XDF_652048), str(a2l), binary)
        assert report.ok, report.text
        assert report.stats["value_mismatch"] == 0
        assert report.stats["matched"] == len(doc.definitions)