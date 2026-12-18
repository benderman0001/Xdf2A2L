"""Tests for the self-contained synthetic ECU demonstration in examples/synthetic/."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from xdf2a2l.cli import main as cli_main
from xdf2a2l.roundtrip import verify_roundtrip

_ROOT = Path(__file__).resolve().parent.parent
_DEMO_DIR = _ROOT / "examples" / "synthetic"
_DEMO_XDF = _DEMO_DIR / "demo_ecu.xdf"
_DEMO_BIN = _DEMO_DIR / "demo_ecu.bin"
_DEMO_GEN = _DEMO_DIR / "generate_demo_bin.py"


class TestSyntheticDemo:
    def test_demo_binary_matches_generator(self):
        spec = importlib.util.spec_from_file_location("generate_demo_bin", _DEMO_GEN)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert _DEMO_BIN.read_bytes() == mod.build_demo_binary()

    def test_demo_converts_cleanly_and_passes_strict_verify(self, tmp_path: Path):
        out_a2l = tmp_path / "demo_ecu.a2l"
        out_rpt = tmp_path / "demo_ecu.report.txt"

        rc_convert = cli_main([
            "convert", str(_DEMO_XDF),
            "--bin", str(_DEMO_BIN),
            "-o", str(out_a2l),
            "--report", str(out_rpt),
        ])
        assert rc_convert == 0
        assert out_a2l.exists()
        assert out_rpt.exists()

        rpt = out_rpt.read_text(encoding="utf-8")
        assert "Status:                  COMPLETE" in rpt
        assert "Launch Control Soft Cut" in rpt
        assert "'1st', '2nd', '3rd'" in rpt

        rc_verify = cli_main([
            "verify", str(_DEMO_XDF), str(out_a2l),
            "--bin", str(_DEMO_BIN),
        ])
        assert rc_verify == 0

        vr = verify_roundtrip(str(_DEMO_XDF), str(out_a2l), _DEMO_BIN.read_bytes())
        assert vr.ok, vr.text
        assert vr.stats["definitions"] == 6
        assert vr.stats["value_ok"] == 6
        assert vr.stats["axis_ok"] == 4
        assert vr.stats["axis_unresolved"] == 0

    def test_demo_validates_in_pya2l_when_installed(self, tmp_path: Path):
        pya2l_db = pytest.importorskip("pya2l")
        from pya2l.api.validate import Validator

        out_a2l = tmp_path / "demo_ecu.a2l"
        assert cli_main([
            "convert", str(_DEMO_XDF),
            "--bin", str(_DEMO_BIN),
            "-o", str(out_a2l),
        ]) == 0

        session = pya2l_db.import_a2l(str(out_a2l), local=True, in_memory=True)
        results = Validator(session)()
        errors = [
            m for m in results
            if getattr(m, "category", None) and str(m.category).endswith("ERROR")
        ]
        assert errors == [], f"pyA2L validator reported errors: {errors}"
