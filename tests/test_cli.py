"""End-to-end CLI tests: convert then verify, driven through cli.main()."""

import re

import pytest

from xdf2a2l.cli import main


class TestConvertCommand:
    def test_convert_produces_a2l_and_report(self, synthetic_clean, tmp_path):
        out = tmp_path / "out.a2l"
        report = tmp_path / "out.report.txt"
        rc = main([
            "convert", str(synthetic_clean.xdf),
            "-o", str(out),
            "--bin", str(synthetic_clean.bin),
            "--report", str(report),
        ])
        assert rc == 0
        assert out.exists()
        text = out.read_text(encoding="latin-1")
        assert text.count("/begin CHARACTERISTIC") == 6
        assert report.exists()
        rtext = report.read_text(encoding="utf-8")
        # The report must disclose provenance, status, and the BIN hash.
        assert "manufacturer" in rtext.lower()
        assert "community" in rtext.lower()
        assert "BIN sha256" in rtext
        assert "Status:                  COMPLETE" in rtext

    def test_convert_with_unresolved_axis_is_incomplete(self, synthetic, tmp_path, capsys):
        out = tmp_path / "incomplete.a2l"
        report = tmp_path / "incomplete.report.txt"
        rc = main([
            "convert", str(synthetic.xdf),
            "-o", str(out),
            "--bin", str(synthetic.bin),
            "--report", str(report),
        ])
        assert rc == 1
        assert out.exists()
        err = capsys.readouterr().err
        assert "INCOMPLETE" in err
        assert "could not be resolved" in err
        rtext = report.read_text(encoding="utf-8")
        assert "Status:                  INCOMPLETE" in rtext
        assert "Unresolved XDF axes:     1" in rtext

    def test_convert_default_output_name(self, synthetic_clean):
        # Without -o, output defaults to <xdf>.a2l next to the source.
        rc = main(["convert", str(synthetic_clean.xdf)])
        assert rc == 0
        assert synthetic_clean.xdf.with_suffix(".a2l").exists()

    def test_convert_without_bin_still_works(self, synthetic_clean, tmp_path):
        out = tmp_path / "nobin.a2l"
        rc = main(["convert", str(synthetic_clean.xdf), "-o", str(out)])
        assert rc == 0
        assert out.exists()

    def test_address_base_offset(self, synthetic_clean, tmp_path):
        # --address-base shifts every emitted address (Ghidra CPU image use).
        out = tmp_path / "base.a2l"
        rc = main(["convert", str(synthetic_clean.xdf), "-o", str(out),
                   "--address-base", "0x80000"])
        assert rc == 0
        text = out.read_text(encoding="latin-1")
        # TestConst (XDF addr 0) must now appear at 0x80000 = 524288.
        m = re.search(r"/begin CHARACTERISTIC TestConst\b.*?/end CHARACTERISTIC",
                      text, re.DOTALL)
        assert m
        assert "524288  /* address */" in m.group(0)

    def test_unparseable_xdf_returns_error(self, tmp_path):
        bad = tmp_path / "bad.xdf"
        bad.write_text("<NOTXDF/>", encoding="utf-8")
        rc = main(["convert", str(bad), "-o", str(tmp_path / "x.a2l")])
        assert rc == 2


class TestVerifyCommand:
    def test_verify_passes_on_clean_conversion(self, synthetic_clean, tmp_path):
        a2l = tmp_path / "v.a2l"
        assert main(["convert", str(synthetic_clean.xdf), "-o", str(a2l),
                     "--bin", str(synthetic_clean.bin)]) == 0
        rc = main(["verify", str(synthetic_clean.xdf), str(a2l),
                   "--bin", str(synthetic_clean.bin)])
        assert rc == 0

    def test_verify_strict_default_rejects_unresolved_axis_and_lenient_allows(
        self, synthetic, tmp_path, capsys
    ):
        a2l = tmp_path / "v_unres.a2l"
        assert main(["convert", str(synthetic.xdf), "-o", str(a2l),
                     "--bin", str(synthetic.bin)]) == 1
        # Default verification is strict and must fail on unresolved axes.
        assert main(["verify", str(synthetic.xdf), str(a2l),
                     "--bin", str(synthetic.bin)]) == 1
        # Explicit opt-out allows unresolved axes but marks the pass incomplete.
        rc_lenient = main(["verify", str(synthetic.xdf), str(a2l),
                           "--bin", str(synthetic.bin), "--allow-unresolved-axes"])
        assert rc_lenient == 0
        out = capsys.readouterr().out
        assert "PASS (incomplete" in out

    def test_verify_fails_on_corrupted_a2l(self, synthetic_clean, tmp_path):
        a2l = tmp_path / "v.a2l"
        assert main(["convert", str(synthetic_clean.xdf), "-o", str(a2l),
                     "--bin", str(synthetic_clean.bin)]) == 0
        text = a2l.read_text(encoding="latin-1")
        m = re.search(r"(/begin CHARACTERISTIC TestConst\b.*?/end CHARACTERISTIC)",
                      text, re.DOTALL)
        assert m
        block = m.group(1)
        m2 = re.search(r"(\d+)(\s+/\* address \*/)", block)
        assert m2
        bad_block = block[:m2.start()] + str(int(m2.group(1)) + 1) + block[m2.end():]
        corrupted = text[:m.start()] + bad_block + text[m.end():]
        bad_path = tmp_path / "corrupt.a2l"
        bad_path.write_text(corrupted, encoding="latin-1")
        rc = main(["verify", str(synthetic_clean.xdf), str(bad_path),
                   "--bin", str(synthetic_clean.bin)])
        assert rc == 1   # verify returns non-zero when mismatches are found


class TestMeta:
    def test_version(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main(["--version"])
        assert exc.value.code == 0
        assert "xdf2a2l" in capsys.readouterr().out

    def test_missing_subcommand_is_error(self):
        with pytest.raises(SystemExit):
            main([])   # a subcommand is required
