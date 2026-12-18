"""Tests for XDF MATH equation parsing / affine decomposition."""

import pytest

from xdf2a2l.equations import AffineConversion, Equation, EquationError


class TestAffineDecomposition:
    @pytest.mark.parametrize("src,slope,offset", [
        ("X", 1.0, 0.0),
        ("X*32", 32.0, 0.0),
        ("X*0.390625", 0.390625, 0.0),
        ("X*0.5", 0.5, 0.0),
        ("X*10", 10.0, 0.0),
        ("X-40", 1.0, -40.0),
        ("X-32768", 1.0, -32768.0),
        ("(0.375 * X)+ -23.625", 0.375, -23.625),
        ("0.021194781*X", 0.021194781, 0.0),
        ("X/2", 0.5, 0.0),
        ("-X", -1.0, 0.0),
    ])
    def test_coefficients(self, src, slope, offset):
        conv = Equation(src).affine()
        assert conv.slope == pytest.approx(slope, rel=1e-12)
        assert conv.offset == pytest.approx(offset, rel=1e-12)

    def test_identity_detection(self):
        assert Equation("X").affine().is_identity
        assert not Equation("X*2").affine().is_identity
        assert not Equation("X+1").affine().is_identity

    def test_a2l_conversion_type(self):
        assert Equation("X").affine().a2l_conversion_type() == "IDENTICAL"
        assert Equation("X*2").affine().a2l_conversion_type() == "LINEAR"

    def test_quadratic_is_not_affine(self):
        # X*X evaluates fine at a point but has no single (slope, offset).
        with pytest.raises(EquationError):
            Equation("X*X").affine()

    def test_affine_conversion_dataclass(self):
        c = AffineConversion(slope=2.0, offset=3.0)
        assert not c.is_identity
        assert c.a2l_conversion_type() == "LINEAR"


class TestEvaluation:
    @pytest.mark.parametrize("src,x,expected", [
        ("X*0.5", 10, 5.0),
        ("X-40", 100, 60.0),
        ("X*32", 19, 608.0),
        ("X", 7, 7.0),
        ("(0.375 * X)+ -23.625", 200, 51.375),
    ])
    def test_eval(self, src, x, expected):
        assert Equation(src)(x) == pytest.approx(expected)

    @pytest.mark.parametrize("src", ["sin(X)", "X**2", "X & 0xFF", "X[0]", "Y"])
    def test_unsupported_raises_at_construction(self, src):
        # Operators/variables outside the supported subset must be rejected up
        # front (never silently approximated).
        with pytest.raises(EquationError):
            Equation(src)

    def test_external_variable_rejected(self):
        # A two-variable expression cannot even be constructed (Y unsupported).
        with pytest.raises(EquationError):
            Equation("X+Y")
        # Sanity: plain X is fine and affine-identity.
        assert Equation("X").affine().is_identity