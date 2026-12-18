"""Parsing and evaluation of TunerPro XDF ``MATH`` equations.

XDF definitions carry a per-cell arithmetic expression in a ``<MATH
equation="...">`` element. The variable is conventionally ``X`` (case is
insensitive in the reference implementations); the expression maps a *raw*
stored value to a *physical* value::

    physical = equation(raw)

For A2L export we only need the **affine** part of the expression, because
ASAP2 ``COMPU_METHOD`` supports ``IDENTICAL`` and ``LINEAR`` (``phys = a*int
+ b``). Non-affine expressions (powers, transcendental functions, references
to other variables) cannot be represented by a single ``COMPU_METHOD`` and
are reported as lossy rather than silently approximated.

This module is a re-implementation of the small arithmetic language in the
gk-tuner project (https://github.com/OpenGK/gk-tuner, Apache-2.0),
``gktuner/core.py`` class ``Equation``. See ``THIRD_PARTY_NOTICES.md`` and
``docs/SURVEY.md`` for attribution.
"""

from __future__ import annotations

import ast
import math
import operator
from dataclasses import dataclass

__all__ = ["Equation", "EquationError", "AffineConversion"]


class EquationError(ValueError):
    """Raised when an XDF equation cannot be parsed or evaluated."""


@dataclass(frozen=True)
class AffineConversion:
    """A physical = slope * raw + offset conversion.

    ``slope``/``offset`` correspond directly to ASAP2 ``COEFFS_LINEAR a b``
    where ``a = slope`` and ``b = offset`` (phys = a*int + b).
    """

    slope: float
    offset: float

    @property
    def is_identity(self) -> bool:
        return self.slope == 1.0 and self.offset == 0.0

    def a2l_conversion_type(self) -> str:
        return "IDENTICAL" if self.is_identity else "LINEAR"


# Operators we allow. Anything else (Pow, BitAnd, Compare, BoolOp, ...) makes
# the expression non-affine / unsupported.
_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}


class Equation:
    """A parsed XDF arithmetic expression over the single variable ``X``."""

    #: guard against pathological expressions (same limit as gk-tuner)
    MAX_NODES = 100

    def __init__(self, source: str = "X"):
        cleaned = (source or "").strip()
        self.source = cleaned or "X"
        try:
            self._tree = ast.parse(self.source, mode="eval").body
        except SyntaxError as exc:  # pragma: no cover - exercised via tests
            raise EquationError(f"cannot parse equation {self.source!r}: {exc}") from None
        if len(list(ast.walk(self._tree))) > self.MAX_NODES:
            raise EquationError("equation is too complex")
        # Evaluate once at x=1.0 purely as a smoke test that every operator is
        # supported and the result is finite. Never executes definition code.
        val = self._eval(self._tree, 1.0)
        if not math.isfinite(float(val)):
            raise EquationError(f"equation produced a non-finite value: {self.source}")

    # -- evaluation ---------------------------------------------------------
    def _eval(self, node, x):
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value
        if isinstance(node, ast.Name) and node.id.upper() == "X":
            return x
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            return self._eval(node.operand, x) * (-1 if isinstance(node.op, ast.USub) else 1)
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            left = self._eval(node.left, x)
            right = self._eval(node.right, x)
            try:
                return _OPS[type(node.op)](left, right)
            except (ZeroDivisionError, OverflowError) as exc:
                raise EquationError(f"arithmetic error in equation {self.source!r}: {exc}") from None
        raise EquationError(f"unsupported equation: {self.source}")

    def __call__(self, x: float) -> float:
        value = float(self._eval(self._tree, float(x)))
        if not math.isfinite(value):
            raise EquationError("equation produced a non-finite value")
        return value

    # -- affine decomposition for A2L --------------------------------------
    def affine(self) -> AffineConversion:
        """Return the ``(slope, offset)`` of the expression, if affine.

        Raises :class:`EquationError` for non-affine or non-finite expressions
        (e.g. ``X^2``, ``sin(X)``), which the caller must report as lossy.
        """

        def coeff(node):
            if isinstance(node, ast.Constant):
                return 0.0, float(node.value)
            if isinstance(node, ast.Name):
                if node.id.upper() != "X":
                    raise EquationError(
                        f"equation references external variable {node.id!r}"
                    )
                return 1.0, 0.0
            if isinstance(node, ast.UnaryOp):
                a, b = coeff(node.operand)
                sign = -1 if isinstance(node.op, ast.USub) else 1
                return a * sign, b * sign
            a, b = coeff(node.left)
            c, d = coeff(node.right)
            try:
                if isinstance(node.op, ast.Add):
                    return a + c, b + d
                if isinstance(node.op, ast.Sub):
                    return a - c, b - d
                if isinstance(node.op, ast.Mult) and not (a and c):
                    # Only one side may depend on X, otherwise this is X*X (nonlinear).
                    return a * d + b * c, b * d
                if isinstance(node.op, ast.Div) and not c and d:
                    return a / d, b / d
            except (ZeroDivisionError, OverflowError) as exc:
                raise EquationError(f"arithmetic error in equation {self.source!r}: {exc}") from None
            raise EquationError(f"nonlinear equation: {self.source}")

        a, b = coeff(self._tree)
        if not (math.isfinite(a) and math.isfinite(b)):
            raise EquationError(f"equation produced non-finite coefficients: {self.source}")
        return AffineConversion(slope=a, offset=b)
