"""xdf2a2l - convert TunerPro XDF definition files to ASAM MCD-2 MC (A2L).

A portable, dependency-light command-line tool for the open-source ECU
tuning community. It reads a TunerPro ``.xdf`` definition, preserves every
representable calibration definition (names, addresses, data types,
dimensions, axes, signedness, byte order, scaling, units and limits), and
emits a standards-compatible A2L file. Anything that cannot be represented
losslessly is reported explicitly - never silently dropped or invented.

The tool is deliberately decoupled from any single ECU or firmware image.
Address translation can be validated against a binary, and the emitted A2L
can be checked with an independent parser (``pya2l``) plus a round-trip
decode against the original XDF and binary.

License: MIT (see LICENSE). XDF dialect semantics are re-implemented from
the documented behaviour of two open-source reference implementations and
are attributed in ``docs/SURVEY.md`` and in the module headers.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
