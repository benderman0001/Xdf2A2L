"""Shared pytest fixtures for the xdf2a2l test suite.

The suite is deliberately self-contained: it builds a small synthetic XDF and
matching firmware BIN in a temporary directory, so the tests run anywhere
without depending on the (read-only, external) opengk-simk community files.
The real-world integration tests in ``test_real_world.py`` are skipped when
those files are absent.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

# A small but structurally representative XDF exercising every conversion path:
#   TestConst    VALUE, 16-bit little-endian, LINEAR (X*0.25), limits present
#   TestCurve    CURVE 1x4, embedded numeric x-axis, LINEAR (X*0.5)
#   TestMap      MAP 2x3, embedded x+y axes, LINEAR (X-40)
#   TestLinked   CURVE whose x-axis is a type=3 link to LinkTarget defined
#                *later* in the file (exercises the two-pass forward reference)
#   LinkTarget   CURVE 1x8 used as the link target above
#   TestLabels   CURVE with a text-label y-axis (lossy: no numeric storage)
#   TestMismatch CURVE whose linked axis expects 5 points but the target has 8
#                (lossy: count mismatch reported, never silently dropped)
SYNTHETIC_XDF = """<XDFFORMAT version="1.80">
  <XDFHEADER>
    <deftitle>Synthetic Test XDF</deftitle>
    <description>Minimal XDF for xdf2a2l unit tests</description>
    <author>xdf2a2l test suite</author>
    <BASEOFFSET offset="0" subtract="0" />
    <DEFAULTS datasizeinbits="8" sigdigits="2" outputtype="1" signed="0" lsbfirst="0" float="0" />
    <CATEGORY index="0x0" name="Tests" />
  </XDFHEADER>

  <XDFCONSTANT uniqueid="0x10">
    <title>TestConst</title>
    <CATEGORYMEM index="0" category="1" />
    <EMBEDDEDDATA mmedaddress="0x0000" mmedelementsizebits="16" mmedtypeflags="0x2" />
    <units>rpm</units>
    <min>0.0</min>
    <max>8000.0</max>
    <MATH equation="X*0.25"><VAR id="X" /></MATH>
  </XDFCONSTANT>

  <XDFTABLE uniqueid="0x20" flags="0x0">
    <title>TestCurve</title>
    <CATEGORYMEM index="0" category="1" />
    <XDFAXIS id="x">
      <EMBEDDEDDATA mmedaddress="0x0100" mmedelementsizebits="8" />
      <units>mg_stroke</units>
      <indexcount>4</indexcount>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="z">
      <EMBEDDEDDATA mmedaddress="0x0200" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="4" mmedmajorstridebits="0" mmedminorstridebits="0" />
      <units>ms</units>
      <min>0.0</min>
      <max>20.0</max>
      <MATH equation="X*0.5"><VAR id="X" /></MATH>
    </XDFAXIS>
  </XDFTABLE>

  <XDFTABLE uniqueid="0x30" flags="0x0">
    <title>TestMap</title>
    <XDFAXIS id="x">
      <EMBEDDEDDATA mmedaddress="0x0400" mmedelementsizebits="8" />
      <units>mg_stroke</units>
      <indexcount>3</indexcount>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="y">
      <EMBEDDEDDATA mmedaddress="0x0500" mmedelementsizebits="8" />
      <units>rpm</units>
      <indexcount>2</indexcount>
      <MATH equation="X*10"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="z">
      <EMBEDDEDDATA mmedaddress="0x0300" mmedelementsizebits="8" mmedrowcount="2" mmedcolcount="3" mmedmajorstridebits="0" mmedminorstridebits="0" />
      <units>deg</units>
      <min>-40.0</min>
      <max>80.0</max>
      <MATH equation="X-40"><VAR id="X" /></MATH>
    </XDFAXIS>
  </XDFTABLE>

  <XDFTABLE uniqueid="0x40" flags="0x0">
    <title>TestLinked</title>
    <XDFAXIS id="x">
      <indexcount>8</indexcount>
      <units>rpm</units>
      <embedinfo type="3" linkobjid="0x50" />
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="z">
      <EMBEDDEDDATA mmedaddress="0x0680" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="8" mmedmajorstridebits="0" mmedminorstridebits="0" />
      <units>val</units>
      <min>0.0</min>
      <max>100.0</max>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
  </XDFTABLE>

  <XDFTABLE uniqueid="0x50" flags="0x0">
    <title>LinkTarget</title>
    <XDFAXIS id="x">
      <EMBEDDEDDATA mmedaddress="0x0608" mmedelementsizebits="8" />
      <indexcount>8</indexcount>
      <units>idx</units>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="z">
      <EMBEDDEDDATA mmedaddress="0x0600" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="8" mmedmajorstridebits="0" mmedminorstridebits="0" />
      <units>rpm</units>
      <min>0.0</min>
      <max>6000.0</max>
      <MATH equation="X*32"><VAR id="X" /></MATH>
    </XDFAXIS>
  </XDFTABLE>

  <XDFTABLE uniqueid="0x60" flags="0x0">
    <title>TestLabels</title>
    <XDFAXIS id="y">
      <indexcount>3</indexcount>
      <units>gear</units>
      <LABEL>L1</LABEL>
      <LABEL>L2</LABEL>
      <LABEL>L3</LABEL>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="z">
      <EMBEDDEDDATA mmedaddress="0x0700" mmedelementsizebits="8" mmedrowcount="3" mmedcolcount="1" mmedmajorstridebits="0" mmedminorstridebits="0" />
      <units>val</units>
      <min>0.0</min>
      <max>10.0</max>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
  </XDFTABLE>

  <XDFTABLE uniqueid="0x70" flags="0x0">
    <title>TestMismatch</title>
    <XDFAXIS id="x">
      <indexcount>5</indexcount>
      <units>rpm</units>
      <embedinfo type="3" linkobjid="0x50" />
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
    <XDFAXIS id="z">
      <EMBEDDEDDATA mmedaddress="0x0780" mmedelementsizebits="8" mmedrowcount="1" mmedcolcount="5" mmedmajorstridebits="0" mmedminorstridebits="0" />
      <units>val</units>
      <min>0.0</min>
      <max>10.0</max>
      <MATH equation="X"><VAR id="X" /></MATH>
    </XDFAXIS>
  </XDFTABLE>
</XDFFORMAT>
"""

BIN_SIZE = 2048


def _synthetic_bin() -> bytes:
    # Deterministic non-trivial pattern; the round-trip compares two decodes of
    # the *same* bytes, so the exact values do not matter, only that they are
    # in range and non-constant.
    return bytes((i * 7 + 3) % 251 for i in range(BIN_SIZE))


@dataclass
class SyntheticFiles:
    xdf: Path
    bin: Path
    binary: bytes


@pytest.fixture
def synthetic(tmp_path: Path) -> SyntheticFiles:
    xdf = tmp_path / "synthetic.xdf"
    binf = tmp_path / "synthetic.bin"
    binary = _synthetic_bin()
    xdf.write_text(SYNTHETIC_XDF, encoding="utf-8")
    binf.write_bytes(binary)
    return SyntheticFiles(xdf=xdf, bin=binf, binary=binary)

@pytest.fixture
def synthetic_clean(tmp_path: Path) -> SyntheticFiles:
    """Same as ``synthetic`` without the intentionally unresolved ``TestMismatch``."""
    clean_xml = SYNTHETIC_XDF.split('  <XDFTABLE uniqueid="0x70"')[0] + "</XDFFORMAT>\n"
    xdf = tmp_path / "synthetic_clean.xdf"
    binf = tmp_path / "synthetic_clean.bin"
    binary = _synthetic_bin()
    xdf.write_text(clean_xml, encoding="utf-8")
    binf.write_bytes(binary)
    return SyntheticFiles(xdf=xdf, bin=binf, binary=binary)
