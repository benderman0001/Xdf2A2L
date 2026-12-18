#!/usr/bin/env python3
"""Generate the deterministic synthetic ECU binary for the xdf2a2l demo.

Produces ``demo_ecu.bin`` (1024 bytes) filled with 0xFF (typical unprogrammed
flash) and populated with synthetic calibration tables matching ``demo_ecu.xdf``.
Contains zero proprietary or OEM firmware data.
"""

from __future__ import annotations

import struct
from pathlib import Path


def build_demo_binary() -> bytes:
    buf = bytearray(b"\xff" * 0x400)

    # 0x0020: Rev Limiter (U16 LE, X * 0.25 rpm -> 6800.0 rpm)
    struct.pack_into("<H", buf, 0x0020, 27200)

    # 0x0040: Warmup Enrichment X-axis (4x U8, X - 40 degC -> -20, 20, 60, 90)
    struct.pack_into("<4B", buf, 0x0040, 20, 60, 100, 130)

    # 0x0050: Warmup Enrichment Z-values (4x U8, X * 0.5 % -> 45, 25, 8, 0)
    struct.pack_into("<4B", buf, 0x0050, 90, 50, 16, 0)

    # 0x0080: Shared RPM Axis 4pt (4x U16 LE, X * 0.25 rpm -> 1000..6500 rpm)
    struct.pack_into("<4H", buf, 0x0080, 4000, 10000, 18000, 26000)

    # 0x00A0: Main Ignition Advance Y-axis (3x U8, X * 0.5 % -> 30, 60, 90 %)
    struct.pack_into("<3B", buf, 0x00A0, 60, 120, 180)

    # 0x00B0: Main Ignition Advance 3x4 MAP (12x S8, X * 0.75 deg BTDC)
    ignition_raw = [
        16, 28, 40, 44,   # 30% load: 12.0, 21.0, 30.0, 33.0 deg
        12, 22, 32, 36,   # 60% load:  9.0, 16.5, 24.0, 27.0 deg
        4,  12, 20, 24,   # 90% load:  3.0,  9.0, 15.0, 18.0 deg
    ]
    struct.pack_into("<12b", buf, 0x00B0, *ignition_raw)

    # 0x0100: Boost Target X-axis (4x U8 stored descending, stride -8 bits)
    # Index 0 sits at 0x0103 (60 * 25 = 1500 rpm); index 3 at 0x0100 (6000 rpm).
    struct.pack_into("<4B", buf, 0x0100, 240, 180, 120, 60)

    # 0x0110: Boost Target Z-values (4x U16 LE, X * 0.1 kPa -> 140..210 kPa)
    struct.pack_into("<4H", buf, 0x0110, 1400, 1850, 2100, 1950)

    # 0x0140: Gear Torque Limit (3x U8, X * 2 Nm -> 280, 360, 420 Nm)
    struct.pack_into("<3B", buf, 0x0140, 140, 180, 210)

    return bytes(buf)


def main() -> None:
    out = Path(__file__).resolve().parent / "demo_ecu.bin"
    data = build_demo_binary()
    out.write_bytes(data)
    print(f"Wrote {out.name} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
