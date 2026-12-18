"""Tests for the storage model: CellType, layout arithmetic, raw decode, Definition."""

import struct

import pytest

from xdf2a2l.model import (
    CellType,
    Definition,
    LayoutError,
    compute_layout,
    decode_raw,
)


class TestCellTypeFromFlags:
    def test_defaults(self):
        c = CellType.from_flags(8, 0)
        assert (c.bits, c.signed, c.little_endian, c.is_float, c.column_major) == (
            8, False, False, False, False,
        )

    @pytest.mark.parametrize("flag,attr", [
        (0x1, "signed"),
        (0x2, "little_endian"),
        (0x4, "column_major"),
        (0x10000, "is_float"),
    ])
    def test_individual_flags(self, flag, attr):
        assert getattr(CellType.from_flags(8, flag), attr) is True

    def test_combined_flags(self):
        c = CellType.from_flags(16, 0x3)  # signed + LE
        assert c.signed and c.little_endian

    def test_size_bytes(self):
        assert CellType(bits=8).size_bytes == 1
        assert CellType(bits=16).size_bytes == 2
        assert CellType(bits=32).size_bytes == 4
        assert CellType(bits=64).size_bytes == 8


class TestA2LDatatype:
    @pytest.mark.parametrize("bits,signed,is_float,expected", [
        (8, False, False, "UBYTE"),
        (8, True, False, "SBYTE"),
        (16, False, False, "UWORD"),
        (16, True, False, "SWORD"),
        (32, False, False, "ULONG"),
        (32, True, False, "SLONG"),
        (64, False, False, "A_UINT64"),
        (64, True, False, "A_INT64"),
        (32, False, True, "FLOAT32_IEEE"),
        (64, False, True, "FLOAT64_IEEE"),
    ])
    def test_datatype(self, bits, signed, is_float, expected):
        c = CellType(bits=bits, signed=signed, is_float=is_float)
        assert c.a2l_datatype() == expected


class TestByteOrder:
    def test_big(self):
        assert CellType(bits=8).byte_order() == "MSB_FIRST"

    def test_little(self):
        assert CellType(bits=8, little_endian=True).byte_order() == "MSB_LAST"


class TestStructCode:
    @pytest.mark.parametrize("cell,expected", [
        (CellType(bits=8), ">B"),
        (CellType(bits=8, little_endian=True), "<B"),
        (CellType(bits=8, signed=True), ">b"),
        (CellType(bits=16), ">H"),
        (CellType(bits=16, signed=True), ">h"),
        (CellType(bits=32), ">I"),
        (CellType(bits=64), ">Q"),
        (CellType(bits=32, is_float=True), ">f"),
        (CellType(bits=64, is_float=True, little_endian=True), "<d"),
    ])
    def test_struct_code(self, cell, expected):
        assert cell.struct_code() == expected


class TestComputeLayout:
    def test_row_major_contiguous_8bit(self):
        # 2 rows x 3 cols, 8-bit contiguous: row_stride=3, col_stride=1
        assert compute_layout(8, 0, 2, 3, 0, 0) == (3, 1, 0)

    def test_column_major_8bit(self):
        # column-major (0x4), 2 rows: row_stride=1, col_stride=2
        assert compute_layout(8, 0x4, 2, 3, 0, 0) == (1, 2, 0)

    def test_16bit_contiguous(self):
        # 2x2 16-bit: element=2, row_stride=4, col_stride=2
        assert compute_layout(16, 0, 2, 2, 0, 0) == (4, 2, 0)

    def test_negative_stride_origin_adjust(self):
        # 1x3, major stride -8 bits (-1 element): descending, origin_adjust=2
        assert compute_layout(8, 0, 1, 3, -8, 0) == (3, -1, 2)

    def test_float_32_ok(self):
        assert compute_layout(32, 0x10000, 1, 1, 0, 0) == (4, 4, 0)

    def test_unsupported_flags_raise(self):
        with pytest.raises(LayoutError):
            compute_layout(8, 0x8, 1, 1, 0, 0)  # 0x8 outside supported mask

    def test_bit_level_stride_raises(self):
        with pytest.raises(LayoutError):
            compute_layout(8, 0, 2, 2, 4, 0)  # 4 % 8 != 0

    def test_overlapping_elements_raise(self):
        # 16-bit element (2 bytes) with a 1-byte stride would overlap
        with pytest.raises(LayoutError):
            compute_layout(16, 0, 2, 2, 8, 0)

    def test_unsupported_size_raises(self):
        with pytest.raises(LayoutError):
            compute_layout(12, 0, 1, 1, 0, 0)


class TestDecodeRaw:
    def test_8bit_unsigned_big(self):
        assert decode_raw(b"\x05", 0, CellType(bits=8)) == 5

    def test_8bit_signed(self):
        assert decode_raw(b"\xFB", 0, CellType(bits=8, signed=True)) == -5

    def test_16bit_little_endian(self):
        assert decode_raw(b"\x34\x12", 0, CellType(bits=16, little_endian=True)) == 0x1234

    def test_16bit_big_endian(self):
        assert decode_raw(b"\x12\x34", 0, CellType(bits=16)) == 0x1234

    def test_16bit_signed(self):
        assert decode_raw(b"\xFF\xFE", 0, CellType(bits=16, signed=True)) == -2

    def test_32bit(self):
        assert decode_raw(b"\x00\x00\x01\x00", 0, CellType(bits=32)) == 256

    def test_float32(self):
        data = struct.pack(">f", 1.5)
        assert decode_raw(data, 0, CellType(bits=32, is_float=True)) == pytest.approx(1.5)

    def test_offset(self):
        assert decode_raw(b"\x00\x05", 1, CellType(bits=8)) == 5

    def test_out_of_bounds_raises(self):
        with pytest.raises(LayoutError):
            decode_raw(b"\x01", 0, CellType(bits=16))  # needs 2 bytes

    def test_negative_offset_raises(self):
        with pytest.raises(LayoutError):
            decode_raw(b"\x01\x02", -1, CellType(bits=8))


class TestDefinition:
    def _defn(self, rows=2, cols=3, address=0x100, kind="XDFTABLE"):
        return Definition(
            uid="1", kind=kind, title="T", address=address,
            cell=CellType(bits=8), rows=rows, cols=cols,
            row_stride=3, col_stride=1, origin_adjust=0,
        )

    def test_offset(self):
        d = self._defn()
        assert d.offset(0, 0) == 0x100
        assert d.offset(1, 2) == 0x100 + 3 + 2

    def test_cell_count(self):
        assert self._defn().cell_count() == 6

    @pytest.mark.parametrize("rows,cols,expected", [
        (1, 1, "VALUE"),
        (1, 4, "CURVE"),
        (4, 1, "CURVE"),
        (2, 3, "MAP"),
    ])
    def test_a2l_type(self, rows, cols, expected):
        assert self._defn(rows=rows, cols=cols).a2l_type() == expected

    def test_storage_bounds(self):
        lo, hi = self._defn().storage_bounds()
        assert lo == 0x100
        assert hi == 0x100 + 6  # 6 cells * 1 byte