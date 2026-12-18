"""Tests for A2L identifier sanitisation and the uniqueness registry."""

import pytest

from xdf2a2l.names import MAX_LEN, NameRegistry, sanitize_identifier


class TestSanitizeIdentifier:
    def test_public_alias_importable(self):
        # Regression: sanitize_identifier was advertised in __all__ but undefined.
        assert callable(sanitize_identifier)

    @pytest.mark.parametrize("text,expected", [
        ("Hello World", "Hello_World"),
        ("foo/bar", "foo_bar"),
        ("a[b]c", "a_b_c"),
        ("rpm 16 axis", "rpm_16_axis"),
        ("A304 16x12 8bit Ignition Table", "A304_16x12_8bit_Ignition_Table"),
        ("", "def"),
        ("___", "def"),
        ("***", "def"),
        ("  spaced  ", "spaced"),
        ("double  space", "double_space"),
    ])
    def test_basic(self, text, expected):
        assert sanitize_identifier(text) == expected

    def test_leading_digit_prefixed(self):
        assert sanitize_identifier("80A2 Injection") == "_80A2_Injection"

    def test_leading_underscore_then_digit(self):
        # Leading underscores strip, but a digit start re-adds one prefix.
        assert sanitize_identifier("_123") == "_123"

    def test_long_name_truncated_with_hash(self):
        long = "A" * 200
        result = sanitize_identifier(long)
        assert len(result) <= MAX_LEN
        assert "_" in result
        assert sanitize_identifier(long) == result  # deterministic

    def test_two_long_names_differ(self):
        assert sanitize_identifier("B" * 200) != sanitize_identifier("C" * 200)


class TestNameRegistry:
    def test_first_name_verbatim(self):
        assert NameRegistry().make("Foo") == "Foo"

    def test_duplicates_suffixed(self):
        reg = NameRegistry()
        assert reg.make("Foo") == "Foo"
        assert reg.make("Foo") == "Foo_2"
        assert reg.make("Foo") == "Foo_3"

    def test_prefix(self):
        assert NameRegistry().make("RPM", prefix="CM_") == "CM_RPM"

    def test_renames_tracked(self):
        reg = NameRegistry()
        reg.make("Foo Bar")   # -> Foo_Bar   (rewrite)
        reg.make("Foo Bar")   # -> Foo_Bar_2 (rewrite)
        assert ("Foo Bar", "Foo_Bar") in reg.renames
        assert len([r for r in reg.renames if r[0] == "Foo Bar"]) == 2

    def test_used_and_all_names(self):
        reg = NameRegistry()
        reg.make("Alpha")
        reg.make("Beta")
        assert reg.used("Alpha")
        assert not reg.used("Gamma")
        assert set(reg.all_names()) == {"Alpha", "Beta"}

    def test_special_chars_sanitized_then_unique(self):
        reg = NameRegistry()
        a = reg.make("80A2 Injection")
        b = reg.make("80A2-Injection")   # same base after sanitisation
        assert a == "_80A2_Injection"
        assert b == "_80A2_Injection_2"