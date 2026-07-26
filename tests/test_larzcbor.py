"""larzcbor test suite — pure stdlib unittest, zero dependencies.

Fixed byte sequences from RFC 8949 Appendix A prove standards conformance.
"""

import unittest

from larzcbor import CBORError, decode, encode


class TestRFCVectors(unittest.TestCase):
    """RFC 8949 Appendix A example encodings."""

    def test_ints(self):
        cases = {0: b"\x00", 1: b"\x01", 10: b"\x0a", 23: b"\x17",
                 24: b"\x18\x18", 100: b"\x18\x64", 1000: b"\x19\x03\xe8",
                 1000000: b"\x1a\x00\x0f\x42\x40"}
        for value, expected in cases.items():
            self.assertEqual(encode(value), expected)

    def test_negatives(self):
        self.assertEqual(encode(-1), b"\x20")
        self.assertEqual(encode(-10), b"\x29")
        self.assertEqual(encode(-100), b"\x38\x63")
        self.assertEqual(encode(-1000), b"\x39\x03\xe7")

    def test_simple(self):
        self.assertEqual(encode(False), b"\xf4")
        self.assertEqual(encode(True), b"\xf5")
        self.assertEqual(encode(None), b"\xf6")

    def test_float(self):
        self.assertEqual(encode(1.5), b"\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00")

    def test_strings(self):
        self.assertEqual(encode(""), b"\x60")
        self.assertEqual(encode("a"), b"\x61\x61")
        self.assertEqual(encode("IETF"), b"\x64\x49\x45\x54\x46")

    def test_bytes(self):
        self.assertEqual(encode(b""), b"\x40")
        self.assertEqual(encode(b"\x01\x02\x03\x04"), b"\x44\x01\x02\x03\x04")

    def test_arrays(self):
        self.assertEqual(encode([]), b"\x80")
        self.assertEqual(encode([1, 2, 3]), b"\x83\x01\x02\x03")

    def test_maps(self):
        self.assertEqual(encode({}), b"\xa0")
        self.assertEqual(encode({1: 2, 3: 4}), b"\xa2\x01\x02\x03\x04")

    def test_nested_map(self):
        self.assertEqual(encode({"a": 1, "b": [2, 3]}),
                         b"\xa2\x61\x61\x01\x61\x62\x82\x02\x03")


class TestRoundTrip(unittest.TestCase):
    def _rt(self, obj):
        self.assertEqual(decode(encode(obj)), obj)

    def test_scalars(self):
        for v in (None, True, False, 0, -1, 255, 256, 65535, 65536,
                  2 ** 40, -(2 ** 40), 3.14159):
            self._rt(v)

    def test_strings_bytes(self):
        self._rt("hello world")
        self._rt("unicode: café ☕")
        self._rt(b"\x00\xff")
        self._rt("x" * 500)

    def test_containers(self):
        self._rt([1, [2, [3, [4]]]])
        self._rt({"a": 1, "b": {"c": [1, 2, 3]}, "d": None})
        self._rt(list(range(100)))


class TestCanonical(unittest.TestCase):
    def test_map_key_order(self):
        self.assertEqual(encode({"b": 2, "a": 1}), encode({"a": 1, "b": 2}))


class TestErrors(unittest.TestCase):
    def test_bad_type(self):
        with self.assertRaises(CBORError):
            encode(object())

    def test_trailing(self):
        with self.assertRaises(CBORError):
            decode(b"\x01\x02")

    def test_truncated(self):
        with self.assertRaises(CBORError):
            decode(b"\x19\x01")


if __name__ == "__main__":
    unittest.main()
