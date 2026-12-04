"""Codec unit tests: ASCII padding, enum round-trips, scaled units,
cable length multipliers, date code, CMIS revision nibbles."""

import unittest

from cmis_analyzer.codec import (CodecError, DecodeContext, codec_for,
                                 encode_value)
from cmis_analyzer.memory import ModuleImage
from cmis_analyzer.model import FieldDef


def _ctx(image=None):
    lower = bytes(128) if image is None else image.lower
    return DecodeContext(image or ModuleImage(lower=lower), None)


def _decode(codec_spec, raw, image=None):
    return codec_for(codec_spec).decode(raw, _ctx(image))


def _encode(codec_spec, value, size=1, image=None):
    fdef = FieldDef("T", 0, size, codec_spec)
    img = image or ModuleImage(lower=bytes(128))
    return encode_value(img, fdef, value)


class TestAsciiCodec(unittest.TestCase):
    def test_pad_strip(self):
        codec = codec_for("ascii")
        self.assertEqual(codec.decode(b"AB             ", _ctx())[0], "AB")
        self.assertEqual(codec.decode(b"AB\x00\x00", _ctx())[0], "AB")
        self.assertEqual(codec.encode("AB", 16, _ctx()), b"AB" + b" " * 14)

    def test_overlong_rejected(self):
        with self.assertRaises(CodecError):
            _encode("ascii", "X" * 17, 16)

    def test_all_zero_flagged(self):
        value, display, issues = _decode("ascii", b"\x00" * 16)
        self.assertEqual(value, "")
        self.assertTrue(any("all zero" in i for i in issues))

    def test_non_printable_flagged(self):
        value, _, issues = _decode("ascii", b"AB\x01C")
        self.assertTrue(any("non-printable" in i for i in issues))


class TestEnumCodec(unittest.TestCase):
    def test_identifier_lookup(self):
        value, display, issues = _decode("enum:sff8024.t4_1", b"\x1E")
        self.assertEqual(value, 0x1E)
        self.assertIn("CMIS", display)
        self.assertEqual(issues, [])

    def test_unassigned_flagged(self):
        value, display, issues = _decode("enum:sff8024.t4_1", b"\x26")
        self.assertEqual(value, 0x26)
        self.assertTrue(issues)   # reserved 26h-7Fh

    def test_vendor_range(self):
        value, display, issues = _decode("enum:sff8024.t4_1", b"\x90")
        self.assertIn("Vendor specific", display)

    def test_encode_by_code_and_name(self):
        self.assertEqual(_encode("enum:sff8024.t4_3", 0x23), b"\x23")
        self.assertEqual(_encode("enum:sff8024.t4_3", "0x23"), b"\x23")
        self.assertEqual(_encode("enum:sff8024.t4_3",
                                 "No separable connector"), b"\x23")

    def test_host_id_names(self):
        for code, name in ((0x32, "IB NDR"), (0x4F, "400GAUI-4-S"),
                           (0x31, "IB HDR"), (0x0F, "200GAUI-4")):
            _, display, _ = _decode("enum:sff8024.t4_5", bytes([code]))
            self.assertIn(name, display)


class TestScaledCodecs(unittest.TestCase):
    def test_temperature(self):
        value, display, _ = _decode("temp16be", b"\x15\x92")
        self.assertAlmostEqual(value, 21.5703125)
        self.assertEqual(_encode("temp16be", 21.5703125, 2), b"\x15\x92")

    def test_temperature_negative(self):
        value, _, _ = _decode("temp16be", b"\xFF\x00")
        self.assertAlmostEqual(value, -1.0)

    def test_unrepresentable_temperature_rejected(self):
        with self.assertRaises(CodecError):
            _encode("temp16be", 21.505, 2)  # not a multiple of 1/256

    def test_vcc(self):
        value, _, _ = _decode("vcc16be", b"\x79\x5F")
        self.assertAlmostEqual(value, 3.1071)
        self.assertEqual(_encode("vcc16be", 3.1071, 2), b"\x79\x5F")

    def test_power(self):
        self.assertEqual(_encode("power8", 8.0), b"\x20")
        value, _, _ = _decode("power8", b"\x20")
        self.assertEqual(value, 8.0)


class TestCableLength(unittest.TestCase):
    def test_multipliers(self):
        decode_cases = {0x45: 5.0, 0x46: 6.0, 0x85: 50.0, 0xC5: 500.0, 0x09: 0.9}
        for raw, expected in decode_cases.items():
            value, display, _ = _decode("cable_length", bytes([raw]))
            self.assertAlmostEqual(value, expected, msg=f"raw {raw:02X}h")

        # canonical re-encodings: whole meters with x1 when the base fits,
        # then the next larger multiplier (matching the sample's 0x45 for 5 m)
        canonical = {5.0: 0x45, 6.0: 0x46, 500.0: 0xB2, 0.9: 0x09}
        for value, raw in canonical.items():
            self.assertEqual(_encode("cable_length", value), bytes([raw]))

        # ambiguous magnitudes (e.g. 50 m = 50x1 or 5x10) must at least encode
        # to a byte that decodes back to the same length
        for value in (50.0, 0.7):
            encoded = _encode("cable_length", value)[0]
            decoded, _, _ = _decode("cable_length", bytes([encoded]))
            self.assertAlmostEqual(decoded, value)

    def test_over_6300_marker(self):
        value, display, _ = _decode("cable_length", b"\xFF")
        self.assertIsNone(value)
        self.assertIn("6300", display)
        self.assertEqual(_encode("cable_length", ">6300"), b"\xFF")

    def test_unrepresentable_rejected(self):
        with self.assertRaises(CodecError):
            _encode("cable_length", 3.55)  # not a multiple of 0.1 m


class TestCmisRev(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(_decode("cmis_rev", b"\x52")[0], "5.2")
        self.assertEqual(_decode("cmis_rev", b"\x01")[0], "0.1")
        self.assertEqual(_decode("cmis_rev", b"\x21")[0], "2.1")

    def test_encode(self):
        self.assertEqual(_encode("cmis_rev", "5.2"), b"\x52")
        self.assertEqual(_encode("cmis_rev", "5.0"), b"\x50")


class TestDateCode(unittest.TestCase):
    def test_decode(self):
        value, display, issues = _decode("datecode", b"251020  ")
        self.assertEqual(value["year"], 2025)
        self.assertEqual(value["month"], 10)
        self.assertEqual(value["day"], 20)
        self.assertEqual(issues, [])

    def test_lot_code(self):
        value, _, _ = _decode("datecode", b"251020AB")
        self.assertEqual(value["lot"], "AB")

    def test_bad_month_flagged(self):
        _, _, issues = _decode("datecode", b"251320  ")
        self.assertTrue(issues)

    def test_ddmmyy_suspect_flagged(self):
        # day slot (chars 5-6) > 31 -> looks like an SFF-8472 DDMMYY code
        _, _, issues = _decode("datecode", b"201032  ")
        self.assertTrue(any("DDMMYY" in i for i in issues))

    def test_encode_round_trip(self):
        self.assertEqual(_encode("datecode", "251020", 8), b"251020  ")
        self.assertEqual(_encode("datecode", {"year": 2025, "month": 10,
                                              "day": 20, "lot": "AB"}, 8),
                         b"251020AB")


class TestBitmap(unittest.TestCase):
    def test_decode_encode(self):
        value, display, _ = _decode("bitmap", b"\x40")
        self.assertTrue(value["bit6"])
        self.assertEqual(_encode("bitmap", value), b"\x40")
        self.assertEqual(_encode("bitmap", 0x40), b"\x40")


class TestHexBytes(unittest.TestCase):
    def test_round_trip(self):
        self.assertEqual(_decode("hexbytes", b"\x01\x02")[0], "0102")
        self.assertEqual(_encode("hexbytes", "0102", 2), b"\x01\x02")
        with self.assertRaises(CodecError):
            _encode("hexbytes", "01", 2)   # wrong length
        with self.assertRaises(CodecError):
            _encode("hexbytes", "ZZ", 2)   # not hex


class TestFwVersion(unittest.TestCase):
    def test_decode_display_hex_minor(self):
        value, display, _ = _decode("fw_version", b"\x04\x85")
        self.assertEqual(value, {"major": 4, "minor": 133})
        self.assertEqual(display, "V4.85")

    def test_encode_from_display_form(self):
        self.assertEqual(_encode("fw_version", "4.85", 2), b"\x04\x85")

    def test_special_values(self):
        _, display, _ = _decode("fw_version", b"\x00\x00")
        self.assertIn("no firmware", display)
        _, display, _ = _decode("fw_version", b"\xFF\xFF")
        self.assertIn("no valid", display)


if __name__ == "__main__":
    unittest.main()
