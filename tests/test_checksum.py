"""Checksum rules: fixed vectors, page 01h special case, tamper detection."""

import unittest
from pathlib import Path

from cmis_analyzer.memory import ModuleImage
from cmis_analyzer.report import build_report, decode_image
from cmis_analyzer.validate import run_all, summarize

SAMPLE = Path(__file__).parents[1] / "bin" / "30808000001.bin"


def _find(findings, check, severity):
    return [f for f in findings if f.check == check and f.severity == severity]


class TestChecksum(unittest.TestCase):
    def test_sample_checksum_fixed_vector(self):
        data = SAMPLE.read_bytes()
        self.assertEqual(len(data), 256)
        self.assertEqual(data[222], 0x92)
        self.assertEqual(sum(data[128:222]) & 0xFF, 0x92)

    def test_sample_valid(self):
        image = ModuleImage.load(SAMPLE)
        findings = run_all(image, decode_image(image))
        self.assertEqual(_find(findings, "checksum", "error"), [])

    def test_tamper_detected(self):
        data = bytearray(SAMPLE.read_bytes())
        data[148] = 0x58   # corrupt first byte of VendorPN without fixing checksum
        tampered = ModuleImage(lower=bytes(data[:128]),
                               pages={(0x00, None): bytes(data[128:])})
        findings = run_all(tampered, decode_image(tampered))
        errors = _find(findings, "checksum", "error")
        self.assertEqual(len(errors), 1)
        self.assertIn("MISMATCH", errors[0].message)

    def test_identifier_copy_mismatch_detected(self):
        data = bytearray(SAMPLE.read_bytes())
        data[128] = 0x1F   # break the byte0 == byte128 rule
        bad = ModuleImage(lower=bytes(data[:128]),
                          pages={(0x00, None): bytes(data[128:])})
        findings = run_all(bad, decode_image(bad))
        errors = _find(findings, "identifier_copy", "error")
        self.assertEqual(len(errors), 1)

    def test_page01_checksum_rule(self):
        """Page 01h checksum covers bytes 130-254 (excludes inactive FW 128-129)."""
        page01 = bytearray(128)
        page01[2] = 0x03   # HW major @ absolute 130
        page01[3] = 0x01   # HW minor @ 131
        page01[127] = sum(page01[2:127]) & 0xFF   # stored @ 255 over 130-254
        image = ModuleImage(lower=SAMPLE.read_bytes()[:128],
                            pages={(0x00, None): SAMPLE.read_bytes()[128:],
                                  (0x01, None): bytes(page01)})
        report = build_report(image)
        page = next(p for p in report["pages"] if p["name"] == "page_01h")
        self.assertEqual(len(page["checksums"]), 1)
        ck = page["checksums"][0]
        self.assertEqual(ck["covered"], [130, 254])
        self.assertTrue(ck["valid"])

        # tamper a byte covered by the page 01h checksum -> mismatch
        page01_bad = bytearray(page01)
        page01_bad[2] ^= 0xFF
        image_bad = ModuleImage(lower=image.lower,
                                pages={(0x00, None): image.pages[(0x00, None)],
                                       (0x01, None): bytes(page01_bad)})
        findings = run_all(image_bad, decode_image(image_bad))
        errors = _find(findings, "checksum", "error")
        self.assertEqual(len(errors), 1)
        self.assertIn("page_01h", errors[0].where)

        # changing inactive FW bytes 128-129 must NOT trip the checksum rule
        page01_fw = bytearray(page01)
        page01_fw[0] ^= 0xFF   # absolute byte 128, excluded from checksum
        image_fw = ModuleImage(lower=image.lower,
                               pages={(0x00, None): image.pages[(0x00, None)],
                                      (0x01, None): bytes(page01_fw)})
        findings = run_all(image_fw, decode_image(image_fw))
        self.assertEqual(_find(findings, "checksum", "error"), [])

    def test_verify_exit_codes(self):
        from cmis_analyzer.cli import main

        self.assertEqual(main(["verify", str(SAMPLE)]), 1)   # warnings only
        data = bytearray(SAMPLE.read_bytes())
        data[129] ^= 0xFF
        bad = Path(str(SAMPLE) + ".bad.tmp")
        bad.write_bytes(bytes(data))
        try:
            self.assertEqual(main(["verify", str(bad)]), 2)
        finally:
            bad.unlink()


if __name__ == "__main__":
    unittest.main()
