"""Multi-page manifest loading: 512-byte image (lower + page 00h + page 01h),
sidecar auto-detection, page-scoped decode/edit, layout-preserving output."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from cmis_analyzer.edit import edit_file
from cmis_analyzer.memory import ModuleImage
from cmis_analyzer.report import build_report

SAMPLE = Path(__file__).parents[1] / "bin" / "30808000001.bin"


def _make_multipage(dir_path):
    """lower + page00 (from the sample) + a synthetic page 01h."""
    sample = SAMPLE.read_bytes()
    page01 = bytearray(128)
    page01[0] = 0x00                                    # inactive FW major (128)
    page01[1] = 0x00                                    # inactive FW minor (129)
    page01[2] = 0x01                                    # HW major (130)
    page01[3] = 0x00                                    # HW minor (131)
    page01[14] = 0x30                                   # page checksum placeholder
    page01[127] = sum(page01[2:127]) & 0xFF             # checksum over 130-254
    data = sample[:128] + sample[128:] + bytes(page01)
    manifest = {"format": "cmis_pages", "pages": [
        {"page": None, "offset": 0},
        {"page": 0, "offset": 128},
        {"page": 1, "offset": 256},
    ]}
    bin_path = dir_path / "module.bin"
    bin_path.write_bytes(data)
    manifest_path = dir_path / "module.bin.manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return bin_path, manifest_path


class TestManifestLoading(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cmis_manifest_test_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_explicit_manifest(self):
        bin_path, manifest_path = _make_multipage(self.tmp)
        image = ModuleImage.load(bin_path, manifest=manifest_path)
        self.assertEqual(len(image.to_bytes()), 384)
        self.assertTrue(image.has_page((0x01, None)))
        report = build_report(image)
        names = [p["name"] for p in report["pages"]]
        self.assertEqual(names, ["lower_memory", "page_00h", "page_01h"])
        # page 01h fields decode from the right storage
        page01 = next(p for p in report["pages"] if p["name"] == "page_01h")
        hw = next(f for f in page01["fields"] if f["name"] == "HardwareRevision")
        self.assertEqual(hw["decoded"], {"major": 1, "minor": 0})
        ck = page01["checksums"][0]
        self.assertTrue(ck["valid"])

    def test_sidecar_autodetection(self):
        bin_path, _manifest_path = _make_multipage(self.tmp)
        image = ModuleImage.load(bin_path)   # no explicit manifest
        self.assertTrue(image.has_page((0x01, None)))

    def test_layout_preserved_on_save(self):
        bin_path, manifest_path = _make_multipage(self.tmp)
        image = ModuleImage.load(bin_path, manifest=manifest_path)
        out = self.tmp / "out.bin"
        image.save(out)
        self.assertEqual(out.read_bytes(), bin_path.read_bytes())

    def test_multipage_edit(self):
        bin_path, _manifest_path = _make_multipage(self.tmp)
        out = self.tmp / "edited.bin"
        image, report, target = edit_file(
            bin_path,
            sets=[{"name": "SupportedPages",
                   "value": {"page_03h": True,
                             "banks": "Bank 0 supported (8 lanes)"}},
                  {"name": "VendorSN", "value": "MP-SN-001"}],
            out=out, manifest=None)   # sidecar auto-detected
        data = out.read_bytes()
        self.assertEqual(len(data), 384)          # layout preserved
        # page 01h byte 142: Page03hSupported (bit 2) + banks code 00b
        self.assertEqual(data[256 + 14], 0x04)
        # checksum over bytes 130-254 of page 01h recomputed and stored at 255
        page01 = data[256:384]
        self.assertEqual(page01[127], sum(page01[2:127]) & 0xFF)
        # page 00h still verifies
        self.assertEqual(data[222], sum(data[128:222]) & 0xFF)
        self.assertEqual(report["validation"]["errors"], 0)

    def test_bad_manifest_rejected(self):
        bin_path, _m = _make_multipage(self.tmp)
        bad = self.tmp / "bad.json"
        bad.write_text(json.dumps({"format": "cmis_pages",
                                   "pages": [{"page": 1, "offset": 99999}]}),
                       encoding="utf-8")
        with self.assertRaises(ValueError):
            ModuleImage.load(bin_path, manifest=bad)

    def test_plain_large_file_rejected_with_hint(self):
        big = self.tmp / "big.bin"
        big.write_bytes(bytes(512))
        with self.assertRaises(ValueError) as cm:
            ModuleImage.load(big)
        self.assertIn("manifest", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
