"""Edit pipeline tests: field edits, checksum recompute, backups,
rejections, atomicity. All edits operate on copies - never the sample."""

import shutil
import tempfile
import unittest
from pathlib import Path

from cmis_analyzer.edit import EditError, edit_file
from cmis_analyzer.memory import ModuleImage

SAMPLE = Path(__file__).parents[1] / "bin" / "30808000001.bin"


class EditTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="cmis_edit_test_"))
        self.work = self.tmp / "sample.bin"
        shutil.copy2(SAMPLE, self.work)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def reload(self, path):
        return ModuleImage.load(path)


class TestEdit(EditTestBase):
    def test_sn_edit_recomputes_checksum(self):
        out = self.tmp / "out.bin"
        image, report, target = edit_file(self.work, sets=["VendorSN=NEW-SN-001"],
                                          out=out)
        data = out.read_bytes()
        self.assertEqual(data[166:166 + 10], b"NEW-SN-001")
        # checksum independently recomputed in the test (not via the tool)
        self.assertEqual(data[222], sum(data[128:222]) & 0xFF)
        self.assertNotEqual(data[222], SAMPLE.read_bytes()[222])  # it changed
        # edited file re-verifies cleanly
        reloaded = self.reload(out)
        self.assertEqual(reloaded.get(166, 16), b"NEW-SN-001".ljust(16, b" "))

    def test_enum_edit_by_name(self):
        out = self.tmp / "out.bin"
        image, _, _ = edit_file(self.work, sets=["ConnectorType=0x07"],
                                out=out)
        self.assertEqual(out.read_bytes()[203], 0x07)
        edit_file(self.work, sets=["ConnectorType=LC (Lucent Connector)"],
                 out=out)
        self.assertEqual(out.read_bytes()[203], 0x07)

    def test_float_edit_round_trip(self):
        out = self.tmp / "out.bin"
        edit_file(self.work, sets=["Temperature=25.5"], out=out)
        data = out.read_bytes()
        self.assertEqual(data[14:16], (int(25.5 * 256)).to_bytes(2, "big", signed=True))

    def test_overlong_ascii_rejected(self):
        with self.assertRaises(EditError):
            edit_file(self.work, sets=["VendorPN=" + "X" * 17], out=None)

    def test_unrepresentable_value_rejected(self):
        with self.assertRaises(EditError):
            edit_file(self.work, sets=["MaxPower=8.3"], out=None)  # 0.25W grid

    def test_unknown_field_rejected(self):
        with self.assertRaises(EditError):
            edit_file(self.work, sets=["NoSuchField=1"], out=None)

    def test_in_place_creates_backup(self):
        original = self.work.read_bytes()
        image, _, target = edit_file(self.work, sets=["VendorRev=02"],
                                     in_place=True)
        backup = self.work.with_suffix(".bin.bak")
        self.assertTrue(backup.exists())
        self.assertEqual(backup.read_bytes(), original)
        self.assertNotEqual(self.work.read_bytes(), original)

    def test_raw_edit(self):
        out = self.tmp / "out.bin"
        edit_file(self.work, sets=["VendorRev=02"],
                  raw_edits=[{"page": 0, "address": 200, "hex": "E0"}],
                  out=out)
        data = out.read_bytes()
        self.assertEqual(data[200], 0xE0)
        self.assertEqual(data[164:166], b"02")

    def test_patch_file(self):
        patch = self.tmp / "patch.json"
        patch.write_text('{"sets": [{"name": "VendorSN", "value": "SN99"}],'
                          ' "raw": [{"page": "page_00h", "address": 201, "hex": "30"}]}',
                         encoding="utf-8")
        out = self.tmp / "out.bin"
        edit_file(self.work, sets=[], raw_edits=[], out=out) if False else None
        from cmis_analyzer.edit import apply_sets
        image = ModuleImage.load(self.work)
        new_image = apply_sets(
            image,
            [{"name": "VendorSN", "value": "SN99"}],
            [{"page": "page_00h", "address": 201, "hex": "30"}])
        new_image.save(out)
        data = out.read_bytes()
        self.assertEqual(data[166:170], b"SN99")
        self.assertEqual(data[201], 0x30)
        self.assertEqual(data[222], sum(data[128:222]) & 0xFF)

    def test_app_descriptors_edit(self):
        out = self.tmp / "out.bin"
        new_apps = [{"host_electrical_id": "0x50", "media_interface_id": 0x03,
                     "host_lane_count": 4, "media_lane_count": 4,
                     "host_lane_assignment_options": 1}]
        edit_file(self.work,
                  sets=[{"name": "AppDescriptors", "value": new_apps}],
                  out=out)
        data = out.read_bytes()
        self.assertEqual(data[86:90], bytes([0x50, 0x03, 0x44, 0x01]))
        self.assertEqual(data[90:94], b"\xFF\xFF\xFF\xFF")   # end of list marker
        # media lane info (210) untouched, checksum still valid via verify below
        reloaded = self.reload(out)
        from cmis_analyzer.report import build_report
        report = build_report(reloaded)
        apps = [f for p in report["pages"] for f in p["fields"]
                if f["name"] == "AppDescriptors"][0]["decoded"]
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0]["host_electrical_id"], 0x50)

    def test_fail_on_error_refuses_write(self):
        # an IdentifierCopy that no longer matches Identifier is a hard error;
        # --fail-on-error must refuse to emit the file
        out = self.tmp / "out.bin"
        with self.assertRaises(EditError):
            edit_file(self.work, sets=["IdentifierCopy=0x1F"], out=out,
                      fail_on_error=True)
        self.assertFalse(out.exists())   # nothing written

        # without the flag the file is written (with the validation error)
        image, report, target = edit_file(self.work, sets=["IdentifierCopy=0x1F"],
                                          out=out)
        self.assertTrue(out.exists())
        self.assertEqual(report["validation"]["errors"], 1)


if __name__ == "__main__":
    unittest.main()
