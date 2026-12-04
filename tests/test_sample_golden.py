"""Golden test: the sample write-code file must decode to the values verified
by hand against OIF-CMIS-05.3 and SFF-8024 Rev 4.13."""

import unittest
from pathlib import Path

from cmis_analyzer.memory import ModuleImage
from cmis_analyzer.report import build_report

SAMPLE = Path(__file__).parents[1] / "bin" / "30808000001.bin"


def _field(report, name):
    for page in report["pages"]:
        for f in page["fields"]:
            if f["name"] == name:
                return f
    raise AssertionError(f"field {name} missing from report")


class TestSampleGolden(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = ModuleImage.load(SAMPLE)
        cls.report = build_report(cls.image, path=SAMPLE)

    def test_file_layout(self):
        self.assertEqual(len(self.image.to_bytes()), 256)
        self.assertTrue(self.image.has_page((0x00, None)))

    def test_identifier(self):
        f = _field(self.report, "Identifier")
        self.assertEqual(f["decoded"], 0x1E)
        self.assertIn("QSFP+ or later with Common Management Interface",
                      f["display"])
        copy = _field(self.report, "IdentifierCopy")
        self.assertEqual(copy["decoded"], 0x1E)

    def test_cmis_revision(self):
        f = _field(self.report, "CmisRevision")
        self.assertEqual(f["decoded"], "5.2")

    def test_monitors(self):
        self.assertAlmostEqual(_field(self.report, "Temperature")["decoded"],
                               21.5703125)
        self.assertAlmostEqual(_field(self.report, "Vcc")["decoded"],
                               3.1071)

    def test_media_type(self):
        f = _field(self.report, "MediaType")
        self.assertEqual(f["decoded"], 0x04)
        self.assertEqual(f["display"], "Active Cables")

    def test_application_descriptors(self):
        apps = _field(self.report, "AppDescriptors")["decoded"]
        self.assertEqual(len(apps), 8)
        self.assertEqual([a["host_electrical_id"] for a in apps],
                         [0x32, 0x32, 0x50, 0x4F, 0x4E, 0x4D, 0x31, 0x0F])
        self.assertEqual([a["media_interface_id"] for a in apps], [0x03] * 8)
        first = apps[0]
        self.assertEqual(first["host_lane_count"], 4)
        self.assertEqual(first["media_lane_count"], 4)
        self.assertEqual(first["host_lane_assignment_options"], 0x01)
        self.assertIn("IB NDR", first["host_id_name"])
        self.assertIn("2.6e-4", first["media_id_name"])

    def test_vendor_block(self):
        self.assertEqual(_field(self.report, "VendorName")["decoded"], "JTPTICS")
        self.assertEqual(_field(self.report, "VendorPN")["decoded"],
                         "JTQ112-400GAOC5")
        self.assertEqual(_field(self.report, "VendorRev")["decoded"], "01")
        self.assertEqual(_field(self.report, "VendorSN")["decoded"],
                         "JTA202510004")

    def test_date_code(self):
        dc = _field(self.report, "DateCode")["decoded"]
        self.assertEqual((dc["year"], dc["month"], dc["day"]), (2025, 10, 20))
        self.assertEqual(dc["lot"], "")

    def test_power(self):
        self.assertEqual(_field(self.report, "ModulePowerClass")["decoded"], 8)
        self.assertEqual(_field(self.report, "MaxPower")["decoded"], 8.0)

    def test_cable_length(self):
        self.assertEqual(_field(self.report, "CableAssemblyLinkLength")["decoded"],
                         5.0)

    def test_connector(self):
        f = _field(self.report, "ConnectorType")
        self.assertEqual(f["decoded"], 0x23)
        self.assertEqual(f["display"], "No separable connector")

    def test_page00_checksum(self):
        ck = self.report["pages"][1]["checksums"][0]
        self.assertTrue(ck["valid"])
        self.assertEqual(ck["raw"], "92")
        self.assertEqual(ck["computed"], "92")
        self.assertEqual(ck["covered"], [128, 221])

    def test_validation_summary(self):
        v = self.report["validation"]
        self.assertEqual(v["errors"], 0)
        self.assertGreaterEqual(v["warnings"], 1)   # zero OUI
        warnings = [f for f in v["findings"] if f["severity"] == "warning"]
        self.assertTrue(any(f["check"] == "oui_nonzero" for f in warnings))

    def test_module_summary_block(self):
        m = self.report["module"]
        self.assertEqual(m["cmis_revision"], "5.2")
        self.assertEqual(m["memory_model"], "paged")
        self.assertEqual(m["vendor"]["part_number"], "JTQ112-400GAOC5")
        self.assertEqual(m["vendor"]["serial_number"], "JTA202510004")


if __name__ == "__main__":
    unittest.main()
