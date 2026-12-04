"""GUI tests (tkinter). Skipped automatically when no display is available
(e.g. headless CI); on a normal Windows desktop they run for real."""

import unittest
from pathlib import Path

SAMPLE = Path(__file__).parents[1] / "bin" / "30808000001.bin"


def _tk_available():
    try:
        import tkinter
        root = tkinter.Tk()
        root.destroy()
        return True
    except Exception:
        return False


@unittest.skipUnless(_tk_available(), "tkinter display unavailable")
class TestGui(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tkinter as tk
        from cmis_analyzer.gui import CmisAnalyzerApp

        cls.root = tk.Tk()
        cls.root.withdraw()          # 不显示窗口
        cls.app = CmisAnalyzerApp(cls.root)
        if cls.app.image is None:    # 自动加载样例失败时显式加载
            cls.app.load(SAMPLE)
        cls.root.update_idletasks()

    @classmethod
    def tearDownClass(cls):
        cls.root.destroy()

    def test_sample_loaded_into_tree(self):
        self.assertIsNotNone(self.app.image)
        # lower_memory + page_00h 两个页节点
        self.assertEqual(len(self.app.tree.get_children()), 2)
        page00 = self.app.tree.get_children()[1]
        fields = self.app.tree.get_children(page00)
        self.assertGreater(len(fields), 20)

    def test_detail_populates_on_select(self):
        self.app.tree.selection_set("0:0")   # Identifier
        self.app._on_select()
        children = self.app.detail_box.winfo_children()
        self.assertGreater(len(children), 5)

    def test_findings_panel_filled(self):
        # 样例有 OUI 全零警告
        self.assertGreater(len(self.app.find_tree.get_children()), 0)

    def test_apply_edit_updates_and_recomputes_checksum(self):
        from cmis_analyzer.registry import PAGE_REGISTRY

        key = (0x00, None)
        pdef = PAGE_REGISTRY[key]
        fdef = next(f for f in pdef.fields if f.name == "VendorSN")
        ok = self.app.apply_edit(key, fdef, "UI-TEST-SN")
        self.assertTrue(ok)
        self.assertTrue(self.app.dirty)
        data = self.app.image.to_bytes()
        self.assertEqual(data[166:182], b"UI-TEST-SN".ljust(16, b" "))
        # 校验和已被流水线重算
        self.assertEqual(data[222], sum(data[128:222]) & 0xFF)

    def test_apply_raw_edit(self):
        from cmis_analyzer.registry import PAGE_REGISTRY

        key = (0x00, None)
        pdef = PAGE_REGISTRY[key]
        fdef = next(f for f in pdef.fields if f.name == "VendorRev")
        ok = self.app.apply_raw(fdef.offset, fdef.size, b"09", key)
        self.assertTrue(ok)
        self.assertEqual(self.app.image.get(164, 2), b"09")
        data = self.app.image.to_bytes()
        self.assertEqual(data[222], sum(data[128:222]) & 0xFF)

    def test_invalid_edit_shows_no_state_change(self):
        from cmis_analyzer.registry import PAGE_REGISTRY

        key = (0x00, None)
        pdef = PAGE_REGISTRY[key]
        fdef = next(f for f in pdef.fields if f.name == "VendorPN")
        before = self.app.image.get(148, 16)
        # 17 字符超长 → 编码失败; messagebox 会阻塞, 所以直接调底层并检查异常路径
        from cmis_analyzer.edit import EditError, edit_field
        with self.assertRaises(EditError):
            edit_field(self.app.image, pdef, fdef, "X" * 17)
        self.assertEqual(self.app.image.get(148, 16), before)


if __name__ == "__main__":
    unittest.main()
