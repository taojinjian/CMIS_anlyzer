"""Tkinter 图形界面 - CMIS 写码文件解析工具.

启动方式:
    python -m cmis_analyzer gui [file.bin]
    或双击项目根目录的 cmis_analyzer_gui.pyw（无控制台窗口）

布局: 工具栏 + 左侧字段树(按页分组) + 右侧字段详情/编辑 + 底部
(校验结果 / Hex 视图) + 状态栏。所有编辑走与 CLI 相同的编码管线
(枚举名称或码值、比例数值往返校验), 保存时自动重算页校验和并备份原文件。
"""

import json
import shutil
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .codec import CodecError, ENUM_TABLES
from .edit import EditError, edit_field, recompute_checksums
from .memory import ModuleImage
from .registry import PAGE_REGISTRY
from .report import build_report

APP_TITLE = "CMIS 写码文件解析工具"
MONO_FONT = ("Consolas", 10)

# 这些 codec 的值是 dict/list，用 JSON 文本编辑
_JSON_EDIT_CODECS = {
    "appdescriptors", "mgmt_characteristics", "module_state_byte",
    "supported_pages", "durations_advert", "bitmap", "media_lane_unsupported",
}
# encode() 明确不支持的复合字段 → 引导到原始字节编辑
_RAW_ONLY_CODECS = {"link_lengths"}

_SEV_LABEL = {"error": "错误", "warning": "警告", "info": "提示"}
_SEV_ORDER = {"error": 0, "warning": 1, "info": 2}


# =====================================================================
# 编辑对话框
# =====================================================================

class _Dialog(tk.Toplevel):
    """模态对话框基类: collect() 返回写入 self.value 的结果值。"""

    def __init__(self, parent, title):
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.value = None
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        self.body = body
        btns = ttk.Frame(body)
        btns.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Button(btns, text="确定", command=self._ok).pack(side="right", padx=3)
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right")
        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _ok(self):
        try:
            self.value = self.collect()
        except Exception as exc:
            messagebox.showerror("无效的值", str(exc), parent=self)
            return
        self.destroy()

    def collect(self):
        raise NotImplementedError


class _EntryDialog(_Dialog):
    """单行文本输入(按 codec 语义解析)。"""

    def __init__(self, parent, title, label, initial, hint=""):
        super().__init__(parent, title)
        ttk.Label(self.body, text=label).pack(anchor="w")
        self.var = tk.StringVar(value=initial)
        entry = ttk.Entry(self.body, textvariable=self.var, width=56,
                         font=MONO_FONT)
        entry.pack(fill="x", pady=(2, 2))
        entry.focus_set()
        entry.select_range(0, "end")
        if hint:
            ttk.Label(self.body, text=hint, foreground="#666",
                      wraplength=420, justify="left").pack(anchor="w", pady=(2, 0))

    def collect(self):
        text = self.var.get().strip()
        if not text:
            raise ValueError("值不能为空")
        return text


class _EnumDialog(_Dialog):
    """枚举编辑: 下拉列出全部已定义码, 也可手输名称或 0x 码值。"""

    def __init__(self, parent, title, label, table, current_code):
        super().__init__(parent, title)
        ttk.Label(self.body, text=label).pack(anchor="w")
        entries = [f"0x{code:02X}  {desc}"
                   for code, desc in sorted(table.values.items())]
        self.combo = ttk.Combobox(self.body, values=entries, width=64)
        desc, status = table.lookup(current_code)
        if status == "assigned":
            self.combo.set(f"0x{current_code:02X}  {desc}")
        else:
            self.combo.set(f"0x{current_code:02X}")
        self.combo.pack(fill="x", pady=(2, 2))
        self.combo.focus_set()
        ttk.Label(self.body,
                  text=f"{table.name} ({table.spec})；可直接输入名称或 0x 码值",
                  foreground="#666").pack(anchor="w")

    def collect(self):
        text = self.combo.get().strip()
        if not text:
            raise ValueError("请选择或输入一个码值")
        first = text.split(None, 1)[0]
        # 下拉条目形如 "0x23  No separable connector" - 取首 token;
        # 手输的完整名称则整串交给 codec 按名称匹配。
        return first if first.lower().startswith("0x") else text


class _JsonDialog(_Dialog):
    """dict/list 值的 JSON 编辑器(应用描述符、复合位段等)。"""

    def __init__(self, parent, title, label, current, hint=""):
        super().__init__(parent, title)
        ttk.Label(self.body, text=label).pack(anchor="w")
        wrapper = ttk.Frame(self.body)
        wrapper.pack(fill="both", expand=True, pady=(2, 2))
        self.text = tk.Text(wrapper, width=62, height=16, font=MONO_FONT,
                            wrap="none", relief="solid", borderwidth=1)
        ysb = ttk.Scrollbar(wrapper, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=ysb.set)
        self.text.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")
        self.text.insert("1.0", json.dumps(current, ensure_ascii=False, indent=2))
        self.text.focus_set()
        if hint:
            ttk.Label(self.body, text=hint, foreground="#666",
                      wraplength=430, justify="left").pack(anchor="w")

    def collect(self):
        return json.loads(self.text.get("1.0", "end-1c") or "null")


class _RawHexDialog(_EntryDialog):
    """按原始十六进制字节编辑一个字段(绕过语义编码的兜底通道)。"""

    def __init__(self, parent, title, fdef, raw_hex):
        super().__init__(
            parent, title, f"原始字节 ({fdef.size} 字节, 地址 {fdef.offset} / 0x{fdef.offset:02X})",
            raw_hex,
            hint="十六进制, 空格可选; 保存时页校验和会自动重算")

    def collect(self):
        text = self.var.get().strip().replace(" ", "")
        data = bytes.fromhex(text)   # ValueError → 弹窗
        return data.hex().upper()    # 归一化, 校验在 app.apply_raw


# =====================================================================
# 主应用
# =====================================================================

class CmisAnalyzerApp:
    def __init__(self, root, initial_path=None):
        self.root = root
        self.image = None
        self.report = None
        self.path = None
        self.dirty = False
        self._page_infos = []          # [(page_key, pdef, page_report_dict)]
        self._setup_style()
        self._build_menu()
        self._build_toolbar()
        self._build_main()
        self._build_statusbar()
        root.title(APP_TITLE)
        root.geometry("1180x740")
        root.minsize(960, 620)
        root.protocol("WM_DELETE_WINDOW", self._on_close)

        if initial_path is not None:
            self.load(initial_path)
        else:
            self._autodetect_sample()

    # -------------------------------------------------- 样式
    def _setup_style(self):
        style = ttk.Style(self.root)
        for theme in ("vista", "winnative", "clam"):
            try:
                style.theme_use(theme)
                break
            except tk.TclError:
                continue
        style.configure(".", font=("Segoe UI", 9))
        style.configure("Treeview", rowheight=24)
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TStatusBar.TLabel", foreground="#444")

    # -------------------------------------------------- 菜单 / 工具栏
    def _build_menu(self):
        menubar = tk.Menu(self.root)
        m_file = tk.Menu(menubar, tearoff=0)
        m_file.add_command(label="打开...", accelerator="Ctrl+O",
                           command=self.open_file)
        m_file.add_command(label="保存", accelerator="Ctrl+S", command=self.save)
        m_file.add_command(label="另存为...", command=self.save_as)
        m_file.add_separator()
        m_file.add_command(label="退出", command=self._on_close)
        menubar.add_cascade(label="文件", menu=m_file)
        m_edit = tk.Menu(menubar, tearoff=0)
        m_edit.add_command(label="编辑选中字段", accelerator="Enter",
                           command=self.edit_selected)
        m_edit.add_command(label="按原始字节编辑", command=self.edit_raw_selected)
        menubar.add_cascade(label="编辑", menu=m_edit)
        m_help = tk.Menu(menubar, tearoff=0)
        m_help.add_command(label="关于", command=self._about)
        menubar.add_cascade(label="帮助", menu=m_help)
        self.root.config(menu=menubar)
        self.root.bind("<Control-o>", lambda _e: self.open_file())
        self.root.bind("<Control-s>", lambda _e: self.save())

    def _build_toolbar(self):
        bar = ttk.Frame(self.root, padding=(8, 6, 8, 2))
        bar.pack(fill="x")
        self.btn_open = ttk.Button(bar, text="打开", command=self.open_file)
        self.btn_open.pack(side="left")
        self.btn_save = ttk.Button(bar, text="保存", command=self.save)
        self.btn_save.pack(side="left", padx=(6, 0))
        self.btn_saveas = ttk.Button(bar, text="另存为", command=self.save_as)
        self.btn_saveas.pack(side="left")
        self.btn_edit = ttk.Button(bar, text="编辑字段", command=self.edit_selected)
        self.btn_edit.pack(side="left", padx=(6, 0))
        self.btn_raw = ttk.Button(bar, text="原始字节", command=self.edit_raw_selected)
        self.btn_raw.pack(side="left")
        self.btn_verify = ttk.Button(bar, text="重新校验", command=self.reverify)
        self.btn_verify.pack(side="left", padx=(6, 0))
        self.lbl_path = ttk.Label(bar, text="未打开文件", anchor="e",
                                  foreground="#666")
        self.lbl_path.pack(side="right", padx=(10, 0))

    # -------------------------------------------------- 主区域
    def _build_main(self):
        outer = ttk.PanedWindow(self.root, orient="vertical")

        main = ttk.PanedWindow(outer, orient="horizontal")

        # 左: 字段树
        left = ttk.Frame(main)
        columns = ("addr", "value", "unit", "flag")
        self.tree = ttk.Treeview(left, columns=columns,
                                 show="tree headings", selectmode="browse")
        self.tree.heading("#0", text="页 / 字段")
        self.tree.heading("addr", text="地址")
        self.tree.heading("value", text="值")
        self.tree.heading("unit", text="单位")
        self.tree.heading("flag", text="状态")
        self.tree.column("#0", width=230, minwidth=160, stretch=True)
        self.tree.column("addr", width=60, minwidth=50, stretch=False, anchor="e")
        self.tree.column("value", width=330, minwidth=180, stretch=True)
        self.tree.column("unit", width=55, minwidth=45, stretch=False)
        self.tree.column("flag", width=150, minwidth=90, stretch=False)
        ysb = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ysb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        ysb.pack(side="right", fill="y")
        self.tree.tag_configure("error", background="#FDE8E8")
        self.tree.tag_configure("warn", background="#FFF4E0")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self.edit_selected())
        self.tree.bind("<Return>", lambda _e: self.edit_selected())
        main.add(left, weight=3)

        # 右: 字段详情
        right = ttk.Frame(main, padding=(10, 8))
        self.detail_title = ttk.Label(right, text="字段详情",
                                      font=("Segoe UI", 10, "bold"))
        self.detail_title.pack(anchor="w", pady=(0, 4))
        self.detail_box = ttk.Frame(right)
        self.detail_box.pack(fill="both", expand=True, anchor="nw")
        main.add(right, weight=2)

        outer.add(main, weight=3)

        # 底部: 校验结果 / Hex
        self.nb = ttk.Notebook(outer)
        f_findings = ttk.Frame(self.nb, padding=4)
        self.nb.add(f_findings, text="校验结果")
        self.find_tree = ttk.Treeview(
            f_findings, columns=("sev", "check", "where", "msg"), show="headings")
        self.find_tree.heading("sev", text="级别")
        self.find_tree.heading("check", text="检查项")
        self.find_tree.heading("where", text="位置")
        self.find_tree.heading("msg", text="说明")
        self.find_tree.column("sev", width=55, stretch=False)
        self.find_tree.column("check", width=140, stretch=False)
        self.find_tree.column("where", width=170, stretch=False)
        self.find_tree.column("msg", width=520, stretch=True)
        fsb = ttk.Scrollbar(f_findings, orient="vertical",
                            command=self.find_tree.yview)
        self.find_tree.configure(yscrollcommand=fsb.set)
        self.find_tree.pack(side="left", fill="both", expand=True)
        fsb.pack(side="right", fill="y")
        self.find_tree.tag_configure("error", background="#FDE8E8")
        self.find_tree.tag_configure("warning", background="#FFF4E0")

        f_hex = ttk.Frame(self.nb, padding=4)
        self.nb.add(f_hex, text="Hex 视图")
        self.hex_text = tk.Text(f_hex, font=MONO_FONT, wrap="none",
                                state="disabled", relief="solid", borderwidth=1)
        hsb_y = ttk.Scrollbar(f_hex, orient="vertical", command=self.hex_text.yview)
        hsb_x = ttk.Scrollbar(f_hex, orient="horizontal", command=self.hex_text.xview)
        self.hex_text.configure(yscrollcommand=hsb_y.set, xscrollcommand=hsb_x.set)
        self.hex_text.pack(side="left", fill="both", expand=True)
        hsb_y.pack(side="right", fill="y")
        hsb_x.pack(side="bottom", fill="x")
        self.nb.select(f_findings)

        outer.add(self.nb, weight=1)
        outer.pack(fill="both", expand=True)

    def _build_statusbar(self):
        bar = ttk.Frame(self.root, padding=(8, 2, 8, 6))
        bar.pack(fill="x", side="bottom")
        self.lbl_status = ttk.Label(bar, text="就绪", style="TStatusBar.TLabel")
        self.lbl_status.pack(side="left")
        self.lbl_counts = ttk.Label(bar, text="", style="TStatusBar.TLabel")
        self.lbl_counts.pack(side="right")

    # -------------------------------------------------- 文件操作
    def _autodetect_sample(self):
        candidates = [
            Path("bin") / "30808000001.bin",
            Path(__file__).resolve().parents[2] / "bin" / "30808000001.bin",
        ]
        for cand in candidates:
            if cand.exists():
                self.load(cand)
                return

    def open_file(self):
        if not self._confirm_discard("打开新文件"):
            return
        path = filedialog.askopenfilename(
            title="打开写码文件",
            filetypes=[("写码文件", "*.bin"), ("所有文件", "*.*")])
        if path:
            self.load(Path(path))

    def load(self, path, manifest=None):
        path = Path(path)
        try:
            image = ModuleImage.load(path, manifest=manifest)
        except ValueError as exc:
            if "manifest" in str(exc):
                m = filedialog.askopenfilename(
                    title=f"{path.name} 是多页文件, 请选择 manifest JSON",
                    filetypes=[("JSON", "*.json"), ("所有文件", "*.*")])
                if not m:
                    return
                try:
                    image = ModuleImage.load(path, manifest=Path(m))
                except (ValueError, OSError) as exc2:
                    messagebox.showerror("打开失败", str(exc2))
                    return
            else:
                messagebox.showerror("打开失败", str(exc))
                return
        except OSError as exc:
            messagebox.showerror("打开失败", str(exc))
            return
        self.image = image
        self.path = path
        self.dirty = False
        self.refresh()

    def save(self):
        if self.image is None:
            return
        if self.path is None:
            self.save_as()
            return
        backup = self.path.with_suffix(self.path.suffix + ".bak")
        made_backup = False
        if not backup.exists():
            shutil.copy2(self.path, backup)
            made_backup = True
        self.image.save(self.path)
        self.dirty = False
        self.refresh()
        msg = f"已写入 {self.path}"
        if made_backup:
            msg += f"\n原文件已备份为 {backup.name}"
        messagebox.showinfo("已保存", msg)

    def save_as(self):
        if self.image is None:
            return
        target = filedialog.asksaveasfilename(
            title="另存为",
            defaultextension=".bin",
            initialfile=self.path.name if self.path else "module.bin",
            filetypes=[("写码文件", "*.bin")])
        if not target:
            return
        self.path = Path(target)
        self.image.save(self.path)
        self.dirty = False
        self.refresh()

    def reverify(self):
        if self.image is None:
            return
        self.refresh()
        self.nb.select(0)

    def _confirm_discard(self, action):
        if not self.dirty:
            return True
        r = messagebox.askyesnocancel(
            APP_TITLE,
            f"当前文件已修改且未保存。\n\n"
            f"是 = 保存后{action}\n否 = 放弃修改直接{action}\n取消 = 返回")
        if r is None:
            return False
        if r:
            self.save()
            if self.dirty:      # 保存被取消
                return False
        return True

    def _on_close(self):
        if self._confirm_discard("退出"):
            self.root.destroy()

    def _about(self):
        messagebox.showinfo(
            "关于",
            f"{APP_TITLE} v{__version__}\n\n"
            f"解析 / 校验 / 编辑 CMIS 写码文件\n"
            f"依据规范: OIF-CMIS-05.3, SFF-8024 Rev 4.13\n\n"
            f"命令行同样可用:\n"
            f"  python -m cmis_analyzer parse|verify|edit|dump|gui")

    # -------------------------------------------------- 刷新 / 展示
    def refresh(self):
        self._set_buttons_state()
        if self.image is None:
            self.tree.delete(*self.tree.get_children())
            self._set_detail([])
            self.lbl_path.config(text="未打开文件")
            self.lbl_status.config(text="就绪")
            self.lbl_counts.config(text="")
            self.root.title(APP_TITLE)
            return
        self.report = build_report(self.image, path=self.path)
        self._fill_tree()
        self._fill_findings()
        self._fill_hex()
        self._update_statusbar()
        self._set_detail([])   # 树重建后选中项失效

    def _set_buttons_state(self):
        state = "normal" if self.image is not None else "disabled"
        for btn in (self.btn_save, self.btn_saveas, self.btn_edit,
                    self.btn_raw, self.btn_verify):
            btn.config(state=state)

    def _fill_tree(self):
        # (page_name, field_name) -> 最严重级别, 来自校验 findings
        sev_map = {}
        for f in self.report["validation"]["findings"]:
            where = f.get("where") or ""
            if "@" not in where:
                continue
            loc = where.rsplit("@", 1)[0]
            if ":" not in loc:
                continue
            key = tuple(loc.rsplit(":", 1))
            if key not in sev_map or _SEV_ORDER[f["severity"]] < _SEV_ORDER[sev_map[key]]:
                sev_map[key] = f["severity"]

        self.tree.delete(*self.tree.get_children())
        self._page_infos = []
        for pi, page in enumerate(self.report["pages"]):
            page_key, pdef = next(
                (k, d) for k, d in PAGE_REGISTRY.items() if d.name == page["name"])
            self._page_infos.append((page_key, pdef, page))

            ck_ok = all(c["valid"] for c in page["checksums"])
            addr = "00h-7Fh" if page_key == (None, None) else f"{page['page']:02X}h"
            node = self.tree.insert(
                "", "end", iid=f"p{pi}", text=page["name"], open=True,
                values=(addr, f"{len(page['fields'])} 个字段", "",
                        "校验和 OK" if ck_ok else "校验和错误"),
                tags=() if ck_ok else ("error",))
            for fi, f in enumerate(page["fields"]):
                sev = sev_map.get((page["name"], f["name"]))
                if sev == "error":
                    flag, tag = "✗ 校验错误", ("error",)
                elif sev == "warning":
                    flag, tag = "⚠ 警告", ("warn",)
                elif f["issues"]:
                    flag, tag = "⚠ 提示", ("warn",)
                else:
                    flag, tag = "", ()
                self.tree.insert(
                    node, "end", iid=f"{pi}:{fi}", text=f["name"],
                    values=(str(f["address"]), f["display"],
                            f["unit"] or "", flag), tags=tag)

    def _fill_findings(self):
        self.find_tree.delete(*self.find_tree.get_children())
        for f in self.report["validation"]["findings"]:
            self.find_tree.insert(
                "", "end",
                values=(_SEV_LABEL.get(f["severity"], f["severity"]),
                        f["check"], f.get("where") or "", f["message"]),
                tags=(f["severity"],))

    def _fill_hex(self):
        data = self.image.to_bytes()
        lines = []
        for base in range(0, len(data), 16):
            chunk = data[base:base + 16]
            hexpart = " ".join(f"{b:02X}" for b in chunk)
            asc = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
            lines.append(f"{base:04X}  {hexpart:<47}  |{asc}|")
        self.hex_text.config(state="normal")
        self.hex_text.delete("1.0", "end")
        self.hex_text.insert("1.0", "\n".join(lines))
        self.hex_text.config(state="disabled")

    def _update_statusbar(self):
        name = self.path.name if self.path else "（未保存）"
        self.lbl_path.config(text=str(self.path) if self.path else "未打开文件")
        v = self.report["validation"]
        self.lbl_counts.config(
            text=f"{v['errors']} 错误 / {v['warnings']} 警告   "
                 f"{len(self.image.to_bytes())} 字节")
        self.lbl_status.config(
            text=f"{name}{'  (已修改)' if self.dirty else ''}")
        self.root.title(f"{'* ' if self.dirty else ''}{name} - {APP_TITLE}")

    # -------------------------------------------------- 选择 / 详情
    def _on_select(self, _event=None):
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        if iid.startswith("p"):
            pi = int(iid[1:])
            if pi < len(self._page_infos):
                page_key, pdef, page = self._page_infos[pi]
                ck = ", ".join(
                    f"{c['covered'][0]}-{c['covered'][1]} @ {c['address']}: "
                    f"{'OK' if c['valid'] else 'MISMATCH'}"
                    for c in page["checksums"]) or "本页无校验和 (Lower Memory)"
                self._set_detail([
                    ("页", pdef.desc or page["name"]),
                    ("页号", f"{page['page']}, bank {page['bank']}"),
                    ("校验和", ck),
                    ("字段数", str(len(page["fields"]))),
                ])
            return
        pi_s, fi_s = iid.split(":")
        pi, fi = int(pi_s), int(fi_s)
        if pi >= len(self._page_infos):
            return
        page_key, pdef, page = self._page_infos[pi]
        f = page["fields"][fi]
        decoded = f["decoded"]
        if isinstance(decoded, (dict, list)):
            decoded_str = json.dumps(decoded, ensure_ascii=False)
        else:
            decoded_str = str(decoded)
        self._set_detail([
            ("字段", f"{f['name']}"),
            ("所在页", page["name"]),
            ("地址", f"{f['address']}  (0x{f['address']:02X})"),
            ("长度", f"{f['size']} 字节"),
            ("原始字节", f["raw"]),
            ("解码值", decoded_str),
            ("显示", f["display"]),
            ("单位", f["unit"] or "—"),
            ("规范", f["spec"]),
            ("提示", "; ".join(f["issues"]) or "—"),
        ], actions=(
            ("编辑值", self.edit_selected),
            ("编辑原始字节", self.edit_raw_selected),
        ))

    def _set_detail(self, rows, actions=()):
        for w in self.detail_box.winfo_children():
            w.destroy()
        if not rows:
            self.detail_title.config(text="字段详情")
            return
        for caption, value in rows:
            rowf = ttk.Frame(self.detail_box)
            rowf.pack(fill="x", pady=1, anchor="nw")
            ttk.Label(rowf, text=caption, width=8, foreground="#555").pack(
                side="left", anchor="nw")
            ttk.Label(rowf, text=value, wraplength=440,
                      justify="left").pack(side="left", fill="x", expand=True)
        btns = ttk.Frame(self.detail_box)
        btns.pack(anchor="w", pady=(10, 0))
        for label, cmd in actions:
            ttk.Button(btns, text=label, command=cmd).pack(side="left",
                                                           padx=(0, 6))

    # -------------------------------------------------- 编辑
    def _selected_field(self):
        """返回 (page_key, pdef, field_report_dict) 或 None。"""
        sel = self.tree.selection()
        if not sel or sel[0].startswith("p"):
            return None
        pi, fi = (int(x) for x in sel[0].split(":"))
        if pi >= len(self._page_infos):
            return None
        page_key, pdef, page = self._page_infos[pi]
        return page_key, pdef, page["fields"][fi]

    def edit_selected(self):
        picked = self._selected_field()
        if picked is None:
            return
        page_key, pdef, f = picked
        fdef = next(fd for fd in pdef.fields if fd.name == f["name"])
        value = self._ask_value(fdef, f)
        if value is None:
            return
        iid = self.tree.selection()[0]
        if self.apply_edit(page_key, fdef, value):
            self.tree.selection_set(iid)
            self._on_select()

    def _ask_value(self, fdef, f):
        """按 codec 弹出合适的编辑对话框; 返回编码值或 None(取消)。"""
        codec = fdef.codec
        current = f["decoded"]
        title = f"编辑 {fdef.name}"

        if codec in _RAW_ONLY_CODECS:
            messagebox.showinfo(
                title,
                "该复合字段暂不支持语义编辑，请在弹出的窗口中直接修改原始字节。",
                parent=self.root)
            return self._ask_raw(fdef, f)

        if codec.startswith("enum:"):
            table = ENUM_TABLES[codec.split(":", 1)[1]]
            dlg = _EnumDialog(self.root, title, fdef.name, table,
                              current if isinstance(current, int) else 0)
        elif codec in _JSON_EDIT_CODECS:
            hint = ""
            if codec == "appdescriptors":
                hint = ("每个描述符: host_electrical_id(码值或名称)/media_interface_id/"
                        "host_lane_count/media_lane_count/host_lane_assignment_options；"
                        "空列表 = 全部 FFh")
            dlg = _JsonDialog(self.root, title, fdef.name, current, hint)
        elif codec == "fw_version":
            if isinstance(current, dict) and current.get("major") is not None:
                prefill = f"{current['major']}.{current['minor']:02X}"
            else:
                prefill = ""
            dlg = _EntryDialog(self.root, title, f"{fdef.name} (major.minor, "
                               "minor 按 16 进制显示)", prefill)
        elif codec == "datecode":
            dlg = _EntryDialog(self.root, title, fdef.name, f["display"],
                               hint="格式 YYMMDD + 2 字符批号(可选)")
        elif codec == "cable_length":
            prefill = ">6300" if current is None else str(current)
            dlg = _EntryDialog(self.root, title, f"{fdef.name} (米)",
                               prefill, hint="数值(米)或 >6300；编码倍率 x0.1/1/10/100")
        elif codec == "ascii":
            dlg = _EntryDialog(self.root, title, fdef.name,
                               "" if current is None else str(current),
                               hint=f"{fdef.size} 字节, 超长拒绝, 空格自动填充")
        elif codec in ("hexbytes", "oui"):
            dlg = _EntryDialog(self.root, title, fdef.name,
                               "" if current is None else str(current),
                               hint="十六进制" if codec == "hexbytes" else
                               "如 00-14-EB 或 0014EB")
        else:
            hint = f"单位: {fdef.unit}" if fdef.unit else ""
            dlg = _EntryDialog(self.root, title, fdef.name,
                               "" if current is None else str(current), hint)
        self.root.wait_window(dlg)
        return dlg.value

    def _ask_raw(self, fdef, f):
        dlg = _RawHexDialog(self.root, f"原始字节 - {fdef.name}", fdef, f["raw"])
        self.root.wait_window(dlg)
        return dlg.value

    def apply_edit(self, page_key, fdef, value):
        """语义编辑一个字段 + 重算校验和; 失败弹错误框, 返回是否成功。"""
        pdef = PAGE_REGISTRY[page_key]
        try:
            image = edit_field(self.image, pdef, fdef, value)
            image = recompute_checksums(image)
        except (EditError, CodecError, ValueError, KeyError) as exc:
            messagebox.showerror("编辑失败", str(exc))
            return False
        self.image = image
        self.dirty = True
        self.refresh()
        return True

    def edit_raw_selected(self):
        picked = self._selected_field()
        if picked is None:
            return
        page_key, pdef, f = picked
        fdef = next(fd for fd in pdef.fields if fd.name == f["name"])
        hexstr = self._ask_raw(fdef, f)
        if hexstr is None:
            return
        iid = self.tree.selection()[0]
        if self.apply_raw(fdef.offset, fdef.size, bytes.fromhex(hexstr), page_key):
            self.tree.selection_set(iid)
            self._on_select()

    def apply_raw(self, offset, size, data, page_key):
        try:
            if len(data) != size:
                raise ValueError(f"需要 {size} 字节, 得到 {len(data)}")
            image = self.image.with_patch(
                offset, data, page_key=page_key if offset >= 128 else None)
            image = recompute_checksums(image)
        except (ValueError, KeyError) as exc:
            messagebox.showerror("编辑失败", str(exc))
            return False
        self.image = image
        self.dirty = True
        self.refresh()
        return True


def main(argv=None):
    """启动 GUI; argv 可传入一个可选的初始文件路径。"""
    root = tk.Tk()
    CmisAnalyzerApp(root, initial_path=Path(argv[0]) if argv else None)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
