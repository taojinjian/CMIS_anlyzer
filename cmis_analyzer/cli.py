"""Command line interface: parse / verify / edit / dump.

    python -m cmis_analyzer parse  <bin> [-o out.json] [--compact]
    python -m cmis_analyzer verify <bin> [-o report.json]   # exit 0/1/2
    python -m cmis_analyzer edit   <bin> --set Name=Value ... | --patch edits.json
                                    [-o out.bin] [--in-place] [--fail-on-error]
    python -m cmis_analyzer dump   <bin>
"""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .edit import EditError, edit_file
from .memory import ModuleImage
from .report import build_report, write_report


def _cmd_parse(args):
    image = ModuleImage.load(args.bin, manifest=getattr(args, "manifest", None))
    report = build_report(image, path=args.bin)
    text = write_report(report, out_path=args.output, compact=args.compact)
    if not args.output:
        print(text)
    return 0


def _cmd_verify(args):
    image = ModuleImage.load(args.bin, manifest=getattr(args, "manifest", None))
    report = build_report(image, path=args.bin)
    v = report["validation"]
    if args.output:
        write_report(report, out_path=args.output)
    print(f"{args.bin}: {v['errors']} error(s), {v['warnings']} warning(s)")
    for f in v["findings"]:
        if f["severity"] == "info":
            continue
        loc = f" [{f['where']}]" if f.get("where") else ""
        print(f"  {f['severity']:<7} {f['check']}: {f['message']}{loc}")
    if v["errors"]:
        return 2
    if v["warnings"]:
        return 1
    return 0


def _cmd_edit(args):
    sets = list(args.set or [])
    raw_edits = []
    if args.patch:
        try:
            patch = json.loads(Path(args.patch).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read patch file {args.patch}: {exc}",
                  file=sys.stderr)
            return 3
        if isinstance(patch, dict):
            sets.extend(patch.get("sets", []))
            raw_edits.extend(patch.get("raw", []))
        elif isinstance(patch, list):
            sets.extend(patch)
        else:
            print("error: patch file must be a JSON object or array", file=sys.stderr)
            return 3
    if not sets and not raw_edits:
        print("error: no edits requested: pass --set Name=Value or --patch file",
              file=sys.stderr)
        return 3
    if args.in_place and args.output:
        print("error: --in-place and --output are mutually exclusive",
              file=sys.stderr)
        return 3
    try:
        image, report, target = edit_file(
            args.bin, sets=sets, raw_edits=raw_edits, out=args.output,
            in_place=args.in_place, fail_on_error=args.fail_on_error,
            manifest=getattr(args, "manifest", None))
    except (EditError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    v = report["validation"]
    dest = str(target) if target else "(not written)"
    print(f"edited {args.bin} -> {dest}: "
          f"{v['errors']} error(s), {v['warnings']} warning(s)")
    for f in v["findings"]:
        if f["severity"] == "info":
            continue
        loc = f" [{f['where']}]" if f.get("where") else ""
        print(f"  {f['severity']:<7} {f['check']}: {f['message']}{loc}")
    return 0 if v["errors"] == 0 else 2


def _cmd_dump(args):
    image = ModuleImage.load(args.bin, manifest=getattr(args, "manifest", None))
    data = image.to_bytes()
    report = build_report(image, path=args.bin)
    # annotate bytes with field names
    marks = {}
    for page in report["pages"]:
        for f in page["fields"]:
            for a in range(f["address"], f["address"] + f["size"]):
                marks.setdefault(a, f)
    for base in range(0, len(data), 16):
        chunk = data[base:base + 16]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        print(f"{base:02X}  {hexpart:<47}  |{asc}|")
    print()
    print("fields:")
    for page in report["pages"]:
        print(f"  [{page['name']}]")
        for f in page["fields"]:
            if f["name"].lower().startswith("reserved") or \
                    (f["name"] == "CustomInfoArea" and set(bytes.fromhex(f["raw"])) == {0}):
                continue
            unit = f.get("unit")
            suffix = f" {unit}" if unit and unit not in f["display"] else ""
            print(f"    {f['address']:3d} {f['name']:<28} {f['display']}{suffix}")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="cmis_analyzer",
        description="CMIS 写码文件解析工具 - parse/verify/edit CMIS write-code "
                    f"files (CMIS 5.3, SFF-8024 Rev 4.13), v{__version__}")
    sub = parser.add_subparsers(dest="command", required=False)

    def add_manifest(sp, also_edit=False):
        sp.add_argument("--manifest",
                        help="multi-page manifest JSON (auto-detected as "
                             "<file>.manifest.json sidecar when omitted)")

    p = sub.add_parser("parse", help="parse a .bin file into JSON")
    p.add_argument("bin", help="write-code file to parse")
    p.add_argument("-o", "--output", help="write JSON here (default: stdout)")
    p.add_argument("--compact", action="store_true", help="single-line JSON")
    add_manifest(p)
    p.set_defaults(func=_cmd_parse)

    v = sub.add_parser("verify", help="validate checksums and field legality")
    v.add_argument("bin")
    v.add_argument("-o", "--output", help="write full JSON report here")
    add_manifest(v)
    v.set_defaults(func=_cmd_verify)

    e = sub.add_parser("edit", help="edit fields and regenerate the bin")
    e.add_argument("bin")
    e.add_argument("--set", action="append", metavar="Name=Value",
                   help="set a field (repeatable); value grammar per codec")
    e.add_argument("--patch", help="JSON file with {'sets': [...], 'raw': [...]}")
    e.add_argument("-o", "--output", help="write edited file here")
    e.add_argument("--in-place", action="store_true",
                   help="overwrite input (backups to <name>.bin.bak first)")
    e.add_argument("--fail-on-error", action="store_true",
                   help="refuse to write when the result has validation errors")
    add_manifest(e)
    e.set_defaults(func=_cmd_edit)

    d = sub.add_parser("dump", help="annotated hex dump")
    d.add_argument("bin")
    add_manifest(d)
    d.set_defaults(func=_cmd_dump)

    g = sub.add_parser("gui", help="图形界面 (tkinter 桌面窗口)")
    g.add_argument("file", nargs="?",
                   help="可选: 启动时打开的写码文件")
    g.set_defaults(func=_cmd_gui)

    return parser


def _cmd_gui(args):
    from .gui import main as gui_main
    return gui_main([args.file] if args.file else None)


def main(argv=None):
    args = build_parser().parse_args(argv)
    if getattr(args, "command", None) is None:
        # 无子命令时直接进入图形界面
        from types import SimpleNamespace
        return _cmd_gui(SimpleNamespace(file=None))
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
