"""Assemble the structured JSON report for a parsed write-code file."""

from pathlib import Path

from . import __version__
from .codec import decode_field
from .model import DecodedField
from .registry import PAGE_REGISTRY
from .validate import run_all, summarize


def decode_page(image, page_key):
    """Decode every registered field of one page present in the image.
    Returns (PageDef, {field_name: DecodedField})."""
    pdef = PAGE_REGISTRY[page_key]
    decoded = {}
    for fdef in pdef.fields:
        try:
            decoded[fdef.name] = decode_field(image, fdef, page_key=page_key)
        except Exception as exc:   # decode must never kill the report
            decoded[fdef.name] = DecodedField(
                defn=fdef, raw=image.get(fdef.offset, fdef.size),
                value=None, display=f"<decode error: {exc}>",
                issues=[f"decode failed: {exc}"])
    return pdef, decoded


def decode_image(image):
    """Decode all pages present in the image.
    Returns {page_name: {field_name: DecodedField}}."""
    out = {}
    for key in PAGE_REGISTRY:
        if image.has_page(key):
            pdef, decoded = decode_page(image, key)
            out[pdef.name] = decoded
    return out


def _field_json(page_name, df):
    d = {
        "name": df.defn.name,
        "address": df.defn.offset,
        "size": df.defn.size,
        "raw": df.raw.hex().upper(),
        "decoded": df.value,
        "display": df.display,
        "unit": df.defn.unit,
        "spec": df.defn.spec,
        "issues": list(df.issues),
    }
    if df.defn.note:
        d["note"] = df.defn.note
    return d


def _page_json(image, page_key, pdef, decoded, findings):
    page = {
        "page": page_key[0],
        "bank": page_key[1],
        "name": pdef.name,
        "desc": pdef.desc,
        "size": image.PAGE_SIZE,
        "checksums": [],
        "fields": [_field_json(pdef.name, df) for df in decoded.values()],
    }
    for rule in pdef.checksums:
        page_bytes = image.page_bytes(page_key)
        base = 0 if page_key == (None, None) else 128
        stored = page_bytes[rule.checksum_addr - base]
        computed = sum(page_bytes[rule.start - base: rule.end - base + 1]) & 0xFF
        page["checksums"].append({
            "address": rule.checksum_addr,
            "raw": f"{stored:02X}",
            "computed": f"{computed:02X}",
            "covered": [rule.start, rule.end],
            "valid": stored == computed,
            "spec": rule.spec,
        })
    return page


def build_report(image, path=None):
    """Full parse+validate report as a JSON-ready dict."""
    decoded_by_page = decode_image(image)
    findings = run_all(image, decoded_by_page)
    counts = summarize(findings)

    lower = decoded_by_page.get("lower_memory", {})
    page00 = decoded_by_page.get("page_00h", {})
    ident = lower.get("Identifier")
    rev = lower.get("CmisRevision")
    mem = lower.get("ManagementCharacteristics")

    if image.layout:
        fmt = (f"multi-page image per manifest: {len(image.layout)} x 128B "
               f"({', '.join('lower' if k == (None, None) else f'page {k[0]:02X}h bank {k[1]}' for k, _ in image.layout)})")
    else:
        fmt = "Lower Memory + Page 00h (256-byte flat image)"

    report = {
        "tool": "cmis_analyzer",
        "version": __version__,
        "spec_basis": "OIF-CMIS-05.3, SFF-8024 Rev 4.13",
        "file": {
            "path": str(path) if path else None,
            "size": len(image.to_bytes()),
            "format": fmt,
        },
        "module": {
            "identifier": ident.display if ident else None,
            "identifier_code": ident.value if ident else None,
            "cmis_revision": rev.value if rev else None,
            "memory_model": mem.value.get("memory_model") if mem else None,
            "vendor": {
                "name": page00["VendorName"].value if page00.get("VendorName") else None,
                "oui": page00["VendorOUI"].value if page00.get("VendorOUI") else None,
                "part_number": page00["VendorPN"].value if page00.get("VendorPN") else None,
                "revision": page00["VendorRev"].value if page00.get("VendorRev") else None,
                "serial_number": page00["VendorSN"].value if page00.get("VendorSN") else None,
                "date_code": page00["DateCode"].display if page00.get("DateCode") else None,
                "clei": page00["CLEICode"].value if page00.get("CLEICode") else None,
            },
        },
        "pages": [],
        "validation": {
            **counts,
            "findings": [
                {"severity": f.severity, "check": f.check,
                 "message": f.message, "where": f.where}
                for f in findings
            ],
        },
    }

    for key, pdef in PAGE_REGISTRY.items():
        if pdef.name not in decoded_by_page:
            continue
        report["pages"].append(
            _page_json(image, key, pdef, decoded_by_page[pdef.name], findings))

    return report


def write_report(report, out_path=None, compact=False, to_stdout=True):
    """Render report as JSON text; write to file and/or return text."""
    import json

    text = json.dumps(report, indent=None if compact else 2, ensure_ascii=False)
    if out_path:
        Path(out_path).write_text(text + "\n", encoding="utf-8")
    return text
