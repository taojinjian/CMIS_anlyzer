"""Validation engine: checksum + legality + cross-field consistency rules.

Each rule is (rule_id, callable(image, decoded) -> list[Finding]) where
`decoded` is {page_name: {field_name: DecodedField}}. Rules emit Findings
with severity error / warning / info.
"""

from .model import Finding
from .registry import PAGE_REGISTRY
from .tables import sff8024 as sff


def _field(decoded, page_name, field_name):
    return decoded.get(page_name, {}).get(field_name)


def check_checksums(image, decoded):
    """Rule 1: per-page checksum verification (CMIS 8.1.4.3).
    The covered range is read from the page's own storage: absolute upper
    addresses are ambiguous once several pages are loaded."""
    findings = []
    for key, pdef in PAGE_REGISTRY.items():
        if not image.has_page(key) or not pdef.checksums:
            continue
        page = image.page_bytes(key)
        for rule in pdef.checksums:
            base = 0 if key == (None, None) else 128
            computed = sum(page[rule.start - base: rule.end - base + 1]) & 0xFF
            stored = page[rule.checksum_addr - base]
            where = f"{pdef.name}:checksum@{rule.checksum_addr}"
            if computed == stored:
                findings.append(Finding(
                    "info", "checksum",
                    f"{pdef.name} checksum OK: byte {rule.checksum_addr} = "
                    f"{stored:02X}h covers bytes {rule.start}-{rule.end} ({rule.spec})",
                    where))
            else:
                findings.append(Finding(
                    "error", "checksum",
                    f"{pdef.name} checksum MISMATCH: stored {stored:02X}h, computed "
                    f"{computed:02X}h over bytes {rule.start}-{rule.end} ({rule.spec})",
                    where))
    findings.append(Finding(
        "info", "checksum",
        "Lower Memory (bytes 0-127) has no checksum in CMIS; any byte there "
        "may look like one by coincidence (e.g. a temperature byte)"))
    return findings


def check_identifier_copy(image, decoded):
    """Rule 2: byte 0 Identifier must equal byte 128 IdentifierCopy (8.3.1)."""
    if not image.has_page((0x00, None)):
        return []
    ident = image.get(0, 1)[0]
    copy = image.get(128, 1)[0]
    if ident != copy:
        return [Finding("error", "identifier_copy",
                        f"Identifier mismatch: byte 0 = {ident:02X}h but "
                        f"IdentifierCopy byte 128 = {copy:02X}h (CMIS 8.3.1 "
                        f"requires equality)",
                        "page_00h:IdentifierCopy@128")]
    return []


def check_enum_legal(image, decoded):
    """Rule 3: enum codes must be assigned; reserved -> warning, unknown -> error."""
    findings = []
    for page_name, fields in decoded.items():
        for fname, df in fields.items():
            if not df.defn.codec.startswith("enum:"):
                continue
            table_key = df.defn.codec.split(":", 1)[1]
            from .codec import ENUM_TABLES
            table = ENUM_TABLES.get(table_key)
            if table is None or not isinstance(df.value, int):
                continue
            _, status = table.lookup(df.value)
            where = f"{page_name}:{fname}@{df.defn.offset}"
            if status == "unassigned":
                findings.append(Finding(
                    "error", "enum_legal",
                    f"{fname} code {df.value:02X}h is not assigned in {table.spec}",
                    where))
            elif status == "reserved":
                findings.append(Finding(
                    "warning", "enum_legal",
                    f"{fname} code {df.value:02X}h is reserved in {table.spec}",
                    where))
            elif status == "vendor":
                findings.append(Finding(
                    "warning", "enum_legal",
                    f"{fname} code {df.value:02X}h is vendor specific per {table.spec}",
                    where))
    return findings


def check_revision(image, decoded):
    """Rule 4: warn when the CMIS revision is newer than the tool's tables."""
    rev = _field(decoded, "lower_memory", "CmisRevision")
    if rev is None:
        return []
    known = (5, 3)
    try:
        major, minor = (int(x) for x in str(rev.value).split("."))
    except ValueError:
        return []
    if (major, minor) > known:
        return [Finding("warning", "rev_sanity",
                        f"file declares CMIS {major}.{minor}; this tool was built "
                        f"against CMIS 5.3 - field layouts may differ",
                        "lower_memory:CmisRevision@1")]
    return []


def check_ascii_printable(image, decoded):
    """Rule 5: non-printable bytes inside ASCII fields."""
    findings = []
    for page_name, fields in decoded.items():
        for fname, df in fields.items():
            if df.defn.codec != "ascii":
                continue
            for issue in df.issues:
                if "non-printable" in issue:
                    findings.append(Finding(
                        "warning", "ascii_printable",
                        f"{fname}: {issue}",
                        f"{page_name}:{fname}@{df.defn.offset}"))
    return findings


def check_app_descriptors(image, decoded):
    """Rule 6: application descriptor list legality (CMIS 8.2.13)."""
    df = _field(decoded, "lower_memory", "AppDescriptors")
    if df is None:
        return []
    findings = []
    for issue in df.issues:
        sev = "warning" if ("zero-filled" in issue or "after the end-of-list" in issue) \
            else "error"
        findings.append(Finding(sev, "appdesc_legal", f"AppDescriptors: {issue}",
                                f"lower_memory:AppDescriptors@86"))
    # at least one application must be advertised
    if isinstance(df.value, list) and not df.value:
        findings.append(Finding(
            "error", "appdesc_legal",
            "no active Application Descriptor advertised (CMIS 8.2.13 requires "
            "at least one)", "lower_memory:AppDescriptors@86"))
    return findings


def check_media_consistency(image, decoded):
    """Rule 7: copper-only fields should be zero for non-copper media types."""
    media = _field(decoded, "lower_memory", "MediaType")
    if media is None:
        return []
    is_copper = media.value in (0x03, 0x04)
    findings = []
    for fname, off in (("Attenuation5GHz", 204), ("Attenuation7GHz", 205),
                       ("Attenuation12p9GHz", 206), ("Attenuation25p8GHz", 207),
                       ("Attenuation53p1GHz", 208)):
        df = _field(decoded, "page_00h", fname)
        if df is not None and df.value not in (0, None) and not is_copper:
            findings.append(Finding(
                "warning", "media_consistency",
                f"{fname}={df.value} dB but MediaType is "
                f"{media.value:02X}h ({media.display}); attenuation bytes are "
                f"reserved for copper (CMIS 8.3.6)",
                f"page_00h:{fname}@{off}"))
    return findings


def check_date_code(image, decoded):
    """Rule 8: date code format issues (YYMMDD)."""
    df = _field(decoded, "page_00h", "DateCode")
    if df is None:
        return []
    findings = []
    for issue in df.issues:
        sev = "error" if "not 6+" in issue or "out of range" in issue else "warning"
        findings.append(Finding(sev, "date_code_format", f"DateCode: {issue}",
                                "page_00h:DateCode@182"))
    return findings


def check_oui(image, decoded):
    """Rule 9: all-zero OUI is legal but noteworthy (CMIS 8.3.2.2)."""
    df = _field(decoded, "page_00h", "VendorOUI")
    if df is None:
        return []
    for issue in df.issues:
        if "all zero" in issue:
            return [Finding("warning", "oui_nonzero", f"VendorOUI: {issue}",
                            "page_00h:VendorOUI@145")]
    return []


def check_reserved_zero(image, decoded):
    """Rule 10: known reserved areas hold only zeros (info if not)."""
    findings = []
    for page_name, fields in decoded.items():
        for fname, df in fields.items():
            if not fname.lower().startswith(("reserved", "miscstatusreserved")):
                continue
            if any(df.raw):
                findings.append(Finding(
                    "info", "reserved_zero",
                    f"reserved area {fname} is not all zero "
                    f"(bytes {df.defn.offset}-{df.defn.end}): {_hex(df.raw)}",
                    f"{page_name}:{fname}@{df.defn.offset}"))
    return findings


def _hex(raw):
    return raw.hex().upper()


RULES = (
    ("checksum", check_checksums),
    ("identifier_copy", check_identifier_copy),
    ("enum_legal", check_enum_legal),
    ("rev_sanity", check_revision),
    ("ascii_printable", check_ascii_printable),
    ("appdesc_legal", check_app_descriptors),
    ("media_consistency", check_media_consistency),
    ("date_code_format", check_date_code),
    ("oui_nonzero", check_oui),
    ("reserved_zero", check_reserved_zero),
)


def run_all(image, decoded):
    """Run every rule; returns sorted findings (errors first)."""
    findings = []
    for _rule_id, fn in RULES:
        findings.extend(fn(image, decoded))
    order = {"error": 0, "warning": 1, "info": 2}
    findings.sort(key=lambda f: (order[f.severity], f.check, f.where or ""))
    return findings


def summarize(findings):
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    return {"passed": errors == 0, "errors": errors, "warnings": warnings}
