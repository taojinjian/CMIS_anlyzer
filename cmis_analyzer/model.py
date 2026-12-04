"""Core data model: field/page definitions, decoded fields, validation findings."""

from dataclasses import dataclass, field
from typing import Any, Optional

# A page key is (page, bank); (None, None) addresses the static Lower Memory.
# Banked pages use e.g. (0x10, 0) for page 10h bank 0.
PageKey = tuple


@dataclass(frozen=True)
class FieldDef:
    """One CMIS field. Offsets are absolute CMIS byte addresses so they match
    the numbers printed in the spec tables (lower memory 0-127, page 128-255)."""

    name: str          # unique within its page; JSON key and edit target
    offset: int        # absolute CMIS address (e.g. 148 for VendorPN)
    size: int          # bytes
    codec: str         # codec id, e.g. "uint8", "ascii", "enum:sff8024.t4_3"
    unit: Optional[str] = None
    spec: str = ""     # e.g. "CMIS 5.3 Table 8-26"
    note: str = ""     # optional bilingual note

    @property
    def end(self):
        return self.offset + self.size - 1


@dataclass(frozen=True)
class ChecksumRule:
    """Page checksum: byte at checksum_addr = sum(bytes start..end) mod 256."""

    start: int
    end: int
    checksum_addr: int
    spec: str = ""


@dataclass(frozen=True)
class PageDef:
    """All fields and checksum rules of one CMIS memory page (or lower memory)."""

    key: PageKey                     # (None, None) | (0x00, None) | (0x10, 0)...
    name: str                        # "lower_memory", "page_00h", ...
    fields: tuple
    checksums: tuple = ()
    desc: str = ""


@dataclass
class DecodedField:
    """Runtime decode result for one FieldDef."""

    defn: FieldDef
    raw: bytes
    value: Any            # int / float / str / list / dict
    display: str          # human readable one-liner
    issues: list = field(default_factory=list)   # field-local issue strings

    @property
    def page_key(self):
        return None  # filled by the engine; kept for convenience in reporting


@dataclass
class Finding:
    """A validation result entry."""

    severity: str        # "error" | "warning" | "info"
    check: str           # rule id, e.g. "checksum", "enum_legal"
    message: str
    where: Optional[str] = None   # e.g. "page_00h:VendorOUI@145"
