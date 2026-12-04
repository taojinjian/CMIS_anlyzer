"""Code table infrastructure shared by the SFF-8024 and CMIS enum tables."""

from dataclasses import dataclass


@dataclass(frozen=True)
class EnumTable:
    """A named enum table (e.g. SFF-8024 Table 4-1 Identifier Values).

    values: assigned code -> description
    vendor_ranges: code spans that are vendor specific/custom
    reserved_ranges: code spans explicitly reserved by the spec
    end_of_list: codes with special "end of list" semantics (e.g. 0xFF host ID)
    """

    name: str
    spec: str
    values: dict
    vendor_ranges: tuple = ()
    reserved_ranges: tuple = ()
    end_of_list: tuple = ()

    def lookup(self, code):
        """Return (description or None, status) where status is one of:
        'assigned' | 'vendor' | 'reserved' | 'end_of_list' | 'unassigned'."""
        if code in self.values:
            return self.values[code], "assigned"
        if code in self.end_of_list:
            return f"End of list ({code:02X}h)", "end_of_list"
        for lo, hi in self.vendor_ranges:
            if lo <= code <= hi:
                return f"Vendor specific ({code:02X}h)", "vendor"
        for lo, hi in self.reserved_ranges:
            if lo <= code <= hi:
                return f"Reserved ({code:02X}h)", "reserved"
        return None, "unassigned"

    def match_name(self, text):
        """Case-insensitive lookup of a description -> code, or None."""
        low = str(text).strip().lower()
        for code, desc in self.values.items():
            if desc.lower() == low:
                return code
        return None

    def __contains__(self, code):
        _, status = self.lookup(code)
        return status != "unassigned"
