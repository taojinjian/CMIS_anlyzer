"""Decode/encode codecs. decode() and encode() are exact inverses, which is
what lets the edit command round-trip-check every field it writes.

Codec ids used in FieldDef.codec:
    uint8 | uint16be | uint32be | sint16be | hexbytes | ascii
    temp16be | vcc16be | power8 | wavelength16be | wtolerance16be | temp_s8
    propagation_delay | voltage_min8 | cdr_power8
    enum:<table-key>        e.g. enum:sff8024.t4_3
    cmis_rev | power_class | cable_length | oui | datecode | fw_version
    mgmt_characteristics | module_state_byte | media_lane_unsupported
    far_end_config | supported_pages | durations_advert | link_lengths
    appdescriptors | bitmap | module_subtype | fiber_face | password_result
    cmis_sm_support | module_function_type | fault_cause
"""

from dataclasses import dataclass

from .memory import ModuleImage
from .model import FieldDef
from .tables import sff8024 as sff
from .tables import cmis as ctab

# Enum tables addressable through codec strings.
ENUM_TABLES = {
    "sff8024.t4_1": sff.T4_1_IDENTIFIERS,
    "sff8024.t4_2": sff.T4_2_ENCODINGS,
    "sff8024.t4_3": sff.T4_3_CONNECTORS,
    "sff8024.t4_5": sff.T4_5_HOST_ELECTRICAL,
    "sff8024.t4_6": sff.T4_6_MMF,
    "sff8024.t4_7": sff.T4_7_SMF,
    "sff8024.t4_8": sff.T4_8_PASSIVE_COPPER,
    "sff8024.t4_9": sff.T4_9_ACTIVE_CABLE,
    "sff8024.t4_10": sff.T4_10_BASE_T,
    "sff8024.t4_11": sff.T4_11_TRANSCEIVER_SUBTYPES,
    "sff8024.t4_12": sff.T4_12_FIBER_FACE,
    "cmis.media_type": ctab.MEDIA_TYPE,
    "cmis.media_interface_technology": ctab.MEDIA_INTERFACE_TECHNOLOGY,
}


class CodecError(ValueError):
    """Raised by encode() when a value cannot be represented."""


@dataclass
class DecodeContext:
    """Carries the whole image so codecs can do cross-field decoding
    (e.g. MediaType at byte 85 selects the MediaInterfaceID table)."""

    image: ModuleImage
    field: FieldDef

    def media_type(self):
        try:
            return self.image.get(85, 1)[0]
        except Exception:
            return None


def _hex(raw):
    return raw.hex().upper()


def _parse_code(value):
    """Accept int, '0x..' hex string or decimal string -> int."""
    if isinstance(value, bool):
        raise CodecError("boolean is not a valid code value")
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        if text and all(c in "0123456789abcdefABCDEF" for c in text) and any(
                c.isalpha() for c in text):
            return int(text, 16)   # bare hex like '4F'
        return int(text, 10)
    except ValueError as exc:
        raise CodecError(f"cannot interpret {value!r} as a number "
                         f"(use 0x.. for hex)") from exc


# =====================================================================
# base integer / blob codecs
# =====================================================================

class UintCodec:
    def __init__(self, size, signed=False):
        self.size, self.signed = size, signed

    def decode(self, raw, ctx):
        v = int.from_bytes(raw, "big", signed=self.signed)
        return v, str(v), []

    def encode(self, value, size, ctx):
        v = _parse_code(value)
        lo, hi = (- (1 << (8 * size - 1)), (1 << (8 * size - 1)) - 1) if self.signed \
            else (0, (1 << (8 * size)) - 1)
        if not lo <= v <= hi:
            raise CodecError(f"value {v} out of range for {'signed' if self.signed else 'unsigned'} {size}-byte field")
        return v.to_bytes(size, "big", signed=self.signed)


class HexBytesCodec:
    """Raw blob shown as hex - the escape hatch for vendor/reserved areas."""

    def decode(self, raw, ctx):
        text = _hex(raw)
        return text, text, []

    def encode(self, value, size, ctx):
        if isinstance(value, (bytes, bytearray)):
            data = bytes(value)
        else:
            text = str(value).replace(" ", "").replace("-", "")
            try:
                data = bytes.fromhex(text)
            except ValueError as exc:
                raise CodecError(f"invalid hex string {value!r}: {exc}") from exc
        if len(data) != size:
            raise CodecError(f"expected {size} hex bytes, got {len(data)}")
        return data


class AsciiCodec:
    PAD = (0x20, 0x00)

    def decode(self, raw, ctx):
        issues = []
        bad = [b for b in raw if not (0x20 <= b <= 0x7E)]
        if bad:
            issues.append(f"non-printable byte(s): {_hex(bytes(bad))}")
        if not any(raw):
            issues.append("field is all zero (unspecified per CMIS 8.3.2)")
        text = raw.rstrip(bytes(self.PAD)).decode("ascii", "replace")
        return text, text, issues

    def encode(self, value, size, ctx):
        text = str(value)
        try:
            data = text.encode("ascii")
        except UnicodeEncodeError as exc:
            raise CodecError(f"value {value!r} is not pure ASCII: {exc}") from exc
        if len(data) > size:
            raise CodecError(f"value {value!r} is {len(data)} chars, field holds {size}")
        return data.ljust(size, b"\x20")


class BitmapCodec:
    """Generic single-byte bit map: value = {'bit0'..'bit7': bool}."""

    def decode(self, raw, ctx):
        b = raw[0]
        value = {f"bit{i}": bool(b >> i & 1) for i in range(8)}
        set_bits = [i for i in range(8) if b >> i & 1]
        disp = _hex(raw) + (f" (bits {','.join(map(str, set_bits))})" if set_bits else "")
        return value, disp, []

    def encode(self, value, size, ctx):
        if isinstance(value, int) and not isinstance(value, bool):
            b = value
        elif isinstance(value, dict):
            b = 0
            for key, flag in value.items():
                bit = int(str(key).lower().removeprefix("bit"))
                if flag:
                    b |= 1 << bit
        else:
            b = _parse_code(value)
        if not 0 <= b <= 0xFF:
            raise CodecError(f"bitmap value {b} does not fit in one byte")
        return bytes([b])


# =====================================================================
# scaled numeric codecs
# =====================================================================

class ScaledCodec:
    """signed/unsigned integer scaled to a physical unit.
    decode: raw -> raw_int * factor ; encode must round-trip exactly."""

    def __init__(self, factor, signed=False, fmt=None):
        self.factor, self.signed, self.fmt = factor, signed, fmt

    def decode(self, raw, ctx):
        v = int.from_bytes(raw, "big", signed=self.signed)
        value = v * self.factor
        disp = self.fmt.format(value) if self.fmt else f"{value:g}"
        return value, disp, []

    def encode(self, value, size, ctx):
        value = float(value)
        scaled = round(value / self.factor)
        if abs(scaled * self.factor - value) > 1e-9:
            raise CodecError(
                f"value {value:g} is not representable in units of {self.factor:g}")
        lo, hi = (- (1 << (8 * size - 1)), (1 << (8 * size - 1)) - 1) if self.signed \
            else (0, (1 << (8 * size)) - 1)
        if not lo <= scaled <= hi:
            raise CodecError(f"value {value:g} out of range for a {size}-byte field")
        return int(scaled).to_bytes(size, "big", signed=self.signed)


# =====================================================================
# enum codec
# =====================================================================

class EnumCodec:
    def __init__(self, table):
        self.table = table

    def decode(self, raw, ctx):
        code = raw[0] if len(raw) == 1 else int.from_bytes(raw, "big")
        desc, status = self.table.lookup(code)
        if status == "assigned":
            disp = desc
        else:
            label = {"vendor": "Vendor specific", "reserved": "Reserved",
                     "end_of_list": "End of list", "unassigned": "Unassigned"}[status]
            disp = f"{label} ({code:02X}h)"
        issues = [] if status == "assigned" else [f"{status} value {code:02X}h"]
        return code, disp, issues

    def encode(self, value, size, ctx):
        if isinstance(value, str):
            code = self.table.match_name(value)
            if code is None:
                code = _parse_code(value)
        else:
            code = _parse_code(value)
        if not 0 <= code <= (1 << (8 * size)) - 1:
            raise CodecError(f"code {code:#x} does not fit in {size} bytes")
        return code.to_bytes(size, "big")


# =====================================================================
# composite codecs
# =====================================================================

class CmisRevCodec:
    def decode(self, raw, ctx):
        b = raw[0]
        value = f"{b >> 4}.{b & 0xF}"
        return value, f"CMIS {value}", []

    def encode(self, value, size, ctx):
        text = str(value).strip()
        if "." not in text:
            text += ".0"
        try:
            major, minor = text.split(".")
            major, minor = int(major), int(minor)
        except ValueError as exc:
            raise CodecError(f"CMIS revision must look like '5.2', got {value!r}") from exc
        if not (0 <= major <= 15 and 0 <= minor <= 15):
            raise CodecError(f"revision {major}.{minor} does not fit the nibble encoding")
        return bytes([(major << 4) | minor])


class FwVersionCodec:
    """Two numeric bytes: major.minor revision (CMIS 8.2.9).
    0x00/0x00 = no firmware; 0xFF/0xFF = invalid active image.
    Display shows the minor byte as hex digits (common vendor practice),
    the decoded value keeps the numeric bytes for exact round-trips."""

    def decode(self, raw, ctx):
        major, minor = raw[0], raw[1]
        if major == 0xFF and minor == 0xFF:
            return {"major": 255, "minor": 255}, "no valid active firmware image", []
        if major == 0 and minor == 0:
            return {"major": 0, "minor": 0}, "module has no firmware", []
        return ({"major": major, "minor": minor},
                f"V{major}.{minor:02X}", [])

    def encode(self, value, size, ctx):
        if isinstance(value, dict):
            major = int(value.get("major", 0))
            minor = int(value.get("minor", 0))
        else:
            text = str(value).strip()
            if "/" in text:                          # 'FF/FF' escape
                return bytes.fromhex(text.replace("/", ""))
            if "." not in text:
                text += ".0"
            major_text, _, minor_text = text.partition(".")
            major = int(major_text)
            minor = int(minor_text, 16)              # '85' -> 0x85, matches display
        if not (0 <= major <= 255 and 0 <= minor <= 255):
            raise CodecError(f"firmware version {value!r} does not fit two bytes")
        return bytes([major, minor])


class PowerClassCodec:
    """Byte 200 bits 7-5 (CMIS Table 8-31)."""

    def decode(self, raw, ctx):
        idx = raw[0] >> 5
        value = idx + 1
        return value, ctab.POWER_CLASS[idx], []

    def encode(self, value, size, ctx):
        n = _parse_code(value)
        # Accept both class number (1-8) and raw code (0-7)
        code = n - 1 if 1 <= n <= 8 else n
        if not 0 <= code <= 7:
            raise CodecError(f"power class must be 1..8, got {value!r}")
        return bytes([code << 5])


class CableLengthCodec:
    """Byte 202: bits 7-6 multiplier (x0.1/1/10/100) x bits 5-0 base meters.
    0xFF means 'greater than 6300 m' (CMIS Table 8-32)."""

    MULT = (0.1, 1.0, 10.0, 100.0)

    def decode(self, raw, ctx):
        b = raw[0]
        if b == 0xFF:
            return None, "> 6300 m", []
        value = self.MULT[b >> 6] * (b & 0x3F)
        disp = "undefined (0)" if b == 0 else f"{value:g} m"
        return value, disp, []

    def encode(self, value, size, ctx):
        if value is None:               # decoded marker for "> 6300 m"
            return b"\xFF"
        if isinstance(value, str) and value.strip().lower().startswith(">"):
            return b"\xFF"
        v = float(value)
        if v == 0:
            return b"\x00"
        # Prefer the vendor-conventional form: whole meters with x1 when the
        # base fits, then x10/x100, and fall back to x0.1 for sub-meter parts.
        for idx, mult in ((1, 1.0), (2, 10.0), (3, 100.0), (0, 0.1)):
            base = v / mult
            if abs(base - round(base)) < 1e-9 and 1 <= round(base) <= 63:
                return bytes([(idx << 6) | round(base)])
        raise CodecError(
            f"length {v:g} m is not representable (base x 0.1/1/10/100, base 1..63)")


class OuiCodec:
    """3-byte IEEE company id. All zero = unspecified (warning in validation)."""

    def decode(self, raw, ctx):
        text = "-".join(f"{b:02X}" for b in raw)
        issues = ["OUI is all zero (unspecified per CMIS 8.3.2.2)"] if not any(raw) else []
        return text, text, issues

    def encode(self, value, size, ctx):
        if isinstance(value, (bytes, bytearray)):
            data = bytes(value)
        else:
            text = str(value).replace(":", "").replace("-", "").replace(" ", "")
            try:
                data = bytes.fromhex(text)
            except ValueError as exc:
                raise CodecError(f"invalid OUI {value!r}: {exc}") from exc
        if len(data) != 3:
            raise CodecError(f"OUI must be 3 bytes, got {len(data)}")
        return data


class DateCodeCodec:
    """8 ASCII bytes: YYMMDD + 2-char lot code (CMIS Table 8-29).
    Note the CMIS year-month-day order differs from the SFF-8472 DDMMYY order."""

    def decode(self, raw, ctx):
        text = raw.rstrip(b"\x20\x00").decode("ascii", "replace")
        issues = []
        value = text
        if len(text) >= 6 and text[:6].isdigit():
            yy, mm, dd = int(text[0:2]), int(text[2:4]), int(text[4:6])
            if not 1 <= mm <= 12:
                issues.append(f"month {mm:02d} out of range in YYMMDD date code")
            elif not 1 <= dd <= 31:
                issues.append(f"day {dd:02d} out of range in YYMMDD date code")
            else:
                value = {"year": 2000 + yy, "month": mm, "day": dd,
                         "lot": text[6:8].strip()}
            if text[4:6].isdigit() and int(text[4:6]) > 31:
                issues.append(
                    "date code looks like DDMMYY (SFF-8472 order): CMIS expects YYMMDD")
        else:
            issues.append(f"date code {text!r} is not 6+ ASCII digits in YYMMDD form")
        disp = text
        return value, disp, issues

    def encode(self, value, size, ctx):
        if isinstance(value, dict):
            text = (f"{value['year'] % 100:02d}{value['month']:02d}"
                    f"{value['day']:02d}{str(value.get('lot', ''))[:2]}")
        else:
            text = str(value)
        if len(text) > size:
            raise CodecError(f"date code {text!r} longer than {size} bytes")
        try:
            data = text.encode("ascii")
        except UnicodeEncodeError as exc:
            raise CodecError(f"date code {value!r} is not ASCII: {exc}") from exc
        return data.ljust(size, b"\x20")


class MgmtCharacteristicsCodec:
    """Byte 2 composite (CMIS Table 8-5): memory model, config modes, MCI speed."""

    def decode(self, raw, ctx):
        b = raw[0]
        issues = []
        memory = "flat (Page 00h only)" if b >> 7 & 1 else "paged"
        stepped = bool(b >> 6 & 1)
        mci = (b >> 2) & 0xF
        auto = b & 0b11
        if mci > 2:
            issues.append(f"MciMaxSpeed value {mci} is reserved")
        mci_desc = ctab.MCI_I2C_SPEED.get(mci, f"reserved ({mci})")
        value = {
            "memory_model": "flat" if b >> 7 & 1 else "paged",
            "stepped_config_only": stepped,
            "mci_max_speed": mci,
            "auto_commissioning": auto,
        }
        disp = (f"memory={memory}, steppedConfigOnly={int(stepped)}, "
                f"mciMaxSpeed={mci_desc}, autoCommissioning={auto:02b}b")
        return value, disp, issues

    def encode(self, value, size, ctx):
        if isinstance(value, dict):
            mem = 1 if str(value.get("memory_model", "paged")).lower().startswith("flat") else 0
            stepped = 1 if value.get("stepped_config_only") else 0
            mci = int(value.get("mci_max_speed", 0))
            auto = int(value.get("auto_commissioning", 0))
        else:
            b = _parse_code(value)
            return bytes([b & 0xFF])
        if not 0 <= mci <= 15 or not 0 <= auto <= 3:
            raise CodecError("mci_max_speed must be 0..15 and auto_commissioning 0..3")
        return bytes([(mem << 7) | (stepped << 6) | (mci << 2) | auto])


class ModuleStateByteCodec:
    """Byte 3: bits 3-1 ModuleState (Table 8-7), bit 0 InterruptDeasserted."""

    def decode(self, raw, ctx):
        b = raw[0]
        state = (b >> 1) & 0b111
        name, status = ctab.MODULE_STATE.lookup(state)
        issues = [] if status == "assigned" else [f"module state {state:03b}b is reserved"]
        value = {"module_state": name or f"reserved_{state:03b}b",
                 "interrupt_deasserted": bool(b & 1)}
        disp = f"{name or 'Reserved'}; interrupt {'deasserted' if b & 1 else 'ASSERTED'}"
        return value, disp, issues

    def encode(self, value, size, ctx):
        if isinstance(value, dict):
            state_name = str(value.get("module_state", "ModuleReady"))
            state = None
            for code, name in ctab.MODULE_STATE.values.items():
                if name.lower() == state_name.lower():
                    state = code
                    break
            if state is None:
                raise CodecError(f"unknown module state {state_name!r}")
            interrupt = 1 if value.get("interrupt_deasserted", True) else 0
        else:
            b = _parse_code(value)
            return bytes([b & 0xFF])
        return bytes([(state << 1) | interrupt])


class MediaLaneUnsupportedCodec:
    """Byte 210: bit i-1 set = media lane i unsupported (CMIS Table 8-35)."""

    def decode(self, raw, ctx):
        b = raw[0]
        value = {f"media_lane_{i}_unsupported": bool(b >> (i - 1) & 1) for i in range(1, 9)}
        unsupported = [i for i in range(1, 9) if b >> (i - 1) & 1]
        disp = _hex(raw) + (f" (lanes {','.join(map(str, unsupported))} unsupported)"
                             if unsupported else " (all supported)")
        return value, disp, []

    def encode(self, value, size, ctx):
        if isinstance(value, dict):
            b = 0
            for key, flag in value.items():
                lane = int("".join(ch for ch in str(key) if ch.isdigit()))
                if flag:
                    b |= 1 << (lane - 1)
            return bytes([b])
        return bytes([_parse_code(value) & 0xFF])


class FarEndConfigCodec:
    """Byte 211 bits 4-0: far-end breakout configuration (CMIS Table 8-37/38)."""

    def decode(self, raw, ctx):
        code = raw[0] & 0x1F
        name = ctab.FAR_END_CONFIGURATION.get(code, "heterogeneous breakout code" if 4 <= code <= 26 else "reserved")
        value = code
        return value, f"{code:02d} - {name}", []

    def encode(self, value, size, ctx):
        code = _parse_code(value)
        if not 0 <= code <= 31:
            raise CodecError("far end configuration is a 5-bit code (0..31)")
        return bytes([code & 0x1F])


class SupportedPagesCodec:
    """Page 01h byte 142: supported pages bitmap (CMIS Table 8-46)."""

    def decode(self, raw, ctx):
        b = raw[0]
        value = {
            "network_path_pages": bool(b >> 7 & 1),
            "vdm_pages": bool(b >> 6 & 1),
            "diagnostic_pages": bool(b >> 5 & 1),
            "coherent_pages": bool(b >> 4 & 1),
            "cmis_ff": bool(b >> 3 & 1),
            "page_03h": bool(b >> 2 & 1),
            "banks": ctab.BANKS_SUPPORTED.get(b & 0b11, f"reserved ({b & 3:02b}b)"),
        }
        flags = [name for name, bit in (("Page 16h", 7), ("Pages 20h-2Fh", 6),
                                        ("Pages 13h-14h", 5), ("Pages 30h-4Fh", 4),
                                        ("Page 05h", 3), ("Page 03h", 2))
                 if b >> bit & 1]
        disp = (", ".join(flags) if flags else "none") + \
            f"; {ctab.BANKS_SUPPORTED.get(b & 3, 'reserved')}"
        return value, disp, []

    def encode(self, value, size, ctx):
        if not isinstance(value, dict):
            return bytes([_parse_code(value) & 0xFF])
        b = 0
        b |= 1 << 7 if value.get("network_path_pages") else 0
        b |= 1 << 6 if value.get("vdm_pages") else 0
        b |= 1 << 5 if value.get("diagnostic_pages") else 0
        b |= 1 << 4 if value.get("coherent_pages") else 0
        b |= 1 << 3 if value.get("cmis_ff") else 0
        b |= 1 << 2 if value.get("page_03h") else 0
        banks = value.get("banks", 0)
        if isinstance(banks, str):
            for code, name in ctab.BANKS_SUPPORTED.items():
                if banks.lower() in name.lower():
                    b |= code
                    break
        else:
            b |= int(banks) & 3
        return bytes([b])


class DurationsAdvertCodec:
    """Page 01h bytes 143-144: ModSelWaitTime mantissa/exponent (Table 8-47)
    and max DPDeinit/DPInit state durations (Table 8-48)."""

    def decode(self, raw, ctx):
        wait_exp, wait_man = raw[0] >> 5, raw[0] & 0x1F
        dp_deinit, dp_init = raw[1] >> 4, raw[1] & 0x0F
        wait = None if (wait_exp == 0 and wait_man == 0) else wait_man * (1 << wait_exp)
        value = {
            "modsel_wait_time_us": wait,
            "modsel_wait_time_raw": _hex(raw[:1]),
            "max_duration_dpinit": ctab.STATE_DURATION.get(dp_init, f"reserved ({dp_init:04b}b)"),
            "max_duration_dpdeinit": ctab.STATE_DURATION.get(dp_deinit, f"reserved ({dp_deinit:04b}b)"),
        }
        wait_disp = "no data" if wait is None else f"{wait} us"
        disp = (f"ModSelWait={wait_disp}; "
                f"DPInit {ctab.STATE_DURATION.get(dp_init, 'reserved')}; "
                f"DPDeinit {ctab.STATE_DURATION.get(dp_deinit, 'reserved')}")
        return value, disp, []

    def encode(self, value, size, ctx):
        if not isinstance(value, dict):
            return bytes.fromhex(str(value).replace(" ", ""))[:2].ljust(2, b"\x00")
        wait = value.get("modsel_wait_time_us")
        if wait is None:
            byte143 = 0
        else:
            wait = int(wait)
            if wait <= 0:
                raise CodecError("ModSelWaitTime must be a positive integer (us)")
            # smallest exponent e with mantissa m = wait >> e <= 31 and m*2^e == wait
            for exp in range(0, 8):
                man = wait >> exp
                if man <= 31 and (man << exp) == wait:
                    byte143 = (exp << 5) | man
                    break
            else:
                raise CodecError(f"ModSelWaitTime {wait} us not representable as m*2^e")
        def dur(key):
            v = value.get(key)
            if v is None:
                return 0
            if isinstance(v, int):
                return v & 0x0F
            for code, desc in ctab.STATE_DURATION.items():
                if str(v).lower() in desc.lower():
                    return code
            raise CodecError(f"unknown duration {v!r}")
        byte144 = (dur("max_duration_dpdeinit") << 4) | dur("max_duration_dpinit")
        return bytes([byte143, byte144])


class LinkLengthsCodec:
    """Page 01h bytes 132-137: supported fiber link lengths (CMIS Table 8-44)."""

    def decode(self, raw, ctx):
        mult = (0.1, 1.0, 10.0, None)
        idx = raw[0] >> 6
        base = raw[0] & 0x3F
        issues = []
        if idx == 3:
            smf = base * (50, 100, 200, 500)[(raw[5] >> 6) & 3]
        else:
            smf = base * mult[idx]
        value = {
            "smf_km": smf,
            "om5_m": raw[1] * 2,
            "om4_m": raw[2] * 2,
            "om3_m": raw[3] * 2,
            "om2_m": raw[4],
        }
        if idx == 0 and raw[5] != 0:
            issues.append("SMF multiplier extension byte 137 should be 0 when 01h:132 bits 7-6 != 11b")
        disp = (f"SMF {smf:g} km, OM5 {raw[1] * 2} m, OM4 {raw[2] * 2} m, "
                f"OM3 {raw[3] * 2} m, OM2 {raw[4]} m")
        return value, disp, issues

    def encode(self, value, size, ctx):
        raise CodecError("edit LinkLengths via raw byte patches (complex composite)")


class AppDescriptorsCodec:
    """Application Descriptor array, 4 bytes per entry (CMIS Table 8-22):
        [0] HostInterfaceID (SFF-8024 Table 4-5, FFh = end of list)
        [1] MediaInterfaceID (table selected by MediaType byte 85)
        [2] host lane count << 4 | media lane count
        [3] HostLaneAssignmentOptions bitmap (lanes 1-8)
    """

    def decode(self, raw, ctx):
        media_type = ctx.media_type()
        media_table = sff.MEDIA_TYPE_TO_TABLE.get(media_type)
        entries = []
        issues = []
        terminated_at = None
        for i in range(len(raw) // 4):
            host_id, media_id, counts, assign = raw[i * 4:i * 4 + 4]
            if terminated_at is not None:
                if any(raw[i * 4:i * 4 + 4]):
                    issues.append(
                        f"descriptor {i + 1} has data after the end-of-list marker "
                        f"at descriptor {terminated_at}")
                continue
            if host_id == 0xFF:
                terminated_at = i + 1
                continue
            host_name, host_status = sff.T4_5_HOST_ELECTRICAL.lookup(host_id)
            if host_status != "assigned" and host_status != "vendor":
                issues.append(f"descriptor {i + 1}: HostInterfaceID {host_id:02X}h "
                              f"is {host_status}")
            if media_table is not None:
                media_name, media_status = media_table.lookup(media_id)
            else:
                media_name, media_status = None, "unassigned"
                if media_id != 0:
                    issues.append(f"descriptor {i + 1}: MediaType byte 85 is "
                                  f"{media_type:02X}h; cannot decode MediaInterfaceID")
            if media_status not in ("assigned", "vendor") and media_id != 0:
                issues.append(f"descriptor {i + 1}: MediaInterfaceID {media_id:02X}h "
                              f"is {media_status}")
            host_lanes, media_lanes = counts >> 4, counts & 0x0F
            if host_lanes > 8:
                issues.append(f"descriptor {i + 1}: host lane count {host_lanes} "
                              f"is reserved (9-15)")
            if media_lanes > 8:
                issues.append(f"descriptor {i + 1}: media lane count {media_lanes} "
                              f"is reserved (9-15)")
            entries.append({
                "app_sel": i + 1,
                "host_electrical_id": host_id,
                "host_id_name": host_name,
                "media_interface_id": media_id,
                "media_id_name": media_name,
                "host_lane_count": host_lanes or None,       # 0 = defined by ID
                "media_lane_count": media_lanes or None,
                "host_lane_assignment_options": assign,
            })
        if terminated_at is None and len(raw) >= 4:
            tail = raw[-4:]
            if not any(tail):
                issues.append("no FFh end-of-list marker; last descriptor is "
                              "zero-filled rather than FFh")
        disp = (f"{len(entries)} application(s)" if entries else "no applications")
        if entries:
            names = []
            for e in entries:
                label = e["host_id_name"] or f"ID {e['host_electrical_id']:02X}h"
                names.append(label.split(" (")[0])
            disp = f"{len(entries)} app(s): " + "; ".join(names[:4])
            if len(names) > 4:
                disp += f"; +{len(names) - 4} more"
        return entries, disp, issues

    def encode(self, value, size, ctx):
        if not isinstance(value, list):
            raise CodecError("AppDescriptors value must be a list of descriptor dicts")
        if not value:
            return b"\xFF" * size
        out = bytearray()
        for i, entry in enumerate(value):
            if not isinstance(entry, dict):
                raise CodecError(f"descriptor {i + 1} must be a dict")
            if "host_electrical_id" not in entry:
                raise CodecError(f"descriptor {i + 1} missing host_electrical_id")
            raw_host = entry["host_electrical_id"]
            if isinstance(raw_host, str):
                code = sff.T4_5_HOST_ELECTRICAL.match_name(raw_host)
                host_id = code if code is not None else _parse_code(raw_host)
            else:
                host_id = _parse_code(raw_host)
            if not 0 <= host_id <= 0xFF:
                raise CodecError(f"descriptor {i + 1}: HostInterfaceID must fit one byte")
            if host_id == 0xFF:
                out += b"\xFF\xFF\xFF\xFF"
                continue
            media_id = _parse_code(entry.get("media_interface_id", 0))
            host_lanes = entry.get("host_lane_count") or 0
            media_lanes = entry.get("media_lane_count") or 0
            if not (0 <= host_lanes <= 8 and 0 <= media_lanes <= 8):
                raise CodecError(f"descriptor {i + 1}: lane counts must be 0..8")
            assign = _parse_code(entry.get("host_lane_assignment_options", 0))
            if not 0 <= assign <= 0xFF:
                raise CodecError(f"descriptor {i + 1}: lane assignment must fit one byte")
            out += bytes([host_id, media_id, (host_lanes << 4) | media_lanes, assign])
        if len(out) > size:
            raise CodecError(f"{len(value)} descriptors exceed the {size}-byte area")
        return bytes(out) + b"\xFF" * (size - len(out))


# =====================================================================
# nibble codecs (byte 60/61 etc.)
# =====================================================================

class ModuleSubtypeCodec:
    """Byte 60 bits 3-0: SFF-8024 transceiver subtype (CMIS Table 8-18)."""

    def decode(self, raw, ctx):
        code = raw[0] & 0x0F
        name, status = sff.T4_11_TRANSCEIVER_SUBTYPES.lookup(code)
        issues = [] if status == "assigned" else [f"module subtype {code:01X}h is {status}"]
        return code, name or f"Unassigned ({code:01X}h)", issues

    def encode(self, value, size, ctx):
        if isinstance(value, str):
            code = sff.T4_11_TRANSCEIVER_SUBTYPES.match_name(value)
            if code is None:
                code = _parse_code(value)
        else:
            code = _parse_code(value)
        if not 0 <= code <= 15:
            raise CodecError("module subtype is a 4-bit code (0..15)")
        return bytes([code & 0x0F])


class FiberFaceCodec:
    """Byte 61 bits 1-0: fiber face type (CMIS Table 8-18, SFF-8024 Table 4-12)."""

    def decode(self, raw, ctx):
        code = raw[0] & 0b11
        name, status = sff.T4_12_FIBER_FACE.lookup(code)
        issues = [] if status == "assigned" else [f"fiber face {code:02b}b is reserved"]
        return code, name or f"Reserved ({code:02b}b)", issues

    def encode(self, value, size, ctx):
        if isinstance(value, str):
            code = sff.T4_12_FIBER_FACE.match_name(value)
            if code is None:
                code = _parse_code(value)
        else:
            code = _parse_code(value)
        if not 0 <= code <= 3:
            raise CodecError("fiber face type is a 2-bit code")
        return bytes([code & 0b11])


class PasswordResultCodec:
    """Byte 42 bits 3-0 (CMIS Table 8-17)."""

    RESULTS = {
        0: "not supported (legacy before CMIS 5.3)",
        1: "module password entry/change accepted",
        2: "host password entry/change accepted",
        3: "password entry not accepted",
        8: "password validation in progress",
    }

    def decode(self, raw, ctx):
        code = raw[0] & 0x0F
        return code, self.RESULTS.get(code, f"reserved ({code:01X}h)"), []

    def encode(self, value, size, ctx):
        code = _parse_code(value)
        if code not in self.RESULTS:
            raise CodecError(f"password result code {code} is not defined")
        return bytes([code & 0x0F])


class CmisSmSupportCodec:
    """Byte 56: CMIS state machine support (CMIS Table 8-18)."""

    VALUES = {
        0: "undefined (legacy, before CMIS 5.3)",
        1: "no state machine supported (e.g. passive cable)",
        2: "MSM only (Resource Module or fixed transceiver)",
        3: "MSM + DPSM (programmable transceiver)",
        4: "MSM + DPSM + NPSM (Muxceiver)",
    }

    def decode(self, raw, ctx):
        code = raw[0]
        issues = [] if code in self.VALUES else [f"CmisSmSupport {code:02X}h is reserved"]
        return code, self.VALUES.get(code, f"Reserved ({code:02X}h)"), issues

    def encode(self, value, size, ctx):
        code = _parse_code(value)
        if code not in self.VALUES:
            raise CodecError(f"CmisSmSupport {code} not in 0..4")
        return bytes([code])


class ModuleFunctionTypeCodec:
    """Byte 57 (CMIS Table 8-18)."""

    VALUES = {0: "Transmission Module", 1: "ELSFP Resource Module"}

    def decode(self, raw, ctx):
        code = raw[0]
        if code in self.VALUES:
            return code, self.VALUES[code], []
        label = "custom" if code >= 128 else "reserved"
        return code, f"{label} ({code:02X}h)", [f"ModuleFunctionType is {label}"]

    def encode(self, value, size, ctx):
        code = _parse_code(value)
        return bytes([code & 0xFF])


class FaultCauseCodec:
    """Byte 41: ModuleFaultCause (CMIS Table 8-16)."""

    VALUES = {
        0: "No Fault detected (or field not supported)",
        1: "TEC runaway", 2: "Data memory corrupted",
        3: "Program memory corrupted", 4: "Transmitter fault",
        5: "Receiver fault", 6: "Temperature related fault",
    }

    def decode(self, raw, ctx):
        code = raw[0]
        if code in self.VALUES:
            return code, self.VALUES[code], []
        if 7 <= code <= 31 or code >= 64:
            return code, f"Reserved fault code ({code:02X}h)", [f"fault code {code} reserved"]
        return code, f"Custom fault code ({code:02X}h)", []

    def encode(self, value, size, ctx):
        return bytes([_parse_code(value) & 0xFF])


# =====================================================================
# registry
# =====================================================================

DECODERS = {}


def _register(name, codec):
    DECODERS[name] = codec


def codec_for(codec_spec):
    """Resolve a FieldDef.codec string to its codec instance."""
    if codec_spec.startswith("enum:"):
        key = codec_spec.split(":", 1)[1]
        if key not in ENUM_TABLES:
            raise KeyError(f"unknown enum table {key!r} (known: {sorted(ENUM_TABLES)})")
        return EnumCodec(ENUM_TABLES[key])
    if codec_spec not in DECODERS:
        raise KeyError(f"unknown codec {codec_spec!r} (known: {sorted(DECODERS)})")
    return DECODERS[codec_spec]


_register("uint8", UintCodec(1))
_register("uint16be", UintCodec(2))
_register("uint32be", UintCodec(4))
_register("sint16be", UintCodec(2, signed=True))
_register("hexbytes", HexBytesCodec())
_register("ascii", AsciiCodec())
_register("bitmap", BitmapCodec())
_register("temp16be", ScaledCodec(1 / 256, signed=True, fmt="{:.4g} degC"))
_register("vcc16be", ScaledCodec(1e-4, fmt="{:.4g} V"))
_register("power8", ScaledCodec(0.25, fmt="{:.4g} W"))
_register("wavelength16be", ScaledCodec(0.05, fmt="{:.4g} nm"))
_register("wtolerance16be", ScaledCodec(0.005, fmt="{:.4g} nm"))
_register("temp_s8", ScaledCodec(1, signed=True, fmt="{:.4g} degC"))
_register("propagation_delay", ScaledCodec(1e-8, fmt="{:.4g} s"))
_register("voltage_min8", ScaledCodec(0.02, fmt="{:.4g} V"))
_register("cdr_power8", ScaledCodec(0.01, fmt="{:.4g} W"))
_register("cmis_rev", CmisRevCodec())
_register("fw_version", FwVersionCodec())
_register("power_class", PowerClassCodec())
_register("cable_length", CableLengthCodec())
_register("oui", OuiCodec())
_register("datecode", DateCodeCodec())
_register("mgmt_characteristics", MgmtCharacteristicsCodec())
_register("module_state_byte", ModuleStateByteCodec())
_register("media_lane_unsupported", MediaLaneUnsupportedCodec())
_register("far_end_config", FarEndConfigCodec())
_register("supported_pages", SupportedPagesCodec())
_register("durations_advert", DurationsAdvertCodec())
_register("link_lengths", LinkLengthsCodec())
_register("appdescriptors", AppDescriptorsCodec())
_register("module_subtype", ModuleSubtypeCodec())
_register("fiber_face", FiberFaceCodec())
_register("password_result", PasswordResultCodec())
_register("cmis_sm_support", CmisSmSupportCodec())
_register("module_function_type", ModuleFunctionTypeCodec())
_register("fault_cause", FaultCauseCodec())


def decode_field(image, field_def, page_key=None):
    """Decode one field: returns a DecodedField.
    `page_key` names the page the field belongs to; required to read upper
    addresses unambiguously when several pages are stored (flat single-page
    images work without it)."""
    from .model import DecodedField

    if page_key is not None and field_def.offset >= 128 and page_key != (None, None):
        page = image.page_bytes(page_key)
        idx = field_def.offset - 128
        raw = page[idx: idx + field_def.size]
    else:
        raw = image.get(field_def.offset, field_def.size)
    codec = codec_for(field_def.codec)
    value, display, issues = codec.decode(raw, DecodeContext(image, field_def))
    return DecodedField(defn=field_def, raw=raw, value=value,
                        display=display, issues=list(issues))


def encode_value(image, field_def, value):
    """Encode a user-supplied value for a field (edit path)."""
    codec = codec_for(field_def.codec)
    return codec.encode(value, field_def.size, DecodeContext(image, field_def))
