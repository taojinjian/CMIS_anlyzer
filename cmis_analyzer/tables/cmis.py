"""CMIS 5.3 internal code tables, transcribed from doc/OIF-CMIS-05.3.pdf.

Source: OIF-CMIS-05.3 (September 2024), Chapter 8 memory map tables.
Table numbers match the spec. Runtime never reads the PDF.
"""

from . import EnumTable

# ---------------------------------------------------------------- Table 8-20
# Media Type Encodings (byte 85). Selects which SFF-8024 table interprets the
# MediaInterfaceID bytes of the Application Descriptors.
MEDIA_TYPE = EnumTable(
    name="Media Type",
    spec="CMIS 5.3 Table 8-20",
    values={
        0x00: "Undefined",
        0x01: "Optical Interfaces: MMF",
        0x02: "Optical Interfaces: SMF",
        0x03: "Passive and Linear Active Copper Cables",
        0x04: "Active Cables",
        0x05: "BASE-T",
    },
    reserved_ranges=((0x06, 0x3F), (0x90, 0xFF)),
    vendor_ranges=((0x40, 0x8F),),
)

# ---------------------------------------------------------------- Table 8-7
# Module State Encodings (byte 3, bits 3-1).
MODULE_STATE = EnumTable(
    name="Module State",
    spec="CMIS 5.3 Table 8-7",
    values={
        0b001: "ModuleLowPwr",
        0b010: "ModulePwrUp",
        0b011: "ModuleReady",
        0b100: "ModulePwrDn",
        0b101: "ModuleFault",
    },
    reserved_ranges=((0b000, 0b000), (0b110, 0b111)),
)

# ---------------------------------------------------------------- Table 8-40
# Media Interface Technology encodings (byte 212).
MEDIA_INTERFACE_TECHNOLOGY = EnumTable(
    name="Media Interface Technology",
    spec="CMIS 5.3 Table 8-40",
    values={
        0x00: "850 nm VCSEL",
        0x01: "1310 nm VCSEL",
        0x02: "1550 nm VCSEL",
        0x03: "1310 nm FP laser",
        0x04: "1310 nm DFB laser",
        0x05: "1550 nm DFB laser",
        0x06: "1310 nm EML",
        0x07: "1550 nm EML",
        0x08: "Others",
        0x09: "1490 nm DFB laser",
        0x0A: "Copper cable, passive, unequalized",
        0x0B: "Copper cable, passive, equalized",
        0x0C: "Copper cable with near and far end limiting active equalizers",
        0x0D: "Copper cable with far end limiting active equalizers",
        0x0E: "Copper cable with near end limiting active equalizers",
        0x0F: "Copper cable with linear active equalizers (deprecated)",
        0x10: "C-band tunable laser",
        0x11: "L-band tunable laser",
        0x12: "Copper cable with near end and far end linear active equalizers",
        0x13: "Copper cable with far end linear active equalizers",
        0x14: "Copper cable with near end linear active equalizers",
    },
    reserved_ranges=((0x15, 0xFF),),
)

# ---------------------------------------------------------------- Table 8-31
# Module Power Class (byte 200, bits 7-5).
POWER_CLASS = {
    0b000: "Power class 1",
    0b001: "Power class 2",
    0b010: "Power class 3",
    0b011: "Power class 4",
    0b100: "Power class 5",
    0b101: "Power class 6",
    0b110: "Power class 7",
    0b111: "Power class 8",
}

# ---------------------------------------------------------------- Table 8-37/38
# Far End Configuration (byte 211, bits 4-0) - homogeneous breakout subset;
# heterogeneous codes are in spec Table 8-38 (decoded as raw codes here).
FAR_END_CONFIGURATION = {
    0: "Undefined. Module with detachable media",
    1: "1-lane modules (connectors)",
    2: "8-lane modules (connectors)",
    3: "4-lane modules (connectors)",
    12: "2-lane modules (connectors)",
    27: "Far End break out with 16-lane connector(s)",
    31: "Custom",
}

# ---------------------------------------------------------------- Table 8-48
# State Duration Encoding (used by Page 01h bytes 143-144 nibbles).
STATE_DURATION = {
    0b0000: "Tstate < 1 ms",
    0b0001: "1 ms <= Tstate < 5 ms",
    0b0010: "5 ms <= Tstate < 10 ms",
    0b0011: "10 ms <= Tstate < 50 ms",
    0b0100: "50 ms <= Tstate < 100 ms",
    0b0101: "100 ms <= Tstate < 500 ms",
    0b0110: "500 ms <= Tstate < 1 s",
    0b0111: "1 s <= Tstate < 5 s",
    0b1000: "5 s <= Tstate < 10 s",
    0b1001: "10 s <= Tstate < 1 min",
    0b1010: "1 min <= Tstate < 5 min",
    0b1011: "5 min <= Tstate < 10 min",
    0b1100: "10 min <= Tstate < 50 min",
    0b1101: "Tstate >= 50 min",
}

# ---------------------------------------------------------------- Bit maps
# Byte 2 - Management Characteristics (Table 8-5).
BYTE2_BITS = {
    7: ("MemoryModel", {0: "Paged memory (Pages 00h-02h, 10h-11h supported)",
                         1: "Flat memory (Page 00h supported only)"}),
    6: ("SteppedConfigOnly", {0: "all reconfiguration types supported",
                               1: "step-by-step reconfiguration only"}),
    (5, 2): ("MciMaxSpeed", None),   # decoded by MciMaxSpeed codec
    (1, 0): ("AutoCommissioning", None),
}

# MCI max speed decode differs for I2C vs SPI; store both (Table 8-5).
MCI_I2C_SPEED = {
    0: "up to 400 kHz",
    1: "up to 1 MHz",
    2: "up to 3.4 MHz",
}
MCI_SPI_SPEED = {
    0: "up to 1 MHz", 1: "up to 2 MHz", 2: "up to 4 MHz", 3: "up to 8 MHz",
    4: "up to 12 MHz", 5: "up to 16 MHz", 6: "up to 20 MHz", 7: "up to 30 MHz",
    8: "up to 40 MHz", 9: "up to 50 MHz",
}

# Page 01h byte 142 - Supported Pages bitmap (Table 8-46).
SUPPORTED_PAGES_BITS = {
    7: "NetworkPathPagesSupported (Page 16h)",
    6: "VDMPagesSupported (Pages 20h-2Fh)",
    5: "DiagnosticPagesSupported (Pages 13h-14h)",
    4: "CoherentPagesSupported (Pages 30h-4Fh)",
    3: "CmisFfSupported (Page 05h)",
    2: "Page03hSupported (User Page 03h)",
    (1, 0): "BanksSupported",
}
BANKS_SUPPORTED = {
    0b00: "Bank 0 supported (8 lanes)",
    0b01: "Banks 0 and 1 supported (16 lanes)",
    0b10: "Banks 0-3 supported (32 lanes)",
    0b11: "Reserved",
}
