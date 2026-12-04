"""Declarative field/page registry - the heart of the tool.

Every CMIS memory page is a PageDef: a tuple of FieldDef plus its checksum
rules. Adding support for a new page (Page 01h, banked pages 10h/11h, VDM
pages...) means adding data here - no engine changes.

Offsets are absolute CMIS byte addresses exactly as printed in the spec
tables: 0-127 = Lower Memory, 128-255 = the selected upper page.
"""

from .model import ChecksumRule, FieldDef, PageDef

LOWER_KEY = (None, None)
PAGE_00 = (0x00, None)
PAGE_01 = (0x01, None)

_T8_4 = "CMIS 5.3 Table 8-4"
_T8_26 = "CMIS 5.3 Table 8-26"
_T8_42 = "CMIS 5.3 Table 8-42"

# =====================================================================
# Lower Memory (CMIS 5.3 section 8.2) - no checksum per spec
# =====================================================================
LOWER_FIELDS = (
    FieldDef("Identifier", 0, 1, "enum:sff8024.t4_1",
             spec="CMIS 5.3 Table 8-5 / SFF-8024 Table 4-1"),
    FieldDef("CmisRevision", 1, 1, "cmis_rev", spec="CMIS 5.3 Table 8-5"),
    FieldDef("ManagementCharacteristics", 2, 1, "mgmt_characteristics",
             spec="CMIS 5.3 Table 8-5"),
    FieldDef("GlobalStatus", 3, 1, "module_state_byte",
             spec="CMIS 5.3 Table 8-6/8-7"),
    FieldDef("FlagsSummaryBank0", 4, 1, "bitmap", spec=f"{_T8_4} 8.2.3"),
    FieldDef("FlagsSummaryBank1", 5, 1, "bitmap", spec=f"{_T8_4} 8.2.3"),
    FieldDef("FlagsSummaryBank2", 6, 1, "bitmap", spec=f"{_T8_4} 8.2.3"),
    FieldDef("FlagsSummaryBank3", 7, 1, "bitmap", spec=f"{_T8_4} 8.2.3"),
    FieldDef("ModuleFlags1", 8, 1, "bitmap", spec="CMIS 5.3 Table 8-9"),
    FieldDef("ModuleFlagsTempVcc", 9, 1, "bitmap", spec="CMIS 5.3 Table 8-9"),
    FieldDef("ModuleFlagsAux12", 10, 1, "bitmap", spec="CMIS 5.3 Table 8-9"),
    FieldDef("ModuleFlagsAux3Custom", 11, 1, "bitmap", spec="CMIS 5.3 Table 8-9"),
    FieldDef("ModuleFlagsReserved", 12, 1, "hexbytes", spec="CMIS 5.3 Table 8-9"),
    FieldDef("CustomModuleFlags", 13, 1, "hexbytes", spec="CMIS 5.3 Table 8-9"),
    FieldDef("Temperature", 14, 2, "temp16be", unit="degC",
             spec="CMIS 5.3 Table 8-10"),
    FieldDef("Vcc", 16, 2, "vcc16be", unit="V", spec="CMIS 5.3 Table 8-10"),
    FieldDef("Aux1MonValue", 18, 2, "sint16be", spec="CMIS 5.3 Table 8-10"),
    FieldDef("Aux2MonValue", 20, 2, "sint16be", spec="CMIS 5.3 Table 8-10"),
    FieldDef("Aux3MonValue", 22, 2, "sint16be", spec="CMIS 5.3 Table 8-10"),
    FieldDef("CustomMonValue", 24, 2, "hexbytes", spec="CMIS 5.3 Table 8-10"),
    FieldDef("ModuleControls1", 26, 1, "bitmap", spec=f"{_T8_4} 8.2.6"),
    FieldDef("ModuleControls2", 27, 1, "bitmap", spec=f"{_T8_4} 8.2.6"),
    FieldDef("ModuleControls3", 28, 1, "bitmap", spec=f"{_T8_4} 8.2.6"),
    FieldDef("ModuleControls4", 29, 1, "bitmap", spec=f"{_T8_4} 8.2.6"),
    FieldDef("ModuleControls5", 30, 1, "bitmap", spec=f"{_T8_4} 8.2.6"),
    FieldDef("ModuleMasks1", 31, 1, "bitmap", spec=f"{_T8_4} 8.2.7"),
    FieldDef("ModuleMasks2", 32, 1, "bitmap", spec=f"{_T8_4} 8.2.7"),
    FieldDef("ModuleMasks3", 33, 1, "bitmap", spec=f"{_T8_4} 8.2.7"),
    FieldDef("ModuleMasks4", 34, 1, "bitmap", spec=f"{_T8_4} 8.2.7"),
    FieldDef("ModuleMasks5", 35, 1, "bitmap", spec=f"{_T8_4} 8.2.7"),
    FieldDef("ModuleMasks6", 36, 1, "bitmap", spec=f"{_T8_4} 8.2.7"),
    FieldDef("CdbCommandStatus", 37, 2, "hexbytes", spec=f"{_T8_4} 8.2.8"),
    FieldDef("FirmwareRevActive", 39, 2, "fw_version",
             spec="CMIS 5.3 Table 8-15"),
    FieldDef("ModuleFaultCause", 41, 1, "fault_cause",
             spec="CMIS 5.3 Table 8-16"),
    FieldDef("MiscStatusPassword", 42, 1, "password_result",
             spec="CMIS 5.3 Table 8-17"),
    FieldDef("MiscStatusReserved", 43, 3, "hexbytes", spec="CMIS 5.3 Table 8-17"),
    FieldDef("Reserved46_55", 46, 10, "hexbytes", spec="CMIS 5.3 Table 8-4"),
    FieldDef("CmisSmSupport", 56, 1, "cmis_sm_support", spec="CMIS 5.3 Table 8-18"),
    FieldDef("ModuleFunctionType", 57, 1, "module_function_type",
             spec="CMIS 5.3 Table 8-18"),
    FieldDef("Reserved58_59", 58, 2, "hexbytes", spec="CMIS 5.3 Table 8-18"),
    FieldDef("SFF8024ModuleSubtype", 60, 1, "module_subtype",
             spec="CMIS 5.3 Table 8-18 / SFF-8024 Table 4-11"),
    FieldDef("SFF8024FiberFaceType", 61, 1, "fiber_face",
             spec="CMIS 5.3 Table 8-18 / SFF-8024 Table 4-12"),
    FieldDef("LowPowerRestrictions", 62, 1, "bitmap",
             spec="CMIS 5.3 Table 8-19"),
    FieldDef("Reserved63", 63, 1, "hexbytes", spec="CMIS 5.3 Table 8-18"),
    FieldDef("CustomPciArea", 64, 21, "hexbytes",
             spec="CMIS 5.3 Table 8-4 (PCI-SIG coordinated)"),
    FieldDef("MediaType", 85, 1, "enum:cmis.media_type",
             spec="CMIS 5.3 Table 8-20/8-21"),
    FieldDef("AppDescriptors", 86, 32, "appdescriptors",
             spec="CMIS 5.3 Table 8-22/8-23"),
    FieldDef("PasswordChangeEntry", 118, 4, "hexbytes",
             spec="CMIS 5.3 8.2.14"),
    FieldDef("PasswordEntry", 122, 4, "hexbytes", spec="CMIS 5.3 8.2.14"),
    FieldDef("BankSelect", 126, 1, "uint8", spec="CMIS 5.3 8.2.15"),
    FieldDef("PageSelect", 127, 1, "uint8", spec="CMIS 5.3 8.2.15"),
)

# =====================================================================
# Page 00h (CMIS 5.3 section 8.3) - checksum over 128..221 at byte 222
# =====================================================================
PAGE00_FIELDS = (
    FieldDef("IdentifierCopy", 128, 1, "enum:sff8024.t4_1",
             spec="CMIS 5.3 Table 8-27 (must equal byte 0)"),
    FieldDef("VendorName", 129, 16, "ascii", spec="CMIS 5.3 Table 8-28"),
    FieldDef("VendorOUI", 145, 3, "oui", spec="CMIS 5.3 Table 8-28"),
    FieldDef("VendorPN", 148, 16, "ascii", spec="CMIS 5.3 Table 8-28"),
    FieldDef("VendorRev", 164, 2, "ascii", spec="CMIS 5.3 Table 8-28"),
    FieldDef("VendorSN", 166, 16, "ascii", spec="CMIS 5.3 Table 8-28"),
    FieldDef("DateCode", 182, 8, "datecode", spec="CMIS 5.3 Table 8-29",
             note="YYMMDD + 2-char lot code"),
    FieldDef("CLEICode", 190, 10, "ascii", spec="CMIS 5.3 Table 8-30"),
    FieldDef("ModulePowerClass", 200, 1, "power_class",
             spec="CMIS 5.3 Table 8-31"),
    FieldDef("MaxPower", 201, 1, "power8", unit="W",
             spec="CMIS 5.3 Table 8-31"),
    FieldDef("CableAssemblyLinkLength", 202, 1, "cable_length", unit="m",
             spec="CMIS 5.3 Table 8-32"),
    FieldDef("ConnectorType", 203, 1, "enum:sff8024.t4_3",
             spec="CMIS 5.3 Table 8-33 / SFF-8024 Table 4-3"),
    FieldDef("Attenuation5GHz", 204, 1, "uint8", unit="dB",
             spec="CMIS 5.3 Table 8-34"),
    FieldDef("Attenuation7GHz", 205, 1, "uint8", unit="dB",
             spec="CMIS 5.3 Table 8-34"),
    FieldDef("Attenuation12p9GHz", 206, 1, "uint8", unit="dB",
             spec="CMIS 5.3 Table 8-34"),
    FieldDef("Attenuation25p8GHz", 207, 1, "uint8", unit="dB",
             spec="CMIS 5.3 Table 8-34"),
    FieldDef("Attenuation53p1GHz", 208, 1, "uint8", unit="dB",
             spec="CMIS 5.3 Table 8-34"),
    FieldDef("Reserved209", 209, 1, "hexbytes", spec="CMIS 5.3 Table 8-34"),
    FieldDef("MediaLaneInformation", 210, 1, "media_lane_unsupported",
             spec="CMIS 5.3 Table 8-35"),
    FieldDef("FarEndConfiguration", 211, 1, "far_end_config",
             spec="CMIS 5.3 Table 8-36..8-38"),
    FieldDef("MediaInterfaceTechnology", 212, 1, "enum:cmis.media_interface_technology",
             spec="CMIS 5.3 Table 8-39/8-40"),
    FieldDef("MCIAdvertisement", 213, 2, "hexbytes",
             spec="CMIS 5.3 Table 8-41 (SPIMCI only)"),
    FieldDef("Reserved215_220", 215, 6, "hexbytes", spec="CMIS 5.3 Table 8-26"),
    FieldDef("CustomByte221", 221, 1, "hexbytes", spec="CMIS 5.3 Table 8-26"),
    FieldDef("PageChecksum", 222, 1, "uint8",
             spec="CMIS 5.3 8.3.11 (sum of bytes 128-221)"),
    FieldDef("CustomInfoArea", 223, 33, "hexbytes",
             spec="CMIS 5.3 8.3.12 (vendor non-volatile)"),
)

# =====================================================================
# Page 01h (CMIS 5.3 section 8.4) - checksum over 130..254 at byte 255
# (bytes 128-129, the inactive firmware revision, are excluded by design)
# =====================================================================
PAGE01_FIELDS = (
    FieldDef("InactiveFirmwareRev", 128, 2, "fw_version",
             spec="CMIS 5.3 Table 8-43 (excluded from page checksum)",
             note="excluded from checksum"),
    FieldDef("HardwareRevision", 130, 2, "fw_version", spec="CMIS 5.3 Table 8-43"),
    FieldDef("SupportedLinkLengths", 132, 6, "link_lengths",
             spec="CMIS 5.3 Table 8-44"),
    FieldDef("NominalWavelength", 138, 2, "wavelength16be", unit="nm",
             spec="CMIS 5.3 Table 8-45"),
    FieldDef("WavelengthTolerance", 140, 2, "wtolerance16be", unit="nm",
             spec="CMIS 5.3 Table 8-45"),
    FieldDef("SupportedPages", 142, 1, "supported_pages",
             spec="CMIS 5.3 Table 8-46"),
    FieldDef("DurationsAdvertisement", 143, 2, "durations_advert",
             spec="CMIS 5.3 Table 8-47/8-48"),
    FieldDef("ModuleCharacteristics", 145, 10, "hexbytes",
             spec="CMIS 5.3 Table 8-49"),
    FieldDef("SupportedControls", 155, 2, "hexbytes", spec="CMIS 5.3 Table 8-50"),
    FieldDef("SupportedFlags", 157, 2, "hexbytes", spec="CMIS 5.3 Table 8-51"),
    FieldDef("SupportedMonitors", 159, 2, "hexbytes", spec="CMIS 5.3 Table 8-52"),
    FieldDef("SupportedSignalIntegrity", 161, 2, "hexbytes",
             spec="CMIS 5.3 Table 8-53"),
    FieldDef("SupportedCdb", 163, 4, "hexbytes", spec="CMIS 5.3 8.4.11"),
    FieldDef("AdditionalDurations", 167, 3, "hexbytes", spec="CMIS 5.3 8.4.12"),
    FieldDef("Reserved170_174", 170, 5, "hexbytes", spec="CMIS 5.3 Table 8-42"),
    FieldDef("NormalizedAppDescSupport", 175, 1, "bitmap",
             spec="CMIS 5.3 8.4.13"),
    FieldDef("MediaLaneAdvertising", 176, 15, "hexbytes", spec="CMIS 5.3 8.4.14"),
    FieldDef("CustomArea01", 191, 32, "hexbytes", spec="CMIS 5.3 Table 8-42"),
    FieldDef("AppDescriptorsExt", 223, 28, "appdescriptors",
             spec="CMIS 5.3 Table 8-59 (7 additional descriptors)"),
    FieldDef("MiscAdvertisements", 251, 4, "hexbytes", spec="CMIS 5.3 8.4.16"),
    FieldDef("PageChecksum01", 255, 1, "uint8",
             spec="CMIS 5.3 Table 8-42 (sum of bytes 130-254)"),
)

# =====================================================================
# registry assembly
# =====================================================================
PAGE_REGISTRY = {
    LOWER_KEY: PageDef(LOWER_KEY, "lower_memory", LOWER_FIELDS, (),
                        "CMIS 5.3 8.2 Lower Memory (bytes 0-127)"),
    PAGE_00: PageDef(PAGE_00, "page_00h", PAGE00_FIELDS,
                     (ChecksumRule(128, 221, 222, "CMIS 5.3 8.3.11"),),
                     "CMIS 5.3 8.3 Page 00h (Administrative Information)"),
    PAGE_01: PageDef(PAGE_01, "page_01h", PAGE01_FIELDS,
                     (ChecksumRule(130, 254, 255, "CMIS 5.3 Table 8-42"),),
                     "CMIS 5.3 8.4 Page 01h (Advertising)"),
}


def page_key_by_name(name):
    """'lower_memory' | 'page_00h' | 'page_01h' -> key, or None."""
    for key, pdef in PAGE_REGISTRY.items():
        if pdef.name == name:
            return key
    return None


def find_field(name, page_key=None):
    """Resolve a field name to (PageDef, FieldDef); unique names only.
    Returns (pdef, fdef) or raises KeyError."""
    hits = []
    for key, pdef in PAGE_REGISTRY.items():
        if page_key is not None and key != page_key:
            continue
        for fdef in pdef.fields:
            if fdef.name.lower() == str(name).lower():
                hits.append((pdef, fdef))
    if not hits:
        raise KeyError(f"unknown field {name!r}")
    if len(hits) > 1:
        names = sorted({p.name for p, _ in hits})
        raise KeyError(f"field name {name!r} is ambiguous across pages {names}; "
                       f"specify --page")
    return hits[0]
