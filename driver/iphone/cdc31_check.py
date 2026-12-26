"""Read-only checker for the CEProbe 6.31 UsbCdcDriver.dll system report."""
HEADER = "CEProbe 6.31 / WinCE UsbCdcDriver & USB Registry Check"
SUMMARY_KEYS = (
    "summary31", "cdcFile", "serialFile", "ncmFile", "ndisFile", "tcpip6File",
    "cdcPeOk", "cdcModMode", "cdcImportNdis", "cdcImportUsbd",
    "cdcExpUsbAttach", "cdcExpDriverEntry", "cdcExpCom", "cdcExpCdc",
    "cdcKwNdis", "cdcKwNcm", "cdcKwSerial",
    "serPeOk", "serModMode", "serImportNdis", "serExpUsbAttach", "serExpCom",
)
BOOL_KEYS = (
    "summary31", "cdcFile", "serialFile", "ncmFile", "ndisFile", "tcpip6File",
    "cdcPeOk", "cdcImportNdis", "cdcImportUsbd", "cdcExpUsbAttach",
    "cdcExpDriverEntry", "cdcExpCom", "cdcExpCdc",
    "serPeOk", "serImportNdis", "serExpUsbAttach", "serExpCom",
)
COUNT_KEYS = ("cdcModMode", "cdcKwNdis", "cdcKwNcm", "cdcKwSerial", "serModMode")
BAD = "CDC31_INCOMPLETE", {}


def registry_evidence(lines):
    """Count only observed bindings of the target DLL, never report registry strings."""
    sections = ('[Registry: USB ClientDrivers & LoadClients]', '[Registry: Comm NDIS/CDC/USB]',
                '[DLL Inspection]')
    if any(lines.count(s) != 1 for s in sections):
        return {}
    start, comm, end = map(lines.index, sections)
    if not start < comm < end:
        return {}
    keys = {}
    values = None
    for line in lines[start + 1:end]:
        if line.startswith('KEY HKLM\\') and ' openErr=' not in line:
            path = line[9:].casefold()
            values = keys.setdefault(path, {})
        elif values is not None and line.startswith('  val '):
            name, _, value = line[6:].casefold().partition(' sz=')
            if name in ('dll', 'imagepath', 'group', 'prefix') and value:
                values[name] = value
        else:
            values = None
    target = ('usbcdcdriver.dll', r'\windows\usbcdcdriver.dll')
    client = keys.get(r'drivers\usb\clientdrivers\tcdc\cdc_class', {})
    rules = [key.split('\\') for key, vals in keys.items()
             if key.startswith('drivers\\usb\\loadclients\\') and vals.get('dll') in target]
    return {
        'cdcTcdcPrefixSeen': int(client.get('dll') in target and client.get('prefix') == 'cdc'),
        'cdcRulesSeen': len(rules),
        'cdcAppleRulesSeen': sum(r[3].split('_')[0] == '1452' for r in rules),
        'cdcNcmRulesSeen': sum(len(r) >= 7 and r[5] == '2_13_0' for r in rules),
        'cdcNdisImagesSeen': sum(k.startswith('comm\\') and v.get('group') == 'ndis'
                                 and v.get('imagepath') in target for k, v in keys.items()),
    }


def evaluate(text):
    clean = text.lstrip("﻿")
    lines = clean.splitlines()
    if len(lines) < 3 or lines[0] != HEADER or lines[-1] != "[END]":
        return BAD
    if sum(s.strip() == "[END]" for s in lines) != 1:
        return BAD
    try:
        si = lines.index("[Summary]")
    except ValueError:
        return BAD
    if si == 0 or si > len(lines) - 5:
        return BAD
    data = {}
    for line in lines[si + 1:]:
        if not line.strip() or line.startswith("Read-only ") or line == "[END]":
            continue
        for token in line.split():
            if "=" not in token:
                return BAD
            key, _, value = token.partition("=")
            if key in data or key not in SUMMARY_KEYS or not value.isdecimal() or len(value) > 12:
                return BAD
            data[key] = int(value)
    if set(data) != set(SUMMARY_KEYS):
        return BAD
    for key in BOOL_KEYS:
        if data[key] not in (0, 1):
            return BAD
    if data["summary31"] != 1 or data["cdcModMode"] > 2 or data["serModMode"] > 2:
        return BAD
    for key in ("cdcKwNdis", "cdcKwNcm", "cdcKwSerial"):
        if data[key] > 1000000:
            return BAD
    if data["cdcFile"] == 0 and any((
        data["cdcPeOk"], data["cdcImportNdis"], data["cdcImportUsbd"],
        data["cdcExpUsbAttach"], data["cdcExpDriverEntry"],
        data["cdcExpCom"], data["cdcExpCdc"],
        data["cdcKwNdis"], data["cdcKwNcm"], data["cdcKwSerial"])):
        return BAD
    if data["cdcFile"] == 1 and "-- DLL: \\Windows\\UsbCdcDriver.dll --" not in lines:
        return BAD
    if data["serialFile"] == 1 and "-- DLL: \\Windows\\UsbSerialDriver.dll --" not in lines:
        return BAD
    if data["cdcFile"] == 0:
        return "CDC31_MISSING", data
    ndis = bool(data["cdcImportNdis"] or data["cdcKwNdis"])
    ncm = bool(data["cdcKwNcm"])
    serial = bool(data["cdcExpCom"] or data["cdcExpCdc"] or data["cdcKwSerial"])
    if ndis and serial:
        return "CDC31_NDIS_SERIAL_HINT", data
    if ndis:
        return "CDC31_NDIS", data
    if ncm and serial:
        return "CDC31_NCM_SERIAL_HINT", data
    if ncm:
        return "CDC31_NCM_HINT", data
    if serial:
        return "CDC31_SERIAL", data
    return "CDC31_INCONCLUSIVE", data