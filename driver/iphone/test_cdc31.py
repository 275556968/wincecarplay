"""Unicorn ARM checks for the standalone read-only CEProbe 6.31 inspector."""
import struct
import sys
from pathlib import Path

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_SP

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from test_decode import make_synthetic_pe  # noqa: E402

EXE = ROOT / "release/CEProbe/IPCDC31.EXE"


def make_files(scenario):
    ndis = make_synthetic_pe(
        exports=["USBDeviceAttach", "DriverEntry", "COM_Init"],
        imports=[("COREDLL.dll", ["CloseHandle"]), ("NDIS.dll", ["NdisMRegisterMiniport", "NdisInitializeWrapper"])],
    )
    serial = make_synthetic_pe(
        exports=["USBDeviceAttach", "DriverEntry", "COM_Init", "COM_Open", "COM_Read", "COM_Write", "CDC_Init"],
        imports=[("COREDLL.dll", ["CloseHandle"]), ("USBD.dll", ["USBDeviceAttach"])],
    )
    ncm = make_synthetic_pe(
        exports=["USBDeviceAttach", "DriverEntry", "NCM_Init"],
        imports=[("COREDLL.dll", ["CloseHandle"])],
    ) + b"\0" * 32 + b"RNDIS Ethernet USBCDCNCM CDC_NCM\0"
    files = {
        "\\Windows\\UsbCdcDriver.dll": serial,
        "\\Windows\\UsbSerialDriver.dll": serial,
        "\\Windows\\rndisfn.dll": make_synthetic_pe(exports=["DriverEntry"], imports=[("NDIS.dll", ["NdisMRegisterMiniport"])]),
        "\\Windows\\ndis.dll": make_synthetic_pe(exports=["NdisMRegisterMiniport"], imports=[("COREDLL.dll", ["CloseHandle"])]),
        "\\Windows\\tcpip6.dll": make_synthetic_pe(exports=["DriverEntry"], imports=[("COREDLL.dll", ["CloseHandle"])]),
    }
    if scenario == "serial_only":
        files["\\Windows\\ndis.dll"] = make_synthetic_pe(exports=["X"], imports=[("COREDLL.dll", ["CloseHandle"])])
    elif scenario == "ncm_hint":
        files["\\Windows\\UsbCdcDriver.dll"] = ncm
    elif scenario == "ndis_serial":
        files["\\Windows\\UsbCdcDriver.dll"] = ndis
    elif scenario == "rom_serial":
        files["\\Windows\\UsbCdcDriver.dll"] = serial
    elif scenario == "missing":
        files.pop("\\Windows\\UsbCdcDriver.dll")
    return files


def make_registry():
    return {
        0x80000002: {
            "Drivers\\USB\\ClientDrivers": {"_subkeys": ["CDC", "TCDC", "Mass_Storage_Class"]},
            "Drivers\\USB\\ClientDrivers\\CDC": {"_subkeys": ["USB"], "DLL": "usbcdc.dll", "Prefix": "CDC", "Order": 1},
            "Drivers\\USB\\ClientDrivers\\CDC\\USB": {"Dll": "usbcdc.dll", "FriendlyName": "USB CDC"},
            "Drivers\\USB\\ClientDrivers\\TCDC": {"DLL": "tcdc.dll", "Prefix": "TCD"},
            "Drivers\\USB\\LoadClients": {"_subkeys": ["1452", "Default"]},
            "Drivers\\USB\\LoadClients\\1452": {"_subkeys": ["Default"]},
            "Drivers\\USB\\LoadClients\\1452\\Default": {"_subkeys": ["Default"]},
            "Drivers\\USB\\LoadClients\\1452\\Default\\Default": {"DLL": "usbcdc.dll"},
            "Comm": {"_subkeys": ["USBCDCNCM", "Tcpip6", "NdisPower"]},
            "Comm\\Tcpip6": {"_subkeys": ["Parms"], "Enabled": 1},
            "Comm\\Tcpip6\\Parms": {"DisabledComponents": 0},
            "Comm\\USBCDCNCM": {"ImagePath": "usbcdcncm.dll", "Enabled": 1},
        }
    }


def run(scenario, base):
    pe = pefile.PE(str(EXE))
    assert pe.FILE_HEADER.Machine == 0x1C0 and pe.OPTIONAL_HEADER.Subsystem == 9
    assert len(pe.DIRECTORY_ENTRY_IMPORT) == 1 and pe.DIRECTORY_ENTRY_IMPORT[0].dll.lower() == b"coredll.dll"
    if base != pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)
    size = pe.OPTIONAL_HEADER.SizeOfImage
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.mem_map(base, size)
    cpu.mem_write(base, pe.get_memory_mapped_image())
    api, end = 0x300000, 0x300FF0
    cpu.mem_map(api, 0x1000)
    cpu.mem_map(0x200000, 0x10000)
    cpu.reg_write(UC_ARM_REG_SP, 0x20FFF0)
    cpu.reg_write(UC_ARM_REG_LR, end)

    calls = {}
    def stub(symbol):
        addr = api + 4 * len(calls)
        calls[addr] = symbol
        cpu.mem_write(addr, struct.pack("<I", 0xE12FFF1E))
        return addr

    for s in pe.DIRECTORY_ENTRY_IMPORT[0].imports:
        cpu.mem_write(s.address, struct.pack("<I", stub(s.name.decode())))
    optional = [
        "FlushFileBuffers", "LoadLibraryExW", "FreeLibrary",
        "RegOpenKeyExW", "RegEnumKeyExW", "RegEnumValueW", "RegQueryValueExW", "RegCloseKey",
    ]
    opt = {s: stub(s) for s in optional}

    state = dict(err=0, out_handle=None, out_buf=bytearray(), attempts=[], handles={}, next=100,
                 reg={}, reg_next=300, loaded={}, boxes=[])
    files = make_files(scenario)
    registry = make_registry()
    exe_path = ("\\Windows\\" if scenario == "wrongdir" else "\\USB Disk\\CEProbe\\") + "IPCDC31.EXE"
    if not exe_path.startswith("\\USB Disk\\CEProbe\\"):
        pass

    def read_wstr(ptr):
        b = bytearray()
        for i in range(1024):
            ch = cpu.mem_read(ptr + 2 * i, 2)
            if ch == b"\0\0":
                return b.decode("utf-16le")
            b += ch
        raise AssertionError("unterminated UTF-16 string")

    def write_wstr(ptr, text):
        cpu.mem_write(ptr, (text + "\0").encode("utf-16le"))

    def write_u32(ptr, value):
        cpu.mem_write(ptr, struct.pack("<I", value & 0xFFFFFFFF))

    def ci_get(table, key):
        for k, v in table.items():
            if k.lower() == key.lower():
                return v
        return None

    def hook(u, addr, sz, _):
        name = calls[addr]
        a, b, c, d = (u.reg_read(UC_ARM_REG_R0 + i) for i in range(4))
        sp = u.reg_read(UC_ARM_REG_SP)
        e, f, g = struct.unpack("<3I", u.mem_read(sp, 12))
        ret = 1
        if name == "MessageBoxW":
            state["boxes"].append(read_wstr(b))
        elif name == "GetModuleFileNameW":
            write_wstr(b, exe_path)
            ret = len(exe_path)
        elif name == "GetVersionExW":
            u.mem_write(a, struct.pack("<5I", 276, 6, 0, 2900, 0))
        elif name == "GetSystemInfo":
            u.mem_write(a, struct.pack("<HH7IHH", 12, 0, 4096, 0, 0x10000, 0, 1, 4, 0, 5, 1))
        elif name == "GlobalMemoryStatus":
            u.mem_write(a, struct.pack("<8I", 32, 0, 256 << 20, 128 << 20, 0, 0, 0, 0))
        elif name == "GetSystemMetrics":
            ret = 800 if a == 0 else 480
        elif name == "GetLastError":
            ret = state["err"]
        elif name == "GetModuleHandleW":
            if not a:
                ret = 0
            else:
                s = read_wstr(a)
                if s.lower() == "coredll.dll":
                    ret = 123
                elif s.lower() == "usbcdcdriver.dll" and scenario == "rom_serial":
                    ret = 700
                else:
                    ret = 0
        elif name == "GetProcAddressW":
            if a == 123:
                api_name = read_wstr(b)
                ret = opt.get(api_name, 0)
            elif a == 700 and scenario == "rom_serial":
                api_name = read_wstr(b)
                ret = 0x900 if api_name in ("USBDeviceAttach", "DriverEntry", "COM_Init", "COM_Open", "COM_Read", "COM_Write", "CDC_Init") else 0
            elif a in state["loaded"]:
                api_name = read_wstr(b)
                ret = 0x901 if api_name in ("USBDeviceAttach", "COM_Init", "COM_Open", "CDC_Init") else 0
            else:
                ret = 0
        elif name == "GetFileAttributesW":
            p = read_wstr(a)
            if ci_get(files, p) is not None:
                ret = 0x10
            else:
                state["err"] = 2
                ret = 0xFFFFFFFF
        elif name == "CreateFileW":
            p = read_wstr(a)
            if b == 0x40000000:
                assert (c, d, e, f, g) == (0, 0, 1, 128, 0), (c, d, e, f, g)
                state["attempts"].append(p)
                assert p.startswith("\\USB Disk\\CEProbe\\QI") and p.endswith(".TXT")
                if scenario == "readonly":
                    state["err"] = 5
                    ret = 0xFFFFFFFF
                else:
                    ret = state["next"]; state["next"] += 1
                    state["out_handle"] = ret
            elif b == 0x80000000:
                assert (c, d, e) == (3, 0, 3), (c, d, e)
                val = ci_get(files, p)
                if val is None or scenario == "rom_serial" and p.lower() == "\\windows\\usbcdcdriver.dll":
                    state["err"] = 5 if val is not None else 2
                    ret = 0xFFFFFFFF
                else:
                    ret = state["next"]; state["next"] += 1
                    state["handles"][ret] = [val, 0]
            else:
                raise AssertionError((name, hex(b), p))
        elif name == "WriteFile":
            assert a == state["out_handle"]
            chunk = bytes(u.mem_read(b, c))
            state["out_buf"].extend(chunk)
            write_u32(d, c)
            ret = 1
        elif name == "FlushFileBuffers":
            assert a == state["out_handle"]; ret = 1
        elif name == "GetFileSize":
            ret = len(state["handles"][a][0])
        elif name == "SetFilePointer":
            z = state["handles"][a]
            assert d == 0
            if b < 0 or b > len(z[0]):
                state["err"] = 131; ret = 0xFFFFFFFF
            else:
                z[1] = b; ret = b
        elif name == "ReadFile":
            z = state["handles"][a]
            data = z[0][z[1]:z[1] + c]
            u.mem_write(b, data)
            z[1] += len(data)
            write_u32(d, len(data))
            ret = 1
        elif name == "CloseHandle":
            if a == state["out_handle"]:
                state["out_handle"] = None
            else:
                del state["handles"][a]
            ret = 1
        elif name == "LoadLibraryExW":
            p = read_wstr(a)
            if scenario == "rom_datafile" and p.lower() == "\\windows\\usbcdcdriver.dll":
                ret = state["next"]; state["next"] += 1
                state["loaded"][ret] = p
            else:
                state["err"] = 126; ret = 0
        elif name == "FreeLibrary":
            assert a in state["loaded"]
            del state["loaded"][a]; ret = 1
        elif name == "RegOpenKeyExW":
            sub = read_wstr(b)
            if a in registry:
                hive, prefix = a, ""
            else:
                hive, prefix = state["reg"][a]
            full = f"{prefix}\\{sub}" if prefix else sub
            node = ci_get(registry[hive], full)
            if node is None:
                ret = 2
            else:
                h = state["reg_next"]; state["reg_next"] += 1
                state["reg"][h] = (hive, full)
                write_u32(e, h); ret = 0
        elif name == "RegEnumKeyExW":
            hive, full = state["reg"][a]
            node = ci_get(registry[hive], full)
            subs = node.get("_subkeys", []) if node else []
            if b >= len(subs):
                ret = 259
            else:
                s = subs[b]
                write_wstr(c, s)
                write_u32(d, len(s))
                ret = 0
        elif name == "RegEnumValueW":
            hive, full = state["reg"][a]
            node = ci_get(registry[hive], full) or {}
            vals = [(k, v) for k, v in node.items() if k != "_subkeys"]
            if b >= len(vals):
                ret = 259
            else:
                k, v = vals[b]
                write_wstr(c, k)
                write_u32(d, len(k))
                # e = reserved, f = type ptr, g = data ptr, stack[3] = size ptr
                sp = u.reg_read(UC_ARM_REG_SP)
                size_ptr = struct.unpack("<I", u.mem_read(sp + 12, 4))[0]
                max_bytes = struct.unpack("<I", u.mem_read(size_ptr, 4))[0]
                write_u32(f, 4 if isinstance(v, int) else 1)
                if isinstance(v, int):
                    payload = struct.pack("<I", v)
                else:
                    payload = (v + "\0").encode("utf-16le")
                take = min(max_bytes, len(payload))
                u.mem_write(g, payload[:take])
                write_u32(size_ptr, len(payload))
                ret = 0
        elif name == "RegQueryValueExW":
            hive, full = state["reg"][a]
            vname = read_wstr(b) if b else ""
            node = ci_get(registry[hive], full) or {}
            val = None
            for k, v in node.items():
                if k != "_subkeys" and k.lower() == vname.lower():
                    val = v; break
            if val is None:
                ret = 2
            else:
                write_u32(d, 4 if isinstance(val, int) else 1)
                payload = struct.pack("<I", val) if isinstance(val, int) else (val + "\0").encode("utf-16le")
                max_bytes = struct.unpack("<I", u.mem_read(f, 4))[0]
                if payload and max_bytes:
                    u.mem_write(e, payload[:max_bytes])
                write_u32(f, len(payload))
                ret = 0
        elif name == "RegCloseKey":
            del state["reg"][a]; ret = 0
        else:
            raise AssertionError(f"unhandled API {name}")
        u.reg_write(UC_ARM_REG_R0, ret)

    cpu.hook_add(UC_HOOK_CODE, hook, begin=api, end=max(calls))
    cpu.emu_start(base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, end, count=40000000)
    assert cpu.reg_read(UC_ARM_REG_PC) == end, (scenario, hex(base))
    assert state["out_handle"] is None and not state["handles"] and not state["reg"] and not state["loaded"]
    assert len(state["boxes"]) == 1
    return state, state["out_buf"].decode("utf-16") if state["out_buf"] else ""


def run_tests():
    from driver.iphone.pair_check import assess, summary
    for base in (0x10000, 0x30000):
        for scenario, expected in (
            ("serial_only", "CDC31_SERIAL"),
            ("ncm_hint", "CDC31_NCM_HINT"),
            ("ndis_serial", "CDC31_NDIS_SERIAL_HINT"),
            ("rom_serial", "CDC31_SERIAL"),
            ("rom_datafile", "CDC31_SERIAL"),
            ("missing", "CDC31_MISSING"),
        ):
            state, text = run(scenario, base)
            assert text.startswith("CEProbe 6.31 / WinCE UsbCdcDriver & USB Registry Check"), text[:120]
            assert "summary31=1" in text and "DLL Inspection" in text
            assert "Drivers\\USB\\ClientDrivers\\CDC" in text and "val DLL SZ=usbcdc.dll" in text
            assert "RegEnumValue" not in text
            assert assess(text) == expected, (scenario, assess(text))
            details = summary(text, details=True)
            assert details.splitlines()[0] == expected
            assert "cdcFile=1" in details or scenario == "missing"
            assert state["attempts"] and state["attempts"][0] == "\\USB Disk\\CEProbe\\QI01.TXT"
        for scenario, expected_msg in (("wrongdir", "Path err=123"), ("readonly", "Create err=5")):
            state, text = run(scenario, base)
            assert expected_msg in state["boxes"][0], state["boxes"]
            assert not state["out_buf"]
        print("PASS IPCDC31", hex(base), "7 scenarios")
    # Parser negative and consistency checks on a synthetic successful report.
    _state, serial_text = run("serial_only", 0x10000)
    assert assess(serial_text.replace("[END]", "")) == "CDC31_INCOMPLETE"
    assert assess(serial_text.replace("summary31=1", "summary31=0")) == "CDC31_INCOMPLETE"
    assert assess(serial_text.replace("cdcFile=1", "cdcFile=0")) == "CDC31_INCOMPLETE"
    assert assess(serial_text.replace("cdcPeOk=1", "cdcPeOk=2")) == "CDC31_INCOMPLETE"
    assert assess(serial_text.replace("cdcImportNdis=0", "cdcImportNdis=1")) == "CDC31_NDIS_SERIAL_HINT"
    _mstate, missing_text = run("missing", 0x10000)
    assert assess(missing_text) == "CDC31_MISSING"
    assert assess(serial_text.replace("[END]", "HostID=1\r\n[END]")) == "LEAK"
    assert assess(serial_text.replace("cdcKwSerial=2", "cdcKwSerial=9999999")) == "CDC31_INCOMPLETE"
    print("PASS IPCDC31 report parser boundary cases")
    print("ALL IPCDC31 checks PASSED!")


if __name__ == "__main__":
    run_tests()