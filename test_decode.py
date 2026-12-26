"""Offline Unicorn ARM verification tests for release/CEProbe/DECODE.EXE."""
import json
import struct
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

ROOT = Path(__file__).resolve().parent
DEVICE = json.loads((ROOT / "profiles/A4L.json").read_text(encoding="utf-8"))

OPTIONAL = (
    "FlushFileBuffers LoadLibraryW LoadLibraryExW FreeLibrary "
    "RegOpenKeyExW RegEnumKeyExW RegQueryValueExW RegCloseKey"
).split()

TOOLHELP_APIS = (
    "CreateToolhelp32Snapshot Process32First Process32Next CloseToolhelp32Snapshot"
).split()

OEM_EXPORTS = (
    "DirectDrawCreate DirectDrawCreateEx DllGetClassObject DMOEnum "
    "MoInitMediaType eglInitialize glGetString OMX_Init OMX_GetHandle "
    "CreateVideoProcess VideoProcessInit MVED_Init VDEC_Init"
).split()


def align(n, step):
    return (n + step - 1) & ~(step - 1)


def make_synthetic_pe(exports=(), imports=(), machine=0x1C0):
    """Build a valid PE32 ARM binary with real Export and Import directories."""
    va_base = 0x1000
    raw_base = 0x200
    sec = bytearray()

    def sec_rva():
        return va_base + len(sec)

    exp_rva, exp_size = 0, 0
    if exports:
        exp_rva = sec_rva()
        n = len(exports)
        dir_off = len(sec)
        sec.extend(b"\0" * 40)
        names_rva = sec_rva()
        names_off = len(sec)
        sec.extend(b"\0" * (4 * n))
        funcs_rva = sec_rva()
        funcs_off = len(sec)
        sec.extend(b"\0" * (4 * n))
        ords_rva = sec_rva()
        ords_off = len(sec)
        sec.extend(b"\0" * (2 * n))
        for i, name in enumerate(exports):
            nrva = sec_rva()
            sec.extend(name.encode("ascii") + b"\0")
            struct.pack_into("<I", sec, names_off + 4 * i, nrva)
            struct.pack_into("<I", sec, funcs_off + 4 * i, 0x2000 + i * 16)
            struct.pack_into("<H", sec, ords_off + 2 * i, i)
        dll_rva = sec_rva()
        sec.extend(b"SYNTH.DLL\0")
        struct.pack_into(
            "<IIHHIIIIIII", sec, dir_off,
            0, 0, 0, 0, dll_rva, 1, n, n, funcs_rva, names_rva, ords_rva
        )
        exp_size = len(sec) - dir_off

    if len(sec) % 4:
        sec.extend(b"\0" * (4 - len(sec) % 4))

    imp_rva, imp_size = 0, 0
    if imports:
        imp_rva = sec_rva()
        desc_off = len(sec)
        sec.extend(b"\0" * (20 * (len(imports) + 1)))
        for idx, (dll_name, syms) in enumerate(imports):
            if len(sec) % 4:
                sec.extend(b"\0" * (4 - len(sec) % 4))
            oft_rva = sec_rva()
            oft_off = len(sec)
            sec.extend(b"\0" * (4 * (len(syms) + 1)))
            ft_rva = sec_rva()
            sec.extend(b"\0" * (4 * (len(syms) + 1)))
            dll_rva = sec_rva()
            sec.extend(dll_name.encode("ascii") + b"\0")
            for k, sym in enumerate(syms):
                if isinstance(sym, int):
                    struct.pack_into("<I", sec, oft_off + 4 * k, 0x80000000 | sym)
                else:
                    if len(sec) % 2:
                        sec.append(0)
                    hint_rva = sec_rva()
                    sec.extend(b"\0\0" + sym.encode("ascii") + b"\0")
                    struct.pack_into("<I", sec, oft_off + 4 * k, hint_rva)
            struct.pack_into("<5I", sec, desc_off + 20 * idx, oft_rva, 0, 0, dll_rva, ft_rva)
        imp_size = len(sec) - desc_off

    if not sec:
        sec.extend(b"\0" * 16)
    sec_vsize = len(sec)
    sec_raw = bytes(sec).ljust(align(len(sec), 512), b"\0")
    img_size = va_base + align(sec_vsize, 4096)

    hdr = bytearray(raw_base)
    hdr[:2] = b"MZ"
    struct.pack_into("<I", hdr, 60, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x84, machine, 1, 0, 0, 0, 224, 0x2102)
    opt_off = 0x98
    struct.pack_into("<HBB6I", hdr, opt_off, 0x10B, 8, 0, 0, len(sec_raw), 0, 0, va_base, va_base)
    struct.pack_into(
        "<3I6H4I2H6I", hdr, opt_off + 28,
        0x10000000, 4096, 512, 4, 0, 0, 0, 4, 0, 0, img_size, raw_base, 0, 9, 0,
        0x10000, 4096, 0x10000, 4096, 0, 16
    )
    struct.pack_into("<IIII", hdr, opt_off + 96, exp_rva, exp_size, imp_rva, imp_size)
    struct.pack_into(
        "<8s6I2HI", hdr, opt_off + 224,
        b".rdata\0\0", sec_vsize, va_base, len(sec_raw), raw_base, 0, 0, 0, 0, 0x40000040
    )
    return bytes(hdr) + sec_raw


def build_vfs(scenario):
    pe_movie = make_synthetic_pe(
        exports=[],
        imports=[
            ("COREDLL.dll", ["CreateFileW", "ReadFile", "CloseHandle"]),
            ("pvr_mved1.dll", ["MVED_Init", "MVED_DecodeFrame", 7]),
            ("VideoProcessNew.dll", ["VideoProcessInit", "VideoProcessDraw"]),
            ("SPGOD_CE_DLL.dll", ["SpgodOpen", 12]),
        ],
    )
    pe_codec = make_synthetic_pe(
        exports=["CodecOpen", "CodecDecodeH264", "CodecClose"],
        imports=[
            ("COREDLL.dll", ["LocalAlloc"]),
            ("pvr_kernelm1.dll", ["PVRKM_Open"]),
        ],
    )
    pe_mved = make_synthetic_pe(
        exports=["MVED_Init", "MVED_DecodeFrame", "MVED_Close", "MVED_GetCaps"],
        imports=[
            ("COREDLL.dll", ["CreateFileW", "DeviceIoControl"]),
            ("pvr_kernelm1.dll", ["PVRKM_Open", "PVRKM_Map"]),
        ],
    )
    pe_vp = make_synthetic_pe(
        exports=["CreateVideoProcess", "VideoProcessInit", "VideoProcessRender"],
        imports=[
            ("COREDLL.dll", ["GetDC"]),
            ("ddraw.dll", ["DirectDrawCreate"]),
        ],
    )
    pe_spgod = make_synthetic_pe(
        exports=["SpgodOpen", "SpgodPlay"],
        imports=[("COREDLL.dll", ["Sleep"])],
    )
    pe_filter = make_synthetic_pe(
        exports=["DllGetClassObject", "DllCanUnloadNow"],
        imports=[
            ("COREDLL.dll", ["DisableThreadLibraryCalls"]),
            ("pvr_mved1.dll", ["MVED_Init"]),
        ],
    )

    files = {
        "\\StaticStore\\Player\\Movie.exe": pe_movie,
        "\\StaticStore\\Player\\codec.dll": pe_codec,
        "\\StaticStore\\Player\\sample.mp3": b"not a binary",
        "\\StaticStore\\Player\\cover.jpg": b"not a binary",
        "\\NAND FLASH\\Shell\\MainUI.exe": make_synthetic_pe(exports=[], imports=[("COREDLL.dll", ["MessageBoxW"])]),
        "\\Program Files\\Util\\helper.exe": make_synthetic_pe(exports=[], imports=[("COREDLL.dll", ["ExitProcess"])]),
        "\\Windows\\pvr_mved1.dll": pe_mved,
        "\\Windows\\VideoProcessNew.dll": pe_vp,
        "\\Windows\\SPGOD_CE_DLL.dll": pe_spgod,
        "\\Windows\\pvr_kernelm1.dll": make_synthetic_pe(exports=["PVRKM_Open", "PVRKM_Map"], imports=[("COREDLL.dll", ["CloseHandle"])]),
        "\\Windows\\oemh264.ax": pe_filter,
        "\\Windows\\wmvdmod.dll": make_synthetic_pe(exports=["DllGetClassObject"], imports=[("COREDLL.dll", ["Sleep"])]),
    }

    if scenario == "rom_protected":
        files["\\Windows\\pvr_mved1.dll"] = 5  # ERROR_ACCESS_DENIED
    elif scenario == "malformed_pe":
        bad_trunc = b"MZ" + b"\0" * 60
        bad_not_mz = b"XX" + b"\0" * 128
        bad_lfanew = bytearray(128)
        bad_lfanew[:2] = b"MZ"
        struct.pack_into("<I", bad_lfanew, 60, 0x10000)
        bad_sec = bytearray(pe_vp)
        # Corrupt Export RVA outside any section
        struct.pack_into("<II", bad_sec, 0x98 + 96, 0x99990000, 64)
        files["\\Windows\\pvr_mved1.dll"] = bad_trunc
        files["\\Windows\\VideoProcessNew.dll"] = bytes(bad_sec)
        files["\\Windows\\SPGOD_CE_DLL.dll"] = bad_not_mz
        files["\\Windows\\pvr_kernelm1.dll"] = bytes(bad_lfanew)

    return files


def build_registry():
    hkcr = {
        "Filter": {
            "_subkeys": ["{AA112233-0000-0000-0000-000000000001}"],
        },
        "Filter\\{AA112233-0000-0000-0000-000000000001}": {"": "OEM H264 Filter"},
        "CLSID\\{AA112233-0000-0000-0000-000000000001}\\InprocServer32": {"": "oemh264.ax"},
        "DirectShow\\MediaObjects": {
            "_subkeys": ["Categories", "{BB112233-0000-0000-0000-000000000002}"],
        },
        "DirectShow\\MediaObjects\\{BB112233-0000-0000-0000-000000000002}": {"": "WMVideo Decoder DMO"},
        "CLSID\\{BB112233-0000-0000-0000-000000000002}\\InprocServer32": {"": "wmvdmod.dll"},
        "DirectShow\\MediaObjects\\Categories\\4a69b442-28be-4991-969c-b500adf5d8a8": {
            "_subkeys": ["{BB112233-0000-0000-0000-000000000002}"],
        },
        "DirectShow\\MediaObjects\\Categories\\4a69b442-28be-4991-969c-b500adf5d8a8\\{BB112233-0000-0000-0000-000000000002}": {
            "": "WMVideo Decoder DMO",
        },
        "Media Type\\Extensions": {"_subkeys": [".mp4"]},
        "Media Type\\Extensions\\.mp4": {"Source Filter": "{AA112233-0000-0000-0000-000000000001}"},
    }
    hklm = {
        "Drivers\\BuiltIn\\PVRKernelm1": {"Dll": "pvr_kernelm1.dll", "Prefix": "PVM", "Order": 1, "Index": 1},
        "Drivers\\BuiltIn\\PVRKernel": {"Dll": "pvr_kernel.dll", "Prefix": "PKM", "Order": 2, "Index": 1},
        "Drivers\\BuiltIn\\PVR3rdPartyKernel": {"Dll": "um3partyif.dll", "Prefix": "P3P", "Order": 3, "Index": 1},
        "Drivers\\BuiltIn\\VGD": {"Dll": "vgd.dll", "Prefix": "VGD", "Order": 4, "Index": 1},
        "Drivers\\BuiltIn\\DSP": {"Dll": "dsp.dll", "Prefix": "DSP", "Order": 5, "Index": 1},
        "System\\GDI\\Drivers": {"Display": "ddi_powervr.dll", "MainDisplay": "ddi_powervr.dll", "DisplayType": "PowerVR"},
    }
    return {0x80000000: hkcr, 0x80000002: hklm}


def run_case(scenario, base):
    image_path = ROOT / "release/CEProbe/DECODE.EXE"
    pe = pefile.PE(str(image_path))
    assert pe.FILE_HEADER.Machine == 0x1C0 and pe.OPTIONAL_HEADER.Subsystem == 9
    assert len(pe.DIRECTORY_ENTRY_IMPORT) == 1
    dll = pe.DIRECTORY_ENTRY_IMPORT[0]
    assert dll.dll.lower() == b"coredll.dll"
    size = pe.OPTIONAL_HEADER.SizeOfImage
    assert 0 < size <= 0x180000 and size % 4096 == 0
    if base != pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)

    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.mem_map(base, size)
    cpu.mem_write(base, pe.get_memory_mapped_image())
    api = 0x300000
    end = api + 0xFF0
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

    for s in dll.imports:
        cpu.mem_write(s.address, struct.pack("<I", stub(s.name.decode())))
    opt_stubs = {s: stub(s) for s in OPTIONAL + TOOLHELP_APIS + OEM_EXPORTS}

    folder = DEVICE["folder"]
    if scenario == "wrongdir":
        folder = "\\Windows\\"
    elif scenario == "internal":
        folder = "\\NandFlash\\CEProbe\\"
    exe_path = folder + "DECODE.EXE"

    vfs = build_vfs(scenario)
    reg = build_registry()

    dirs_tree = {
        "\\StaticStore\\*": [("Player", 16, 0)],
        "\\StaticStore\\Player\\*": [
            (".", 16, 0),
            ("..", 16, 0),
            ("Movie.exe", 0, len(vfs["\\StaticStore\\Player\\Movie.exe"])),
            ("codec.dll", 0, len(vfs["\\StaticStore\\Player\\codec.dll"])),
            ("sample.mp3", 0, 12),
            ("cover.jpg", 0, 12),
        ],
        "\\NAND FLASH\\*": [("Shell", 16, 0)],
        "\\NAND FLASH\\Shell\\*": [("MainUI.exe", 0, len(vfs["\\NAND FLASH\\Shell\\MainUI.exe"]))],
        "\\Program Files\\*": [("Util", 16, 0)],
        "\\Program Files\\Util\\*": [("helper.exe", 0, len(vfs["\\Program Files\\Util\\helper.exe"]))],
    }

    procs = [
        (0x11110001, 0x02000000, "nk.exe"),
        (0x22220002, 0x04000000, "shell.exe"),
        (0x33330003, 0x06000000, "\\StaticStore\\Player\\Movie.exe"),
    ]

    state = dict(
        err=0,
        out_handle=None,
        out_buf=bytearray(),
        attempts=[],
        read_handles={},
        find_handles={},
        reg_handles={},
        loaded_libs={},
        snap_handles={},
        next_handle=100,
    )
    boxes = []

    def alloc_handle():
        h = state["next_handle"]
        state["next_handle"] += 1
        return h

    def readstr(ptr):
        buf = bytearray()
        for i in range(1024):
            ch = cpu.mem_read(ptr + i * 2, 2)
            if ch == b"\0\0":
                return buf.decode("utf-16le")
            buf += ch
        raise ValueError("unterminated string")

    def wstr(ptr, s):
        cpu.mem_write(ptr, (s + "\0").encode("utf-16le"))

    def uint(ptr, x):
        cpu.mem_write(ptr, struct.pack("<I", x))

    def ci_lookup_vfs(path):
        for k, v in vfs.items():
            if k.lower() == path.lower():
                return v
        return None

    def hook(u, addr, size_, data):
        call = calls[addr]
        a, b, c, d = (u.reg_read(UC_ARM_REG_R0 + i) for i in range(4))
        sp = u.reg_read(UC_ARM_REG_SP)
        e, f, g = struct.unpack("<3I", u.mem_read(sp, 12))
        ret = 1

        if call == "MessageBoxW":
            boxes.append(readstr(b))
        elif call == "GetModuleFileNameW":
            wstr(b, exe_path)
            ret = len(exe_path)
        elif call == "GetVersionExW":
            assert u.mem_read(a, 4) == struct.pack("<I", 276)
            u.mem_write(a, struct.pack("<5I", 276, *DEVICE["os"], DEVICE["platform"]))
        elif call == "GetSystemInfo":
            u.mem_write(a, struct.pack("<HH7IHH", DEVICE["arch"], 0, DEVICE["page"], 0, 0, 1, DEVICE["cores"], DEVICE["cpu"], 65536, *DEVICE["level"]))
        elif call == "GlobalMemoryStatus":
            u.mem_write(a, struct.pack("<8I", 32, 0, DEVICE["ram"], DEVICE["free"], 0, 0, 0, DEVICE["virtual"]))
        elif call == "GetSystemMetrics":
            ret = DEVICE["display"][a]
        elif call == "GetModuleHandleW":
            assert not a or readstr(a).lower() == "coredll.dll"
            ret = 123
        elif call == "GetProcAddressW":
            api_name = readstr(b)
            if scenario == "missing_apis" and a == 123 and api_name in ("RegOpenKeyExW", "LoadLibraryW", "LoadLibraryExW"):
                ret = 0
            elif a == 123:
                ret = opt_stubs[api_name]
            elif a in state["loaded_libs"]:
                mod = state["loaded_libs"][a].lower()
                if mod == "toolhelp.dll" and api_name in TOOLHELP_APIS:
                    ret = opt_stubs[api_name]
                elif mod == "ddraw.dll" and api_name in ("DirectDrawCreate", "DirectDrawCreateEx"):
                    ret = opt_stubs[api_name]
                elif mod in ("quartz.dll", "imaging.dll") and api_name == "DllGetClassObject":
                    ret = opt_stubs[api_name]
                elif mod == "msdmo.dll" and api_name in ("DMOEnum", "MoInitMediaType"):
                    ret = opt_stubs[api_name]
                elif mod == "libegl.dll" and api_name == "eglInitialize":
                    ret = opt_stubs[api_name]
                elif mod == "libgles_cm.dll" and api_name == "glGetString":
                    ret = opt_stubs[api_name]
                elif "pvr_mved1" in mod and api_name == "MVED_Init":
                    ret = opt_stubs[api_name]
                elif "videoprocessnew" in mod and api_name in ("CreateVideoProcess", "VideoProcessInit"):
                    ret = opt_stubs[api_name]
                else:
                    ret = 0
            else:
                raise AssertionError(f"Unexpected GetProcAddressW handle={a} api={api_name}")
        elif call == "GetLastError":
            ret = state["err"]
        elif call == "CreateFileW":
            fpath = readstr(a)
            assert "storage card" not in fpath.lower()
            if b == 0x40000000:
                assert (e, f, g) == (1, 128, 0)
                state["attempts"].append(fpath)
                assert fpath == folder + "DC%02d.TXT" % len(state["attempts"])
                if scenario == "readonly":
                    state["err"] = 5
                    ret = 0xFFFFFFFF
                elif scenario == "full" or (scenario == "existing" and len(state["attempts"]) == 1):
                    state["err"] = 80
                    ret = 0xFFFFFFFF
                else:
                    h = alloc_handle()
                    state["out_handle"] = h
                    ret = h
            elif b == 0x80000000:
                assert e == 3
                val = ci_lookup_vfs(fpath)
                if val is None:
                    state["err"] = 2
                    ret = 0xFFFFFFFF
                elif isinstance(val, int):
                    state["err"] = val
                    ret = 0xFFFFFFFF
                else:
                    h = alloc_handle()
                    state["read_handles"][h] = [val, 0]
                    ret = h
            else:
                raise AssertionError(f"Unexpected CreateFileW access={hex(b)} path={fpath}")
        elif call == "WriteFile":
            assert a == state["out_handle"]
            chunk = bytes(u.mem_read(b, c))
            state["out_buf"].extend(chunk)
            uint(d, c - int(scenario == "short"))
            ret = 1
        elif call == "FlushFileBuffers":
            assert a == state["out_handle"]
            ret = 1
        elif call == "GetFileSize":
            data_buf, _ = state["read_handles"][a]
            ret = len(data_buf)
        elif call == "SetFilePointer":
            data_buf, _ = state["read_handles"][a]
            assert d == 0
            if b < 0 or b > len(data_buf):
                state["err"] = 131
                ret = 0xFFFFFFFF
            else:
                state["read_handles"][a][1] = b
                ret = b
        elif call == "ReadFile":
            data_buf, pos = state["read_handles"][a]
            avail = data_buf[pos:pos + c]
            u.mem_write(b, avail)
            state["read_handles"][a][1] = pos + len(avail)
            uint(d, len(avail))
            ret = 1
        elif call == "CloseHandle":
            if a == state["out_handle"]:
                state["out_handle"] = None
                ret = 1
            elif a in state["read_handles"]:
                del state["read_handles"][a]
                ret = 1
            else:
                raise AssertionError(f"CloseHandle unknown handle {a}")
        elif call == "FindFirstFileW":
            pat = readstr(a)
            assert "storage card" not in pat.lower()
            entries = None
            for k, v in dirs_tree.items():
                if k.lower() == pat.lower():
                    entries = list(v)
                    break
            if entries is None or not entries:
                state["err"] = 2
                ret = 0xFFFFFFFF
            else:
                h = alloc_handle()
                state["find_handles"][h] = entries
                name_s, attrs, sz = entries.pop(0)
                uint(b, attrs)
                uint(b + 32, sz)
                wstr(b + 40, name_s)
                ret = h
        elif call == "FindNextFileW":
            entries = state["find_handles"][a]
            if not entries:
                state["err"] = 18
                ret = 0
            else:
                name_s, attrs, sz = entries.pop(0)
                uint(b, attrs)
                uint(b + 32, sz)
                wstr(b + 40, name_s)
                ret = 1
        elif call == "FindClose":
            assert a in state["find_handles"]
            del state["find_handles"][a]
            ret = 1
        elif call == "LoadLibraryW":
            lib_name = readstr(a)
            h = alloc_handle()
            state["loaded_libs"][h] = lib_name
            ret = h
        elif call == "LoadLibraryExW":
            lib_name = readstr(a)
            assert c == 2
            h = alloc_handle()
            state["loaded_libs"][h] = lib_name
            ret = h
        elif call == "FreeLibrary":
            assert a in state["loaded_libs"]
            del state["loaded_libs"][a]
            ret = 1
        elif call == "CreateToolhelp32Snapshot":
            assert a == 2 and b == 0
            h = alloc_handle()
            state["snap_handles"][h] = 0
            ret = h
        elif call in ("Process32First", "Process32Next"):
            assert u.mem_read(b, 4) == struct.pack("<I", 564)
            idx = state["snap_handles"][a]
            if idx >= len(procs):
                state["err"] = 18
                ret = 0
            else:
                pid, mbase, pexe = procs[idx]
                state["snap_handles"][a] = idx + 1
                uint(b + 8, pid)
                wstr(b + 36, pexe)
                uint(b + 556, mbase)
                ret = 1
        elif call == "CloseToolhelp32Snapshot":
            assert a in state["snap_handles"]
            del state["snap_handles"][a]
            ret = 1
        elif call == "RegOpenKeyExW":
            sub = readstr(b)
            if a in reg:
                hive_id, prefix = a, ""
            else:
                hive_id, prefix = state["reg_handles"][a]
            full_key = f"{prefix}\\{sub}" if prefix else sub
            node = None
            for k, v in reg[hive_id].items():
                if k.lower() == full_key.lower():
                    node = v
                    break
            if node is None:
                ret = 2
            else:
                h = alloc_handle()
                state["reg_handles"][h] = (hive_id, full_key)
                uint(e, h)
                ret = 0
        elif call == "RegEnumKeyExW":
            hive_id, full_key = state["reg_handles"][a]
            node = None
            for k, v in reg[hive_id].items():
                if k.lower() == full_key.lower():
                    node = v
                    break
            subs = node.get("_subkeys", []) if node else []
            if b >= len(subs):
                ret = 259
            else:
                s = subs[b]
                wstr(c, s)
                uint(d, len(s))
                ret = 0
        elif call == "RegQueryValueExW":
            hive_id, full_key = state["reg_handles"][a]
            vname = readstr(b) if b else ""
            node = None
            for k, v in reg[hive_id].items():
                if k.lower() == full_key.lower():
                    node = v
                    break
            val = None
            if node:
                for k, v in node.items():
                    if k.lower() == vname.lower() and k != "_subkeys":
                        val = v
                        break
            if val is None:
                ret = 2
            elif isinstance(val, int):
                uint(d, 4)
                uint(e, val)
                uint(f, 4)
                ret = 0
            else:
                uint(d, 1)
                wstr(e, val)
                uint(f, 2 * (len(val) + 1))
                ret = 0
        elif call == "RegCloseKey":
            assert a in state["reg_handles"]
            del state["reg_handles"][a]
            ret = 0
        else:
            raise AssertionError(f"Unhandled call {call}")

        u.reg_write(UC_ARM_REG_R0, ret)

    cpu.hook_add(UC_HOOK_CODE, hook, begin=api, end=max(calls))
    cpu.emu_start(base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, end, count=20000000)

    assert cpu.reg_read(UC_ARM_REG_PC) == end
    assert state["out_handle"] is None
    assert not state["read_handles"]
    assert not state["find_handles"]
    assert not state["reg_handles"]
    assert not state["loaded_libs"]
    assert not state["snap_handles"]
    assert len(boxes) == 1
    msg = boxes[0]

    if scenario in ("wrongdir", "internal"):
        assert "Path error 123" in msg and not state["attempts"] and not state["out_buf"]
    elif scenario == "readonly":
        assert "Create error 5" in msg and not state["out_buf"]
    elif scenario == "full":
        assert "Create error 80" in msg and len(state["attempts"]) == 99 and not state["out_buf"]
    elif scenario == "short":
        assert "Write error 29" in msg
    else:
        expected_name = "DC02.TXT" if scenario == "existing" else "DC01.TXT"
        assert f"Saved: {expected_name}" in msg
        text = bytes(state["out_buf"]).decode("utf-16")
        assert text.startswith("CEProbe 3.5 ARM")
        assert text.endswith("[END]\r\n")
        assert "OS 6.0 build 3122" in text and "800 x 480" in msg
        if scenario == "normal":
            assert "pid=0x33330003 base=0x06000000 exe=\\StaticStore\\Player\\Movie.exe" in text
            assert "Filter: {AA112233-0000-0000-0000-000000000001} name=OEM H264 Filter dll=oemh264.ax" in text
            assert "DMO: {BB112233-0000-0000-0000-000000000002}" in text
            assert "DMO-VideoDec: {BB112233-0000-0000-0000-000000000002}" in text
            assert "Ext: .mp4 sourceFilter={AA112233-0000-0000-0000-000000000001}" in text
            assert "BuiltIn\\PVRKernelm1: dll=pvr_kernelm1.dll prefix=PVM order=1 index=1" in text
            assert "FILE \\StaticStore\\Player\\Movie.exe" in text
            assert "FILE \\StaticStore\\Player\\codec.dll" in text
            assert "sample.mp3" not in text and "cover.jpg" not in text
            assert "Storage Card" not in text
            assert "exp: MVED_DecodeFrame" in text
            assert "exp: CodecDecodeH264" in text
            assert "impDLL: COREDLL.dll (skipped)" in text
            assert "impDLL: pvr_mved1.dll" in text
            assert "imp: MVED_Init" in text
            assert "imp: #7" in text
            assert "imp: #12" in text
            assert "lib ddraw.dll: load=OK DirectDrawCreate=1 DirectDrawCreateEx=1" in text
            assert "oem \\Windows\\pvr_mved1.dll: datafile=OK load=OK MVED_Init=1" in text
        elif scenario == "rom_protected":
            assert "-- PE: \\Windows\\pvr_mved1.dll --\r\nopenErr=5" in text
            assert "impDLL: pvr_mved1.dll" in text and "imp: MVED_Init" in text
            assert "oem \\Windows\\pvr_mved1.dll: datafile=OK load=OK MVED_Init=1" in text
        elif scenario == "malformed_pe":
            assert "invalid file size" in text
            assert "not MZ" in text
            assert "bad e_lfanew" in text
            assert "exports: bad RVA" in text
        elif scenario == "missing_apis":
            assert "Registry API unavailable" in text
            assert "LoadLibraryW unavailable" in text
            assert "datafile=unavailable load=unavailable" in text

    print("PASS", hex(base), scenario)


if __name__ == "__main__":
    scenarios = (
        "normal rom_protected malformed_pe existing wrongdir internal "
        "readonly full short missing_apis"
    ).split()
    for base in (0x10000, 0x50000):
        for sc in scenarios:
            run_case(sc, base)
