"""Offline Unicorn ARM verification tests for release/CEProbe/DUMPDEC.EXE."""
import json
import struct
import zlib
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

ROOT = Path(__file__).resolve().parent
DEVICE = json.loads((ROOT / "profiles/A4L.json").read_text(encoding="utf-8"))

OPTIONAL = ("FlushFileBuffers",)

SOURCE_SPECS = [
    ("\\StaticStore\\I9\\Filters\\h264decdll.dll", "h264decdll.dll", 25000),
    ("\\StaticStore\\I9\\Filters\\voH264Dec.dll", "voH264Dec.dll", 22000),
    ("\\StaticStore\\I9\\Filters\\voVidDec.Dll", "voVidDec.dll", 17408),
    ("\\StaticStore\\I9\\Filters\\voFltVR.Dll", "voFltVR.dll", 33000),
    ("\\StaticStore\\I9\\Filters\\voPV.dll", "voPV.dll", 19000),
    ("\\StaticStore\\I9\\Filters\\voCCRRR.Dll", "voCCRRR.dll", 16896),
    ("\\StaticStore\\I9\\Filters\\voMP4FR.dll", "voMP4FR.dll", 45568),
    ("\\StaticStore\\I9\\BHVidRenderer.dll", "BHVidRenderer.dll", 73216),
    ("\\StaticStore\\I9\\BHSurfMgr.dll", "BHSurfMgr.dll", 6656),
]


def make_payload(seed, size):
    out = bytearray(size)
    x = (seed * 0x9E3779B1 + 0x12345678) & 0xFFFFFFFF
    for i in range(0, size, 4):
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        chunk = struct.pack("<I", x)
        take = min(4, size - i)
        out[i:i + take] = chunk[:take]
    return bytes(out)


def build_sources(scenario):
    vfs = {}
    for idx, (src, _, size) in enumerate(SOURCE_SPECS):
        vfs[src] = make_payload(idx + 1, size)
    if scenario == "partial_missing":
        vfs["\\StaticStore\\I9\\Filters\\voPV.dll"] = 2
    elif scenario == "oversize":
        vfs["\\StaticStore\\I9\\Filters\\voFltVR.Dll"] = ("oversize", 1048577)
    return vfs


def run_case(scenario, base):
    image_path = ROOT / "release/CEProbe/DUMPDEC.EXE"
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
    opt_stubs = {s: stub(s) for s in OPTIONAL}

    folder = DEVICE["folder"]
    if scenario == "wrongdir":
        folder = "\\Windows\\"
    elif scenario == "internal":
        folder = "\\NandFlash\\CEProbe\\"
    exe_path = folder + "DUMPDEC.EXE"

    vfs = build_sources(scenario)
    existing_dests = set()
    if scenario == "existing_bins":
        existing_dests = {
            (folder + "DEC_BIN\\h264decdll.dll").lower(),
            (folder + "DEC_BIN\\BHSurfMgr.dll").lower(),
        }

    state = dict(
        err=0,
        manifest_handle=None,
        manifest_buf=bytearray(),
        attempts=[],
        mkdir_calls=[],
        read_handles={},
        write_handles={},
        written_files={},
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

    def lookup_src(path):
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
            assert a == 123
            ret = opt_stubs[readstr(b)]
        elif call == "GetLastError":
            ret = state["err"]
        elif call == "CreateDirectoryW":
            dpath = readstr(a)
            assert dpath == folder + "DEC_BIN"
            state["mkdir_calls"].append(dpath)
            if scenario == "existing_bins":
                state["err"] = 183
                ret = 0
            else:
                ret = 1
        elif call == "CreateFileW":
            fpath = readstr(a)
            assert "storage card" not in fpath.lower()
            if b == 0x40000000:
                assert (e, f, g) == (1, 128, 0)
                if fpath.lower().startswith((folder + "DEC_BIN\\").lower()):
                    if fpath.lower() in existing_dests:
                        state["err"] = 80
                        ret = 0xFFFFFFFF
                    else:
                        h = alloc_handle()
                        state["write_handles"][h] = [fpath, bytearray()]
                        ret = h
                else:
                    state["attempts"].append(fpath)
                    assert fpath == folder + "DM%02d.TXT" % len(state["attempts"])
                    if scenario == "readonly":
                        state["err"] = 5
                        ret = 0xFFFFFFFF
                    elif scenario == "full" or (scenario == "existing_bins" and len(state["attempts"]) == 1):
                        state["err"] = 80
                        ret = 0xFFFFFFFF
                    else:
                        h = alloc_handle()
                        state["manifest_handle"] = h
                        ret = h
            elif b == 0x80000000:
                assert e == 3
                val = lookup_src(fpath)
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
        elif call == "GetFileSize":
            val, _ = state["read_handles"][a]
            if isinstance(val, tuple) and val[0] == "oversize":
                ret = val[1]
            else:
                ret = len(val)
        elif call == "ReadFile":
            val, pos = state["read_handles"][a]
            assert isinstance(val, bytes)
            avail = val[pos:pos + c]
            u.mem_write(b, avail)
            state["read_handles"][a][1] = pos + len(avail)
            uint(d, len(avail))
            ret = 1
        elif call == "WriteFile":
            chunk = bytes(u.mem_read(b, c))
            if a == state["manifest_handle"]:
                state["manifest_buf"].extend(chunk)
                uint(d, c - int(scenario == "short_manifest"))
                ret = 1
            elif a in state["write_handles"]:
                fpath, buf = state["write_handles"][a]
                buf.extend(chunk)
                short_hit = scenario == "short_copy" and fpath.lower().endswith("\\vofltvr.dll")
                uint(d, c - int(short_hit))
                ret = 1
            else:
                raise AssertionError(f"Unknown write handle {a}")
        elif call == "FlushFileBuffers":
            assert a == state["manifest_handle"] or a in state["write_handles"]
            ret = 1
        elif call == "CloseHandle":
            if a == state["manifest_handle"]:
                state["manifest_handle"] = None
                ret = 1
            elif a in state["read_handles"]:
                del state["read_handles"][a]
                ret = 1
            elif a in state["write_handles"]:
                fpath, buf = state["write_handles"].pop(a)
                state["written_files"][fpath] = bytes(buf)
                ret = 1
            else:
                raise AssertionError(f"CloseHandle unknown handle {a}")
        else:
            raise AssertionError(f"Unhandled call {call}")

        u.reg_write(UC_ARM_REG_R0, ret)

    cpu.hook_add(UC_HOOK_CODE, hook, begin=api, end=max(calls))
    cpu.emu_start(base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, end, count=20000000)

    assert cpu.reg_read(UC_ARM_REG_PC) == end
    assert state["manifest_handle"] is None
    assert not state["read_handles"]
    assert not state["write_handles"]
    assert len(boxes) == 1
    msg = boxes[0]

    if scenario in ("wrongdir", "internal"):
        assert "Path error 123" in msg
        assert not state["attempts"] and not state["mkdir_calls"] and not state["written_files"]
    elif scenario == "readonly":
        assert "Create error 5" in msg and not state["mkdir_calls"] and not state["written_files"]
    elif scenario == "full":
        assert "Create error 80" in msg and len(state["attempts"]) == 99 and not state["mkdir_calls"] and not state["written_files"]
    elif scenario == "short_manifest":
        assert "Write error 29" in msg
    else:
        expected_dm = "DM02.TXT" if scenario == "existing_bins" else "DM01.TXT"
        assert f"Saved: {expected_dm}" in msg
        text = bytes(state["manifest_buf"]).decode("utf-16")
        assert text.startswith("CEProbe 3.6 ARM")
        assert text.endswith("[END]\r\n")

        if scenario == "normal":
            assert "Copied: 9/9 (skip 0, fail 0)" in msg
            assert "copied=9 skipped=0 failed=0" in text
            for src, dst_name, _ in SOURCE_SPECS:
                dst_path = folder + "DEC_BIN\\" + dst_name
                src_data = vfs[src]
                assert state["written_files"][dst_path] == src_data
                crc = zlib.crc32(src_data) & 0xFFFFFFFF
                assert f"file={dst_name} src={src} status=ok bytes={len(src_data)} crc32=0x{crc:08X}" in text
        elif scenario == "partial_missing":
            assert "Copied: 8/9 (skip 0, fail 1)" in msg
            assert "copied=8 skipped=0 failed=1" in text
            assert "file=voPV.dll src=\\StaticStore\\I9\\Filters\\voPV.dll status=openErr err=2" in text
            for src, dst_name, _ in SOURCE_SPECS:
                if dst_name == "voPV.dll":
                    assert (folder + "DEC_BIN\\" + dst_name) not in state["written_files"]
                else:
                    assert state["written_files"][folder + "DEC_BIN\\" + dst_name] == vfs[src]
        elif scenario == "existing_bins":
            assert "Copied: 7/9 (skip 2, fail 0)" in msg
            assert "copied=7 skipped=2 failed=0" in text
            assert "file=h264decdll.dll src=\\StaticStore\\I9\\Filters\\h264decdll.dll status=exists err=80" in text
            assert "file=BHSurfMgr.dll src=\\StaticStore\\I9\\BHSurfMgr.dll status=exists err=80" in text
            assert (folder + "DEC_BIN\\h264decdll.dll") not in state["written_files"]
            assert (folder + "DEC_BIN\\BHSurfMgr.dll") not in state["written_files"]
            assert len(state["written_files"]) == 7
        elif scenario == "oversize":
            assert "Copied: 8/9 (skip 0, fail 1)" in msg
            assert "copied=8 skipped=0 failed=1" in text
            assert "file=voFltVR.dll src=\\StaticStore\\I9\\Filters\\voFltVR.Dll status=sizeErr size=1048577" in text
        elif scenario == "short_copy":
            assert "Copied: 8/9 (skip 0, fail 1)" in msg
            assert "copied=8 skipped=0 failed=1" in text
            assert "file=voFltVR.dll src=\\StaticStore\\I9\\Filters\\voFltVR.Dll status=writeErr" in text

    print("PASS", hex(base), scenario)


if __name__ == "__main__":
    scenarios = (
        "normal partial_missing existing_bins oversize wrongdir internal "
        "readonly full short_manifest short_copy"
    ).split()
    for base in (0x10000, 0x50000):
        for sc in scenarios:
            run_case(sc, base)
