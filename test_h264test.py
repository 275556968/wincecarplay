"""Offline Unicorn ARM verification suite for OEM DLL ABIs and CEProbe 3.7 (H264TEST.EXE)."""
import json
import struct
import zlib
from collections import deque
from pathlib import Path
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

ROOT = Path(__file__).resolve().parent
DEVICE = json.loads((ROOT / "profiles/A4L.json").read_text(encoding="utf-8"))
STREAM_PATH = ROOT / "release/CEVIDEO/H264FULL.264"
EXE_PATH = ROOT / "release/CEProbe/H264TEST.EXE"
OEM_DIR = ROOT / "reports/A4L/dec_bin"


def align(n, step):
    return (n + step - 1) & ~(step - 1)


def call_arm(uc, addr, *args, lr=0x300FF0, max_steps=500000):
    """Invoke an ARM function in Unicorn up to `lr` and return R0."""
    sp = uc.reg_read(UC_ARM_REG_SP)
    for i in range(min(4, len(args))):
        uc.reg_write(UC_ARM_REG_R0 + i, args[i] & 0xFFFFFFFF)
    if len(args) > 4:
        extra = args[4:]
        sp -= len(extra) * 4
        for idx, val in enumerate(extra):
            uc.mem_write(sp + idx * 4, struct.pack("<I", val & 0xFFFFFFFF))
        uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_LR, lr)
    uc.emu_start(addr, lr, count=max_steps)
    pc = uc.reg_read(UC_ARM_REG_PC)
    assert pc == lr, f"Function at 0x{addr:x} did not return to 0x{lr:x} (stopped at 0x{pc:x})"
    if len(args) > 4:
        uc.reg_write(UC_ARM_REG_SP, sp + len(args[4:]) * 4)
    return uc.reg_read(UC_ARM_REG_R0)


def test_real_bsm_abi():
    """Execute real extracted BHSurfMgr.dll exports inside Unicorn ARM."""
    dll_path = OEM_DIR / "BHSurfMgr.dll"
    pe = pefile.PE(str(dll_path))
    base = pe.OPTIONAL_HEADER.ImageBase
    size = pe.OPTIONAL_HEADER.SizeOfImage

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(base, align(size, 0x1000))
    uc.mem_write(base, pe.get_memory_mapped_image())
    uc.mem_map(0x300000, 0x2000)
    uc.mem_map(0x400000, 0x10000)
    uc.mem_map(0x500000, 0x10000)
    uc.reg_write(UC_ARM_REG_SP, 0x40F000)

    calls = {}
    def add_stub(name):
        a = 0x300000 + 4 * len(calls)
        calls[a] = name
        uc.mem_write(a, struct.pack("<I", 0xE12FFF1E))  # bx lr
        return a

    exports = {}
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name:
            exports[exp.name.decode("ascii")] = base + exp.address

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode("ascii").lower()
        for imp in entry.imports:
            sym = imp.name.decode("ascii") if imp.name else f"ord#{imp.ordinal}"
            uc.mem_write(imp.address, struct.pack("<I", add_stub(f"{dll_name}!{sym}")))

    cvr_events = []
    fake_vr = 0x55550000
    fake_cvr_surf = 0x500000
    fake_lp = 0x501000
    fake_phys = 0x81234000
    surf_desc = 0x502000
    uc.mem_write(surf_desc, b"\0" * 64)

    def code_hook(u, address, _sz, _data):
        if address not in calls:
            return
        name = calls[address]
        r0, r1, r2, _ = (u.reg_read(UC_ARM_REG_R0 + i) for i in range(4))
        cvr_events.append((name, r0, r1, r2))
        if name == "bhvidrenderer.dll!CVR_CreateSurface":
            assert r0 == fake_vr and r2 == 1
            u.mem_write(fake_cvr_surf, b"\0" * 0x4C)
            u.mem_write(r1, struct.pack("<I", fake_cvr_surf))
            u.reg_write(UC_ARM_REG_R0, 0)
        elif name == "bhvidrenderer.dll!CVR_LockSurface":
            assert r0 == fake_vr and r1 == fake_cvr_surf
            u.mem_write(fake_cvr_surf + 4, struct.pack("<II", fake_lp, fake_phys))
            u.reg_write(UC_ARM_REG_R0, 0)
        elif name in (
            "bhvidrenderer.dll!CVR_UnlockSurface",
            "bhvidrenderer.dll!CVR_DestroySurface",
            "bhvidrenderer.dll!CVR_Render",
        ):
            assert r0 == fake_vr and r1 == fake_cvr_surf
            u.reg_write(UC_ARM_REG_R0, 0)
        else:
            raise AssertionError(f"Unexpected import call in BHSurfMgr: {name}")

    uc.hook_add(UC_HOOK_CODE, code_hook, begin=0x300000, end=0x300FFF)

    assert call_arm(uc, exports["BSM_Init"], fake_vr) == 0
    assert call_arm(uc, exports["BSM_AllocSurf"], surf_desc) == 0
    assert struct.unpack("<I", uc.mem_read(surf_desc + 0x1C, 4))[0] == fake_cvr_surf
    assert call_arm(uc, exports["CvtToRendererSurf"], surf_desc) == fake_cvr_surf
    assert call_arm(uc, exports["BSM_LockSurf"], surf_desc) == 0
    assert struct.unpack("<II", uc.mem_read(surf_desc + 0x14, 8)) == (fake_lp, fake_phys)
    assert call_arm(uc, exports["BSM_OutputSurf"], surf_desc, 0) == 0
    assert call_arm(uc, exports["BSM_UnlockSurf"], surf_desc) == 0
    assert call_arm(uc, exports["BSM_ReleaseSurf"], surf_desc) == 0
    call_arm(uc, exports["BSM_DeInit"])

    assert ("bhvidrenderer.dll!CVR_Render", fake_vr, fake_cvr_surf, 0) in cvr_events
    print("PASS OEM ABI real BHSurfMgr.dll")


def test_real_h264decdll_abi():
    """Execute real extracted h264decdll.dll open/header/close on H264FULL.264 inside Unicorn ARM."""
    dll_path = OEM_DIR / "h264decdll.dll"
    pe = pefile.PE(str(dll_path))
    base = pe.OPTIONAL_HEADER.ImageBase
    size = pe.OPTIONAL_HEADER.SizeOfImage

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(base, align(size, 0x1000))
    uc.mem_write(base, pe.get_memory_mapped_image())
    uc.mem_map(0x300000, 0x2000)
    uc.mem_map(0x400000, 0x10000)
    uc.mem_map(0x1000000, 0x400000)  # Heap + stream buffer
    uc.reg_write(UC_ARM_REG_SP, 0x40F000)

    calls = {}
    def add_stub(name):
        a = 0x300000 + 4 * len(calls)
        calls[a] = name
        uc.mem_write(a, struct.pack("<I", 0xE12FFF1E))
        return a

    exports = {}
    for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        if exp.name:
            exports[exp.name.decode("ascii")] = base + exp.address

    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll_name = entry.dll.decode("ascii").lower()
        for imp in entry.imports:
            sym = imp.name.decode("ascii") if imp.name else f"ord#{imp.ordinal}"
            uc.mem_write(imp.address, struct.pack("<I", add_stub(f"{dll_name}!{sym}")))

    state = dict(
        heap_ptr=0x1000000,
        allocs={},
        pvr_events=[],
        cmd_buf=0x1380000,
    )
    fake_pvr = 0x13C0000
    uc.mem_write(fake_pvr, b"\0" * 0x100)

    def code_hook(u, address, _sz, _data):
        if address not in calls:
            return
        name = calls[address]
        r0, r1, r2, r3 = (u.reg_read(UC_ARM_REG_R0 + i) for i in range(4))
        sp = u.reg_read(UC_ARM_REG_SP)
        lr = u.reg_read(UC_ARM_REG_LR)
        ret = 0

        if name == "coredll.dll!ord#1041":  # malloc
            sz = max(1, r0)
            ptr = state["heap_ptr"]
            state["heap_ptr"] += align(sz, 16)
            state["allocs"][ptr] = sz
            ret = ptr
        elif name == "coredll.dll!ord#1018":  # free
            if r0:
                assert r0 in state["allocs"], f"free of unknown ptr 0x{r0:x} from 0x{lr:x}"
                del state["allocs"][r0]
            ret = 0
        elif name == "coredll.dll!ord#1044":  # memcpy
            if r2:
                u.mem_write(r0, bytes(u.mem_read(r1, r2)))
            ret = r0
        elif name == "coredll.dll!ord#1047":  # memset
            if r2:
                u.mem_write(r0, bytes([r1 & 0xFF]) * r2)
            ret = r0
        elif name == "pvr_mved1.dll!PVRInitialise":
            state["pvr_events"].append(("PVRInitialise", r1, r2))
            assert r1 == 0 and r2 == 7  # codec 7 = H.264
            u.mem_write(r0, struct.pack("<I", fake_pvr))
            ret = 0
        elif name == "pvr_mved1.dll!PVREnableSurfMgr":
            state["pvr_events"].append(("PVREnableSurfMgr", r0, r1))
            assert r0 == fake_pvr and r1 == 0
            u.mem_write(fake_pvr + 0x40, struct.pack("<I", 1))
            ret = 0
        elif name == "pvr_mved1.dll!PVRVDAGetCoreCapabilities":
            state["pvr_events"].append(("PVRVDAGetCoreCapabilities", r0))
            ret = 0
        elif name == "pvr_mved1.dll!PVRVDAGetCmdBuffer":
            arg4 = struct.unpack("<I", u.mem_read(sp, 4))[0]
            state["pvr_events"].append(("PVRVDAGetCmdBuffer", r0, r1))
            u.mem_write(arg4, struct.pack("<I", state["cmd_buf"]))
            ret = 0
        elif name == "pvr_mved1.dll!PVRDeinitialise":
            state["pvr_events"].append(("PVRDeinitialise",))
            ret = 0
        elif name == "pvr_mved1.dll!PVRVDACmdBufferRelease":
            state["pvr_events"].append(("PVRVDACmdBufferRelease",))
            ret = 0
        else:
            raise AssertionError(f"Unhandled import {name} (r0=0x{r0:x}, lr=0x{lr:x})")

        u.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    stream = STREAM_PATH.read_bytes()
    stream_addr = 0x1300000
    assert len(stream) < 0x80000
    uc.mem_write(stream_addr, stream)

    uc.hook_add(UC_HOOK_CODE, code_hook, begin=0x300000, end=0x300FFF)

    ctx = call_arm(uc, exports["h264_dec_open"], 0, 0, 1)
    assert ctx != 0, "h264_dec_open(0, 0, 1) returned NULL"
    assert ("PVRInitialise", 0, 7) in state["pvr_events"]
    assert ("PVREnableSurfMgr", fake_pvr, 0) in state["pvr_events"]

    param_addr = 0x400200
    uc.mem_write(param_addr, struct.pack("<6I", 0, 0, 0, stream_addr, len(stream), 0))
    rc_hdr = struct.unpack("<i", struct.pack("<I", call_arm(uc, exports["h264_dec_header"], ctx, param_addr)))[0]
    assert rc_hdr == 0, f"h264_dec_header failed with rc={rc_hdr}"
    _, hdr_w, hdr_h, next_buf, rem_len, _ = struct.unpack("<6I", uc.mem_read(param_addr, 24))
    assert (hdr_w, hdr_h) == (800, 480), f"Expected 800x480 from H264FULL.264, got {hdr_w}x{hdr_h}"
    assert next_buf > stream_addr and rem_len < len(stream)

    call_arm(uc, exports["h264_dec_close"], ctx)
    assert ("PVRDeinitialise",) in state["pvr_events"]
    assert not state["allocs"], f"Memory leak in h264decdll: {state['allocs']}"
    print("PASS OEM ABI real h264decdll.dll (open=0x%x, 800x480 header, clean close)" % ctx)


def build_frame_sizes():
    """Group Annex-B NALUs in H264FULL.264 into 250 access units (SPS+PPS+IDR or P slice)."""
    stream = STREAM_PATH.read_bytes()
    n = len(stream)
    starts = []
    i = 0
    while i <= n - 4:
        if stream[i:i + 4] == b"\x00\x00\x00\x01":
            starts.append(i)
            i += 4
        else:
            i += 1
    au_starts = []
    pending_start = None
    for p in starts:
        ntype = stream[p + 4] & 0x1F
        if pending_start is None:
            pending_start = p
        if ntype in (1, 5):
            au_starts.append(pending_start)
            pending_start = None
    assert len(au_starts) == 250, f"Expected 250 AUs, got {len(au_starts)}"
    lengths = []
    for k, s in enumerate(au_starts):
        e = au_starts[k + 1] if k + 1 < len(au_starts) else n
        lengths.append(e - s)
    assert sum(lengths) == n
    return lengths


FRAME_LENGTHS = build_frame_sizes()
STREAM_BYTES = STREAM_PATH.read_bytes()


def run_exe_case(scenario, base):
    pe = pefile.PE(str(EXE_PATH))
    assert pe.FILE_HEADER.Machine == 0x1C0 and pe.OPTIONAL_HEADER.Subsystem == 9
    assert len(pe.DIRECTORY_ENTRY_IMPORT) == 1
    dll = pe.DIRECTORY_ENTRY_IMPORT[0]
    assert dll.dll.lower() == b"coredll.dll"
    for s in pe.sections:
        assert s.Name.rstrip(b"\0") != b".data", "Unexpected .data section"

    size = pe.OPTIONAL_HEADER.SizeOfImage
    assert 0 < size <= 0x180000 and size % 4096 == 0
    if base != pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(base, size)
    uc.mem_write(base, pe.get_memory_mapped_image())
    api = 0x300000
    end = api + 0xFF0
    uc.mem_map(api, 0x2000)
    uc.mem_map(0x200000, 0x20000)  # stack + OEM scratch
    uc.reg_write(UC_ARM_REG_SP, 0x21FFE0)
    uc.reg_write(UC_ARM_REG_LR, end)

    stubs = {}
    def stub(name):
        a = api + 4 * len(stubs)
        stubs[a] = name
        uc.mem_write(a, struct.pack("<I", 0xE12FFF1E))
        return a

    for s in dll.imports:
        uc.mem_write(s.address, struct.pack("<I", stub(s.name.decode())))

    opt_stubs = {n: stub(n) for n in ("FlushFileBuffers", "GetIdleTime")}

    oem_exports = {
        "vr": (0x70010000, (
            "CVR_CreateVideoRender", "CVR_DeleteVideoRender", "CVR_SetVideoFormat",
            "CVR_SetDisplayMode", "CVR_SetDstRect", "CVR_SetRenderLayer", "CVR_WaitComplete",
            "CVR_CreateSurface", "CVR_DestroySurface", "CVR_LockSurface", "CVR_UnlockSurface", "CVR_Render",
        )),
        "bsm": (0x70020000, ("BSM_Init", "BSM_DeInit", "BSM_OutputSurf")),
        "h264": (0x70030000, (
            "h264_dec_open", "h264_dec_header", "h264_dec_process",
            "h264_dec_surface_lock", "h264_dec_surface_unlock", "h264_dec_close",
        )),
    }
    oem_procs = {}
    for handle, names in oem_exports.values():
        for nm in names:
            oem_procs[(handle, nm)] = stub(f"OEM:{nm}")

    folder = DEVICE["folder"]
    if scenario == "wrongdir":
        folder = "\\Windows\\"
    elif scenario == "internal":
        folder = "\\NAND FLASH\\CEProbe\\"
    exe_full = folder + "H264TEST.EXE"

    existing = set()
    if scenario == "existing":
        existing.add((folder + "H201.TXT").lower())

    stream_vfs = STREAM_BYTES
    if scenario == "missing_stream":
        stream_vfs = None
    elif scenario == "empty_stream":
        stream_vfs = b""

    events = deque()
    # Rating screen clicks / timer expiration are injected on SetTimer(h, 1, 30000, 0)
    # so PeekMessageW during playback doesn't consume post-playback rating inputs early.

    state = dict(
        err=0,
        tick=1000,
        idle=500,
        next_h=100,
        read_handles={},
        write_handles={},
        reports={},
        attempts=[],
        loaded_libs=[],
        freed_libs=[],
        call_seq=[],
        gdi_objs=set(),
        fonts=set(),
        wnd_open=False,
        wnd_proc=0,
        timer_on=False,
        boxes=[],
        closed_properly=False,
        vr_obj=0,
        bsm_vr=0,
        fb_surf=0,
        fb_buf_addr=0x208000,
        dec_ctx=0,
        dec_surf_mgr=None,
        dec_au=0,
        dec_drain=False,
        dec_calls=0,
        mode1_frames=0,
        fb_rendered_frames=[],
        last_seen_inbuf_drain=None,
        user_stop_injected=False,
    )

    fb_planar_addr = 0x600000
    uc.mem_map(fb_planar_addr, 0x200000)  # Mock YV12/I420 decode buffer + CVR surface buffer
    # Fill distinct Y/U/V test pattern in fb_planar_addr
    y_sz = 800 * 480
    uv_sz = 400 * 240
    uc.mem_write(fb_planar_addr, b"\x5A" * y_sz + b"\x33" * uv_sz + b"\xCC" * uv_sz)
    fb_cvr_buf = fb_planar_addr + 0x100000
    fb_surf_struct = 0x204000

    def alloc_h():
        h = state["next_h"]
        state["next_h"] += 1
        return h

    def readstr(ptr):
        buf = bytearray()
        for i in range(1024):
            ch = uc.mem_read(ptr + i * 2, 2)
            if ch == b"\0\0":
                return buf.decode("utf-16le")
            buf += ch
        raise ValueError("unterminated string")

    def wstr(ptr, s):
        uc.mem_write(ptr, (s + "\0").encode("utf-16le"))

    def uint(ptr, v):
        uc.mem_write(ptr, struct.pack("<I", v & 0xFFFFFFFF))

    def finish_report(path_key, handle):
        if handle not in state["write_handles"]:
            return
        state["reports"][path_key] = bytes(state["write_handles"].pop(handle)).decode("utf-16le")

    def hook(u, addr, _sz, _data):
        call = stubs[addr]
        r = [u.reg_read(UC_ARM_REG_R0 + i) for i in range(4)]
        sp = u.reg_read(UC_ARM_REG_SP)
        sargs = struct.unpack("<8I", u.mem_read(sp, 32))
        a, b, c, d = r
        ret = 1

        if call == "GetModuleFileNameW":
            wstr(b, exe_full)
            ret = len(exe_full)
        elif call == "GetVersionExW":
            u.mem_write(a, struct.pack("<5I", 276, *DEVICE["os"], DEVICE["platform"]))
        elif call == "GetSystemInfo":
            u.mem_write(a, struct.pack("<HH7IHH", DEVICE["arch"], 0, DEVICE["page"], 0, 0, 1, DEVICE["cores"], DEVICE["cpu"], 65536, *DEVICE["level"]))
        elif call == "GlobalMemoryStatus":
            u.mem_write(a, struct.pack("<8I", 32, 0, DEVICE["ram"], DEVICE["free"], 0, 0, 0, DEVICE["virtual"]))
        elif call == "GetSystemMetrics":
            ret = DEVICE["display"][a]
        elif call == "GetModuleHandleW":
            ret = 0x999000 if a == 0 else 0x888000
        elif call == "GetProcAddressW":
            name = readstr(b)
            if a == 0x888000:
                ret = opt_stubs.get(name, 0)
            else:
                ret = oem_procs.get((a, name), 0)
        elif call == "GetLastError":
            ret = state["err"]
        elif call == "GetTickCount":
            state["tick"] += 1
            ret = state["tick"]
        elif call == "GetIdleTime":
            ret = state["idle"]
        elif call == "Sleep":
            state["tick"] += a
            state["idle"] += (a * 70) // 100  # 30% busy during sleeps
            ret = 0
        elif call == "FlushFileBuffers":
            ret = 1
        elif call == "CreateFileW":
            path = readstr(a)
            disp = sargs[0]
            if disp == 1:  # CREATE_NEW report
                state["attempts"].append(path)
                if scenario == "readonly":
                    state["err"] = 5
                    ret = 0xFFFFFFFF
                elif path.lower() in existing:
                    state["err"] = 80
                    ret = 0xFFFFFFFF
                else:
                    h = alloc_h()
                    state["write_handles"][h] = (path, bytearray())
                    ret = h
            elif disp == 3:  # OPEN_EXISTING stream
                assert path.lower() == "\\usb disk\\cevideo\\h264full.264"
                if stream_vfs is None:
                    state["err"] = 2
                    ret = 0xFFFFFFFF
                else:
                    h = alloc_h()
                    state["read_handles"][h] = [stream_vfs, 0]
                    ret = h
            else:
                raise AssertionError(f"Unexpected disp {disp}")
        elif call == "GetFileSize":
            data, _ = state["read_handles"][a]
            if b:
                uint(b, 0)
            ret = len(data)
        elif call == "ReadFile":
            rec = state["read_handles"][a]
            pos = rec[1]
            chunk = rec[0][pos:pos + c]
            u.mem_write(b, chunk)
            rec[1] += len(chunk)
            uint(d, len(chunk))
            ret = 1
        elif call == "WriteFile":
            if scenario == "write_error":
                state["err"] = 29
                ret = 0
            else:
                path, buf = state["write_handles"][a]
                buf.extend(bytes(u.mem_read(b, c)))
                uint(d, c)
                ret = 1
        elif call == "CloseHandle":
            if a in state["read_handles"]:
                del state["read_handles"][a]
            elif a in state["write_handles"]:
                path, buf = state["write_handles"].pop(a)
                state["reports"][path] = bytes(buf).decode("utf-16le")
            else:
                raise AssertionError(f"Close unknown handle {a}")
            ret = 1
        elif call == "LoadLibraryW":
            path = readstr(a)
            if scenario == "missing_dll" and "BHSurfMgr" in path:
                state["err"] = 126
                ret = 0
            elif path.endswith("BHVidRenderer.dll"):
                assert state["loaded_libs"] == []
                state["loaded_libs"].append("VR")
                ret = 0x70010000
            elif path.endswith("BHSurfMgr.dll"):
                assert state["loaded_libs"] == ["VR"]
                state["loaded_libs"].append("BSM")
                ret = 0x70020000
            elif path.endswith("h264decdll.dll"):
                assert state["loaded_libs"] == ["VR", "BSM"]
                state["loaded_libs"].append("H264")
                ret = 0x70030000
            else:
                raise AssertionError(f"Unexpected DLL load {path}")
        elif call == "FreeLibrary":
            tag = {0x70010000: "VR", 0x70020000: "BSM", 0x70030000: "H264"}[a]
            state["freed_libs"].append(tag)
            ret = 1
        elif call == "RegisterClassW":
            state["wnd_proc"] = struct.unpack("<I", u.mem_read(a + 4, 4))[0]
            ret = 1
        elif call == "CreateWindowExW":
            state["wnd_open"] = True
            ret = 0x7777
        elif call == "ShowWindow" or call == "UpdateWindow":
            ret = 1
        elif call == "CreateFontIndirectW":
            h = alloc_h()
            state["fonts"].add(h)
            ret = h
        elif call == "CreateSolidBrush":
            h = alloc_h()
            state["gdi_objs"].add(h)
            ret = h
        elif call == "DeleteObject":
            state["gdi_objs"].discard(a)
            state["fonts"].discard(a)
            ret = 1
        elif call in ("BeginPaint", "EndPaint", "FillRect", "DrawTextW", "SetBkMode", "SetTextColor", "SelectObject", "InvalidateRect"):
            if call == "InvalidateRect":
                events.appendleft((15, 0, 0))
            ret = 1
        elif call == "SetTimer":
            assert b == 1 and c == 30000
            state["timer_on"] = True
            if scenario == "rating_timeout":
                events.append((0x113, 1, 0))
            else:
                events.extend([(0x201, 1, 120 + (330 << 16)), (0x202, 0, 120 + (330 << 16))])
            ret = 1
        elif call == "KillTimer":
            state["timer_on"] = False
            ret = 1
        elif call == "PeekMessageW":
            if events:
                msg, w, l = events.popleft()
                u.mem_write(a, struct.pack("<4I", 0x7777, msg, w, l))
                ret = 1
            else:
                ret = 0
        elif call == "GetMessageW":
            if state["closed_properly"]:
                ret = 0
            elif events:
                msg, w, l = events.popleft()
                u.mem_write(a, struct.pack("<4I", 0x7777, msg, w, l))
                ret = 1
            else:
                raise AssertionError("GetMessageW ran out of events")
        elif call == "DispatchMessageW":
            m = struct.unpack("<4I", u.mem_read(a, 16))
            for idx, v in enumerate(m):
                u.reg_write(UC_ARM_REG_R0 + idx, v)
            u.reg_write(UC_ARM_REG_PC, state["wnd_proc"])
            return
        elif call == "DefWindowProcW":
            ret = 0
        elif call == "DestroyWindow":
            state["wnd_open"] = False
            events.clear()
            events.append((2, 0, 0))
            ret = 1
        elif call == "PostQuitMessage":
            state["closed_properly"] = True
            ret = 0
        elif call == "MessageBoxW":
            state["boxes"].append(readstr(b))
            ret = 1
        elif call == "OEM:CVR_CreateVideoRender":
            assert b == 0x7777
            state["vr_obj"] = 0xAA000001
            uint(a, state["vr_obj"])
            state["call_seq"].append("CVR_Create")
            ret = 0
        elif call == "OEM:BSM_Init":
            assert a == state["vr_obj"] and a != 0
            state["bsm_vr"] = a
            state["call_seq"].append("BSM_Init")
            ret = 0
        elif call == "OEM:CVR_SetVideoFormat":
            assert a == state["vr_obj"] and b == 1 and c == 800 and d == 480
            src_r = struct.unpack("<4i", u.mem_read(sargs[0], 16))
            assert src_r == (0, 0, 800, 480)
            y_s = struct.unpack("<I", u.mem_read(sargs[1], 4))[0]
            uv_s = struct.unpack("<I", u.mem_read(sargs[2], 4))[0]
            assert y_s == 800 and uv_s == 400
            state["call_seq"].append("CVR_Fmt")
            ret = 0
        elif call == "OEM:CVR_SetDisplayMode":
            assert (a, b, c, d) == (state["vr_obj"], 0, 0, 0)
            ret = 0
        elif call == "OEM:CVR_SetDstRect":
            assert (a, b, c, d, sargs[0]) == (state["vr_obj"], 0, 0, 0x3F800000, 0x3F800000)
            ret = 0
        elif call == "OEM:CVR_SetRenderLayer":
            assert (a, b, c, d) == (state["vr_obj"], 0, 0, 0)
            ret = 0
        elif call == "OEM:h264_dec_open":
            assert (a, b) == (0, 0) and c in (0, 1)
            assert state["dec_ctx"] == 0, "Previous decoder ctx not closed before reopen!"
            state["dec_ctx"] = 0xBB000001 if c == 1 else 0xBB000002
            state["dec_surf_mgr"] = c
            state["dec_au"] = 0
            state["dec_drain"] = False
            state["dec_calls"] = 0
            state["call_seq"].append(f"Open({c})")
            ret = state["dec_ctx"]
        elif call == "OEM:h264_dec_header":
            assert a == state["dec_ctx"]
            p = struct.unpack("<6I", u.mem_read(b, 24))
            assert p[3] != 0 and p[4] == len(STREAM_BYTES)
            if scenario == "header_fail":
                ret = 0xFFFFFFFF
            else:
                u.mem_write(b + 4, struct.pack("<II", 800, 480))
                state["call_seq"].append("Header")
                ret = 0
        elif call == "OEM:h264_dec_process":
            assert a == state["dec_ctx"]
            p = struct.unpack("<6I", u.mem_read(b, 24))
            in_buf, in_len = p[3], p[4]
            assert in_buf != 0 and in_len >= 4
            state["dec_calls"] += 1
            if state["dec_drain"]:
                # CRITICAL CHECK: on drain call (-11 previously), inBuf MUST stay at the SAME feed offset!
                assert in_buf == state["last_seen_inbuf_drain"], (
                    f"Drain call advanced inBuf! {hex(in_buf)} vs {hex(state['last_seen_inbuf_drain'])}"
                )
                state["dec_drain"] = False
                consumed = 0
                rc = 0
            else:
                au_idx = state["dec_au"] % 250
                consumed = FRAME_LENGTHS[au_idx]
                assert in_len >= consumed, f"AU {au_idx} needs {consumed} bytes, got {in_len}"
                state["dec_au"] += 1
                # Trigger -11 DPB drain on call #4 in normal mode
                if scenario in ("normal", "existing") and state["dec_calls"] == 4:
                    rc = -11 & 0xFFFFFFFF
                    state["dec_drain"] = True
                    # Remember expected feed offset AFTER this call's consumed advance
                    state["last_seen_inbuf_drain"] = in_buf + consumed
                else:
                    rc = 0
            state["tick"] += 4  # 4ms hardware decode time
            out_surf = 0
            if state["dec_surf_mgr"] == 1 and scenario != "fallback_copy":
                out_surf = 0xCC000010 + state["dec_au"]
            u.mem_write(b + 4, struct.pack("<IIII", 800, 480, in_buf + consumed + 4, consumed))
            uint(b + 20, out_surf)
            if scenario == "user_stop" and state["dec_calls"] == 12 and not state["user_stop_injected"]:
                events.append((0x201, 1, 400 + (240 << 16)))
                state["user_stop_injected"] = True
            ret = rc
        elif call == "OEM:CVR_WaitComplete":
            assert a == state["vr_obj"]
            state["tick"] += 1
            ret = 0
        elif call == "OEM:BSM_OutputSurf":
            assert state["bsm_vr"] == state["vr_obj"] and b == 0 and a >= 0xCC000000
            state["mode1_frames"] += 1
            ret = 0
        elif call == "OEM:CVR_CreateSurface":
            assert a == state["vr_obj"] and c == 1
            state["fb_surf"] = fb_surf_struct
            u.mem_write(fb_surf_struct, b"\0" * 0x4C)
            u.mem_write(fb_surf_struct + 0x24, struct.pack("<II", 800, 480))
            uint(b, fb_surf_struct)
            state["call_seq"].append("CVR_CreateSurface")
            ret = 0
        elif call == "OEM:h264_dec_surface_lock":
            assert a == state["dec_ctx"] and b != 0 and c != 0
            u.mem_write(d, struct.pack("<3I", fb_planar_addr, fb_planar_addr + y_sz, fb_planar_addr + y_sz + uv_sz))
            ret = 0
        elif call == "OEM:CVR_LockSurface":
            assert a == state["vr_obj"] and b == fb_surf_struct
            u.mem_write(fb_surf_struct + 4, struct.pack("<II", fb_cvr_buf, 0x88000000))
            ret = 0
        elif call == "OEM:CVR_UnlockSurface":
            assert a == state["vr_obj"] and b == fb_surf_struct
            ret = 0
        elif call == "OEM:CVR_Render":
            assert a == state["vr_obj"] and b == fb_surf_struct and c == 0
            # Verify copied I420 frame pixels intact
            sample = bytes(u.mem_read(fb_cvr_buf, 16))
            assert sample == b"\x5A" * 16
            sample_v = bytes(u.mem_read(fb_cvr_buf + y_sz + uv_sz, 16))
            assert sample_v == b"\xCC" * 16
            state["fb_rendered_frames"].append(len(state["fb_rendered_frames"]))
            ret = 0
        elif call == "OEM:h264_dec_surface_unlock":
            assert a == state["dec_ctx"]
            ret = 0
        elif call == "OEM:CVR_DestroySurface":
            assert a == state["vr_obj"] and b == fb_surf_struct
            state["fb_surf"] = 0
            state["call_seq"].append("CVR_DestroySurface")
            ret = 0
        elif call == "OEM:h264_dec_close":
            assert a == state["dec_ctx"]
            state["dec_ctx"] = 0
            state["call_seq"].append("Close")
            ret = 0
        elif call == "OEM:BSM_DeInit":
            state["bsm_vr"] = 0
            state["call_seq"].append("BSM_DeInit")
            ret = 0
        elif call == "OEM:CVR_DeleteVideoRender":
            assert a == state["vr_obj"]
            state["vr_obj"] = 0
            state["call_seq"].append("CVR_Delete")
            ret = 0
        else:
            raise AssertionError(f"Unhandled call: {call}")

        u.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    uc.hook_add(UC_HOOK_CODE, hook, begin=api, end=api + 0x1FFF)
    entry = base + pe.OPTIONAL_HEADER.AddressOfEntryPoint
    uc.emu_start(entry, end, count=200_000_000)
    assert uc.reg_read(UC_ARM_REG_PC) == end, f"{scenario} did not reach exit"

    # Common resource leak checks across ALL scenarios
    assert not state["read_handles"], f"Unclosed read handles: {state['read_handles']}"
    assert not state["write_handles"], f"Unclosed write handles: {state['write_handles']}"
    assert state["dec_ctx"] == 0, f"Leaked h264 ctx"
    assert state["bsm_vr"] == 0, f"BSM_DeInit not called"
    assert state["vr_obj"] == 0, f"Leaked VR object"
    assert state["fb_surf"] == 0, f"Leaked CVR fallback surface"
    assert state["freed_libs"] == list(reversed(state["loaded_libs"])), (
        f"Library teardown mismatch: loaded={state['loaded_libs']} freed={state['freed_libs']}"
    )
    assert not state["wnd_open"] and not state["timer_on"]
    assert not state["gdi_objs"] and not state["fonts"]

    if scenario in ("wrongdir", "internal"):
        assert not state["attempts"] and not state["reports"]
        assert "Path error 123" in state["boxes"][0]
    elif scenario == "readonly":
        assert not state["reports"] and "Create error 5" in state["boxes"][0]
    elif scenario == "write_error":
        assert "Write error 29" in state["boxes"][0]
    elif scenario == "missing_stream":
        text = next(iter(state["reports"].values()))
        assert "STREAM_ERR: open=2" in text and not state["loaded_libs"]
        assert "Missing H264FULL.264" in state["boxes"][0]
    elif scenario == "missing_dll":
        text = next(iter(state["reports"].values()))
        assert state["loaded_libs"] == ["VR"] and state["freed_libs"] == ["VR"]
        assert "LOAD_BSM_RES: handle=0x00000000 err=126" in text
    elif scenario == "header_fail":
        text = next(iter(state["reports"].values()))
        assert "DEC_HDR: rc=-1" in text and "TEARDOWN_OK" in text
    elif scenario == "fallback_copy":
        text = next(iter(state["reports"].values()))
        assert "PASS1: decoded=250 rendered=0 nullSurf=250" in text
        assert "FALLBACK: decoded=50 rendered=50" in text
        assert "Fallback 50/50" in state["boxes"][0]
        assert len(state["fb_rendered_frames"]) == 50
    elif scenario == "user_stop":
        text = next(iter(state["reports"].values()))
        assert "USER_STOP=1 TIMEOUT=0 VERDICT=1" in text
        assert state["mode1_frames"] == 12
        assert "PASS2:" not in text and "FALLBACK:" not in text
    elif scenario == "rating_timeout":
        assert not state["boxes"]
        text = next(iter(state["reports"].values()))
        assert "USER_STOP=0 TIMEOUT=1 VERDICT=0" in text
    else:
        name = "H202.TXT" if scenario == "existing" else "H201.TXT"
        rep_key = (folder + name).lower()
        matching = [v for k, v in state["reports"].items() if k.lower() == rep_key]
        assert len(matching) == 1
        text = matching[0]
        assert f"Saved: {name}" in state["boxes"][0]
        assert "PASS1: decoded=250 rendered=250 nullSurf=0 drain=1" in text
        assert "PASS2: decoded=100 rendered=100" in text
        assert "waitErr=0 outErr=0 lastRc=0" in text
        assert "TEARDOWN_OK" in text
        assert "USER_STOP=0 TIMEOUT=0 VERDICT=1 (正常流畅)" in text
        assert text.endswith("[END]\r\n")
        assert state["mode1_frames"] == 350

    print(f"PASS 0x{base:x} H264TEST {scenario}")


if __name__ == "__main__":
    test_real_bsm_abi()
    test_real_h264decdll_abi()
    scenarios = [
        "normal", "existing", "wrongdir", "internal", "readonly", "write_error",
        "missing_stream", "missing_dll", "header_fail", "fallback_copy",
        "user_stop", "rating_timeout",
    ]
    for base_addr in (0x10000, 0x50000):
        for sc in scenarios:
            run_exe_case(sc, base_addr)
    print("ALL H264TEST OFFLINE VERIFICATION CHECKS PASSED.")
