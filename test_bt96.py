"""Unicorn ARM1136 verification suite for BT96 one-shot read-only probe."""
import struct
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_CPU_ARM_1136,
)

from build_bt96 import EXPECTED_COREDLL_IMPORTS, FORBIDDEN_READONLY_TOKENS

ROOT = Path(__file__).resolve().parent
EXE_PATH = ROOT / ".build/BTProbe96/BT96.EXE"
ELF_PATH = ROOT / ".build/BTProbe96/BT96.elf"

MOCK_NAV_INI = b"\\Storage Card\\CEProbe\\IPNCM695.EXE"
MOCK_CFG_INI = (
    b"[System]\r\n"
    b"AutoNavi=1\r\n"
    b"NaviPath=\\Storage Card\\CEProbe\\IPNCM695.EXE\r\n"
    b"MAC=11:22:33:44:55:66\r\n"
    b"Serial=SECRET-SN-999\r\n"
    b"UUID=12345678-ABCD\r\n"
    b"BtAddr=AA:BB:CC:DD:EE:FF\r\n"
    b"ID=SHOULD-HIDE\r\n"
    b"Title=\xd6\xd0\xce\xc4\r\n"
)


def _find_sym_addr(elf_path, name):
    with open(elf_path, "rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        return syms[0]["st_value"] if syms else None


def _run_bt96(mode):
    pe = pefile.PE(str(EXE_PATH))
    assert pe.FILE_HEADER.Machine == 448 and pe.OPTIONAL_HEADER.Subsystem == 9
    (dll_entry,) = pe.DIRECTORY_ENTRY_IMPORT
    assert dll_entry.dll.lower() == b"coredll.dll"
    imports = {imp.name.decode() for imp in dll_entry.imports}
    assert imports == EXPECTED_COREDLL_IMPORTS

    raw_exe = EXE_PATH.read_bytes()
    for tok in FORBIDDEN_READONLY_TOKENS:
        assert tok.encode("ascii") not in raw_exe and tok.encode("utf-16le") not in raw_exe

    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_1136)

    base = pe.OPTIONAL_HEADER.ImageBase
    if mode == "relocated":
        base = 0x90000
        pe.relocate_image(base)
    delta = base - pe.OPTIONAL_HEADER.ImageBase

    cpu.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
    cpu.mem_write(base, pe.get_memory_mapped_image())
    cpu.mem_map(0x200000, 128 * 1024)
    cpu.mem_map(0x300000, 4096)
    end = 0x300FF0
    cpu.reg_write(UC_ARM_REG_SP, 0x21FFF0)
    cpu.reg_write(UC_ARM_REG_LR, end)

    def w32(p, n):
        cpu.mem_write(p, struct.pack("<I", n & 0xFFFFFFFF))

    def put_wstr(p, s):
        cpu.mem_write(p, (s + "\0").encode("utf-16le"))

    def read_wstr(p):
        buf = bytearray()
        for i in range(0, 640, 2):
            ch = bytes(cpu.mem_read(p + i, 2))
            if ch == b"\x00\x00":
                break
            buf.extend(ch)
        return buf.decode("utf-16le", "replace")

    calls = {}

    def stub(s):
        ptr = 0x300000 + 4 * len(calls)
        calls[ptr] = s
        w32(ptr, 0xE12FFF1E)  # bx lr
        return ptr

    for imp in dll_entry.imports:
        w32(imp.address, stub(imp.name.decode()))

    # Mock registry tree: handle -> (values_list, subkeys_dict)
    reg_tree = {
        "init": ([("Launch80", 1, "Manager.exe"), ("Depend80", 3, b"\x14\x00\x1e\x00")], {}),
        "Explorer\\Shell Folders": ([("StartUp", 1, "\\Windows\\StartUp")], {}),
        "System\\StorageManager\\Profiles\\SDMemory": ([("Folder", 1, "Storage Card")], {}),
        "System\\StorageManager\\Profiles\\MMC": ([("Folder", 1, "MMC")], {}),
        "System\\CurrentControlSet\\Control\\Power": ([("Timeouts", 4, 0)], {}),
        "Software": ([], {"Roadrover": ([("AutoRun", 4, 1), ("MAC", 1, "DE:AD:BE:EF:00:01")], {})}),
        "Software\\Roadrover": ([("AutoRun", 4, 1), ("MAC", 1, "DE:AD:BE:EF:00:01")], {}),
        "HARDWARE\\DEVICEMAP\\TOUCH": (
            [("CalibrationData", 1, "512,384 100,100 900,100 900,900 100,900"),
             ("PressureThreshold", 4, 120),
             ("MaxCalError", 4, 8)],
            {},
        ),
        "Drivers\\BuiltIn": ([], {"TouchPanelX": ([("Dll", 1, "touch.dll"), ("SamplePeriod", 4, 10)], {})}),
        "Drivers\\BuiltIn\\TouchPanelX": ([("Dll", 1, "touch.dll"), ("SamplePeriod", 4, 10)], {}),
    }
    key_handles = {}
    next_kh = [100]

    def open_key(parent_h, sub):
        if parent_h == 0x80000002:
            full = sub
        else:
            p = key_handles.get(parent_h)
            if not p:
                return 2, 0
            full = p + "\\" + sub
        for k in reg_tree:
            if k.lower() == full.lower():
                h = next_kh[0]
                next_kh[0] += 1
                key_handles[h] = k
                return 0, h
        return 2, 0

    files_data = {
        "\\StaticStore\\I9\\Navigator.ini": MOCK_NAV_INI,
        "\\StaticStore\\I9\\CONFIG.INI": MOCK_CFG_INI,
        "\\StaticStore\\I9\\Sys\\boot.ini": b"[Boot]\r\nDelayMs=500\r\nPassword=1234\r\n",
    }
    dirs_data = {
        "\\Windows\\StartUp\\*": [("dummy.lnk", 0x20, 42)],
        "\\StaticStore\\I9\\*": [("Sys", 0x10, 0), ("CONFIG.INI", 0x20, len(MOCK_CFG_INI))],
        "\\StaticStore\\I9\\Sys\\*": [("boot.ini", 0x20, 35)],
    }

    output = bytearray()
    opened = set()
    read_cursors = {}
    find_iters = {}
    next_fh = [10]
    checkpoints = []
    messages = []
    err = [0]
    creates = [0]
    created_path = [""]
    trapped = [False]

    armv6_fn_addr = _find_sym_addr(ELF_PATH, "armv6_test_fn") + delta

    def hook_trap(uc, addr, size, data):
        if addr == armv6_fn_addr:
            trapped[0] = True
            uc.emu_stop()

    def hook_api(uc, addr, size, data):
        name = calls[addr]
        a, b, c, d = [uc.reg_read(UC_ARM_REG_R0 + i) for i in range(4)]
        sp = uc.reg_read(UC_ARM_REG_SP)
        stk = struct.unpack("<8I", uc.mem_read(sp, 32))
        ret = 1

        if name == "CreateFileW":
            path = read_wstr(a)
            disp = stk[0]
            if b == 0x40000000:
                if disp == 1:
                    if mode == "fallback_dir" and "CEProbe" in path:
                        ret = 0xFFFFFFFF
                        err[0] = 3
                    elif creates[0] == 0 and mode == "normal":
                        creates[0] += 1
                        ret = 0xFFFFFFFF
                        err[0] = 80
                    else:
                        creates[0] += 1
                        created_path[0] = path
                        ret = 1
                else:
                    assert disp == 3 and path == created_path[0]
                    ret = 1
            else:
                if path in files_data:
                    fh = next_fh[0]
                    next_fh[0] += 1
                    read_cursors[fh] = (path, 0)
                    ret = fh
                else:
                    ret = 0xFFFFFFFF
                    err[0] = 2
            if ret != 0xFFFFFFFF:
                opened.add(ret)
        elif name == "GetFileSize":
            p, _ = read_cursors[a]
            w32(b, 0)
            ret = len(files_data[p])
        elif name == "ReadFile":
            p, pos = read_cursors[a]
            chunk = files_data[p][pos:pos + c]
            uc.mem_write(b, chunk)
            read_cursors[a] = (p, pos + len(chunk))
            w32(d, len(chunk))
        elif name == "SetFilePointer":
            assert a == 1 and b == 0 and c == 0 and d == 2
            ret = len(output)
        elif name == "WriteFile":
            if mode == "writefail" and len(checkpoints) == 1:
                w32(d, 0)
                ret = 0
            else:
                data_bytes = bytes(uc.mem_read(b, c))
                output.extend(data_bytes)
                w32(d, len(data_bytes))
        elif name == "CloseHandle":
            opened.remove(a)
            if a == 1:
                checkpoints.append(len(output))
        elif name == "FindFirstFileW":
            pat = read_wstr(a)
            entries = dirs_data.get(pat)
            if not entries:
                ret = 0xFFFFFFFF
                err[0] = 18
            else:
                fh = next_fh[0]
                next_fh[0] += 1
                find_iters[fh] = [entries, 0]
                nm, attr, sz = entries[0]
                find_iters[fh][1] = 1
                uc.mem_write(b, b"\x00" * 560)
                w32(b, attr)
                w32(b + 32, sz)
                put_wstr(b + 40, nm)
                ret = fh
        elif name == "FindNextFileW":
            entries, idx = find_iters[a]
            if idx >= len(entries):
                ret = 0
                err[0] = 18
            else:
                nm, attr, sz = entries[idx]
                find_iters[a][1] = idx + 1
                uc.mem_write(b, b"\x00" * 560)
                w32(b, attr)
                w32(b + 32, sz)
                put_wstr(b + 40, nm)
                ret = 1
        elif name == "FindClose":
            find_iters.pop(a, None)
            ret = 1
        elif name == "GetLastError":
            ret = err[0]
        elif name == "GetModuleHandleW":
            assert read_wstr(a).lower() == "coredll.dll"
            ret = 0x50000
        elif name == "GetProcAddressW":
            fn = read_wstr(b)
            assert fn in ("RegOpenKeyExW", "RegQueryValueExW", "RegEnumValueW", "RegEnumKeyExW", "RegCloseKey")
            ret = 0 if mode == "missing_reg" else stub(fn)
        elif name == "RegOpenKeyExW":
            rc, kh = open_key(a, read_wstr(b))
            if rc == 0:
                w32(stk[0], kh)
            ret = rc
        elif name == "RegQueryValueExW":
            kname = key_handles.get(a)
            vname = read_wstr(b)
            if not kname:
                ret = 2
            else:
                found = None
                for vn, vt, vd in reg_tree[kname][0]:
                    if vn.lower() == vname.lower():
                        found = (vt, vd)
                        break
                if not found:
                    ret = 2
                else:
                    vt, vd = found
                    raw = (vd + "\0").encode("utf-16le") if vt == 1 else (struct.pack("<I", vd) if vt == 4 else vd)
                    if stk[0]:
                        w32(d, vt)
                        w32(stk[1], len(raw))
                        uc.mem_write(stk[0], raw)
                    ret = 0
        elif name == "RegEnumValueW":
            kname = key_handles.get(a)
            vals = reg_tree[kname][0] if kname else []
            if b >= len(vals):
                ret = 259
            else:
                vn, vt, vd = vals[b]
                raw = (vd + "\0").encode("utf-16le") if vt == 1 else (struct.pack("<I", vd) if vt == 4 else vd)
                put_wstr(c, vn)
                w32(d, len(vn))
                w32(stk[1], vt)
                uc.mem_write(stk[2], raw)
                w32(stk[3], len(raw))
                ret = 0
        elif name == "RegEnumKeyExW":
            kname = key_handles.get(a)
            subs = list(reg_tree[kname][1].keys()) if kname else []
            if b >= len(subs):
                ret = 259
            else:
                sn = subs[b]
                put_wstr(c, sn)
                w32(d, len(sn))
                ret = 0
        elif name == "RegCloseKey":
            key_handles.pop(a, None)
            ret = 0
        elif name == "MessageBoxW":
            messages.append((read_wstr(b), read_wstr(c)))
            ret = 1
        else:
            raise AssertionError(f"Unexpected API call: {name}")

        uc.reg_write(UC_ARM_REG_R0, ret)

    cpu.hook_add(UC_HOOK_CODE, hook_api, begin=0x300000, end=end - 4)
    if mode == "armv6_trap":
        cpu.hook_add(UC_HOOK_CODE, hook_trap, begin=armv6_fn_addr, end=armv6_fn_addr + 4)

    cpu.emu_start(base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, end, count=20_000_000)
    text = output.decode("utf-16-le", errors="replace")
    return text, messages, checkpoints, opened, created_path[0], trapped[0]


class TestBT96Probe(unittest.TestCase):
    def test_normal_and_relocated(self):
        for mode in ("normal", "relocated"):
            text, msgs, ckpts, opened, cpath, trapped = _run_bt96(mode)
            self.assertFalse(trapped)
            self.assertEqual(opened, set())
            self.assertEqual(len(ckpts), 5, f"{mode}: expected 5 flush checkpoints")
            self.assertEqual(len(msgs), 1)
            self.assertIn("完成", msgs[0][1])
            self.assertTrue(cpath.startswith("\\Storage Card\\CEProbe\\BT96"))
            self.assertIn("BT96 READONLY PROBE 1", text)
            self.assertIn("[AUTOSTART_REG]", text)
            self.assertIn("Launch80 (t1)=Manager.exe", text)
            self.assertIn("Folder (t1)=Storage Card", text)
            self.assertIn("AutoRun (t4)=1", text)
            self.assertIn("[OEM_CONFIG_READONLY]", text)
            self.assertIn("AutoNavi=1", text)
            self.assertIn("NaviPath=\\Storage Card\\CEProbe\\IPNCM695.EXE", text)
            self.assertIn("DelayMs=500", text)
            self.assertIn("[TOUCH_REG]", text)
            self.assertIn("CalibrationData (t1)=512,384", text)
            self.assertIn("PressureThreshold (t4)=120", text)
            self.assertIn("MaxCalError (t4)=8", text)
            self.assertIn("SamplePeriod (t4)=10", text)
            # Privacy redaction checks
            for secret in ("11:22:33:44:55:66", "DE:AD:BE:EF:00:01", "SECRET-SN-999",
                           "12345678-ABCD", "AA:BB:CC:DD:EE:FF", "SHOULD-HIDE", "Password=1234"):
                self.assertNotIn(secret, text, f"Secret leaked: {secret}")
            self.assertIn("[REDACTED]", text)
            # ARMv6 exact math checks
            self.assertIn("rev=0x78563412", text)
            self.assertIn("pkhbt=0x22221111", text)
            self.assertIn("uxtb16=0x00340078", text)
            self.assertIn("sadd16=0x00300003", text)
            self.assertIn("usad8=0x0000000F", text)
            self.assertIn("END stages=5 armv6_simd_ok=1", text)

    def test_armv6_trap_preserves_stages_1_to_4(self):
        text, msgs, ckpts, opened, _, trapped = _run_bt96("armv6_trap")
        self.assertTrue(trapped)
        self.assertEqual(opened, set(), "SD file handle must already be closed before ARMv6 test!")
        self.assertEqual(len(ckpts), 4)
        self.assertEqual(len(msgs), 0)
        self.assertIn("[AUTOSTART_REG]", text)
        self.assertIn("[OEM_CONFIG_READONLY]", text)
        self.assertIn("[TOUCH_REG]", text)
        self.assertIn("armv6_stage=entering_user_mode_insn_test", text)
        self.assertNotIn("END stages=5", text)

    def test_fallback_dir_missing_reg_and_writefail(self):
        text, msgs, ckpts, opened, cpath, _ = _run_bt96("fallback_dir")
        self.assertEqual(opened, set())
        self.assertTrue(cpath.startswith("\\Storage Card\\BT96"))
        self.assertIn("END stages=5 armv6_simd_ok=1", text)

        text, msgs, ckpts, opened, _, _ = _run_bt96("missing_reg")
        self.assertEqual(opened, set())
        self.assertIn("REG_UNAVAILABLE", text)
        self.assertIn("END stages=5 armv6_simd_ok=1", text)

        text, msgs, ckpts, opened, _, _ = _run_bt96("writefail")
        self.assertEqual(opened, set())
        self.assertEqual(len(msgs), 1)
        self.assertIn("失败", msgs[0][1])
        self.assertNotIn("END stages=5", text)


if __name__ == "__main__":
    unittest.main()
