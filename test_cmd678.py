"""ARMv4T Unicorn + report parser verification for 6.78 POST /command classification and HAP event updateViewArea."""
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

import build
from test_screen676 import hkdf_sha512_32

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report676  # noqa: E402

C678_FIELDS = (
    "Flags", "CmdModesChanged", "CmdRequestViewArea", "CmdDisableBt",
    "CmdRequestUi", "CmdOther", "CmdParseErr", "EvKeyReady",
    "EvUpdateSent", "EvWriteErr",
)

HARNESS_C = r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "cmd678.h"

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst; const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memset(void *dst, int v, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)v;
    return dst;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
    return 0;
}
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static Cmd678 g_cmd;

uint32_t harness_entry(uint32_t op, uint32_t a1, uint32_t a2, uint32_t a3) {
    if (op == 0) {
        cmd678_reset(&g_cmd);
        return 1;
    }
    if (op == 1) {
        cmd678_set_ev_key(&g_cmd, (const uint8_t *)a1);
        return 1;
    }
    if (op == 2) {
        cmd678_on_ev_accept(&g_cmd);
        return 1;
    }
    if (op == 3) {
        return (uint32_t)cmd678_record_ctrl(&g_cmd, (const uint8_t *)a1, (size_t)a2);
    }
    if (op == 4) {
        return (uint32_t)cmd678_seal_update_view_area(&g_cmd, (uint8_t *)a1, (size_t)a2);
    }
    if (op == 5) {
        return a1 < C678_COUNT ? g_cmd.st[a1] : 0xffffffffu;
    }
    (void)a3;
    return 0;
}
'''


class Arm678Runner:
    BASE = 0x00100000
    DATA = 0x00600000
    STACK = 0x00780000
    STOP = 0x007f0000

    def __init__(self):
        self._td = tempfile.TemporaryDirectory(prefix="arm678_")
        td = Path(self._td.name)
        src = td / "harness.c"
        src.write_text(HARNESS_C, encoding="utf-8")
        lib = ROOT / ".build/bear46/bearssl-0.6"
        objs = []
        cflags = (
            "-O2", "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
            "-I", str(ROOT / "net633"), "-I", str(lib / "inc"), "-I", str(lib / "src"),
        )
        for idx, cfile in enumerate((
            src,
            lib / "src/symcipher/chacha20_ct.c",
            lib / "src/symcipher/poly1305_ctmul32.c",
        )):
            obj = td / f"o{idx}.o"
            build.compile_arm(cfile, obj, *cflags)
            objs.append(obj)
        elf = td / "harness.elf"
        subprocess.run([
            str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections", "-e", "harness_entry",
            *[str(o) for o in objs], "-o", str(elf),
        ], check=True)
        raw = elf.read_bytes()
        e_phoff = struct.unpack_from("<I", raw, 28)[0]
        e_phentsize = struct.unpack_from("<H", raw, 42)[0]
        e_phnum = struct.unpack_from("<H", raw, 44)[0]
        self.entry = struct.unpack_from("<I", raw, 24)[0]
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.uc.mem_map(0x00000000, 0x00900000)
        for i in range(e_phnum):
            p_type, p_off, p_vaddr, _, p_filesz, p_memsz, _, _ = struct.unpack_from("<IIIIIIII", raw, e_phoff + i * e_phentsize)
            if p_type == 1:
                self.uc.mem_write(p_vaddr, raw[p_off:p_off + p_filesz])
                if p_memsz > p_filesz:
                    self.uc.mem_write(p_vaddr + p_filesz, b"\x00" * (p_memsz - p_filesz))

    def close(self):
        self._td.cleanup()

    def call(self, op, a1=0, a2=0, a3=0):
        self.uc.reg_write(UC_ARM_REG_R0, op & 0xffffffff)
        self.uc.reg_write(UC_ARM_REG_R1, a1 & 0xffffffff)
        self.uc.reg_write(UC_ARM_REG_R2, a2 & 0xffffffff)
        self.uc.reg_write(UC_ARM_REG_R3, a3 & 0xffffffff)
        self.uc.reg_write(UC_ARM_REG_SP, self.STACK)
        self.uc.reg_write(UC_ARM_REG_LR, self.STOP)
        self.uc.emu_start(self.entry, self.STOP)
        return self.uc.reg_read(UC_ARM_REG_R0)

    def stats(self):
        return {name: self.call(5, i) for i, name in enumerate(C678_FIELDS)}


class TestCmd678(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arm = Arm678Runner()

    @classmethod
    def tearDownClass(cls):
        cls.arm.close()

    def test_01_classify_all_command_types_and_bad_bplist(self):
        self.arm.call(0)
        buf = self.arm.DATA
        cases = [
            (plistlib.dumps({"type": "modesChanged", "params": {}}, fmt=plistlib.FMT_BINARY), 1),
            (plistlib.dumps({"type": "requestViewArea", "params": {"uuid": "e5f7a68d-7b0f-4305-984b-974f677a150b"}}, fmt=plistlib.FMT_BINARY), 2),
            (plistlib.dumps({"type": "disableBluetooth", "params": {}}, fmt=plistlib.FMT_BINARY), 3),
            (plistlib.dumps({"type": "requestUI", "params": {}}, fmt=plistlib.FMT_BINARY), 4),
            (plistlib.dumps({"type": "duckAudio", "params": {}}, fmt=plistlib.FMT_BINARY), 5),
            (b"not-a-bplist", 0),
        ]
        for payload, expected_kind in cases:
            self.arm.uc.mem_write(buf, payload)
            got = self.arm.call(3, buf, len(payload))
            self.assertEqual(got, expected_kind)
        st = self.arm.stats()
        self.assertEqual(st["CmdModesChanged"], 1)
        self.assertEqual(st["CmdRequestViewArea"], 1)
        self.assertEqual(st["CmdDisableBt"], 1)
        self.assertEqual(st["CmdRequestUi"], 1)
        self.assertEqual(st["CmdOther"], 1)
        self.assertEqual(st["CmdParseErr"], 1)

    def test_02_seal_hap_update_view_area_decrypts_cleanly(self):
        shared = bytes(range(0x20, 0x40))
        ev_write_key = hkdf_sha512_32(shared, b"Events-Salt", b"Events-Write-Encryption-Key")
        self.arm.call(0)
        key_addr = self.arm.DATA
        out_addr = self.arm.DATA + 0x1000
        self.arm.uc.mem_write(key_addr, ev_write_key)
        self.arm.call(1, key_addr)
        self.arm.call(2)

        aead = ChaCha20Poly1305(ev_write_key)
        for expected_cseq, expected_ctr in ((1, 0), (2, 1)):
            wn = self.arm.call(4, out_addr, 416)
            self.assertGreater(wn, 200)
            wire = bytes(self.arm.uc.mem_read(out_addr, wn))
            aad = wire[:2]
            plen = struct.unpack("<H", aad)[0]
            self.assertEqual(len(wire), 2 + plen + 16)
            nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", expected_ctr)
            plain = aead.decrypt(nonce, wire[2:], aad)
            hdr_end = plain.index(b"\r\n\r\n")
            hdr = plain[:hdr_end].decode("ascii")
            body = plain[hdr_end + 4:]
            self.assertIn("POST /command RTSP/1.0\r\n", hdr)
            self.assertIn("Content-Type: application/x-apple-binary-plist\r\n", hdr)
            self.assertIn("Content-Length: 200\r\n", hdr)
            self.assertIn(f"CSeq: {expected_cseq}", hdr)
            parsed = plistlib.loads(body)
            self.assertEqual(parsed, {
                "type": "updateViewArea",
                "params": {
                    "uuid": "e5f7a68d-7b0f-4305-984b-974f677a150b",
                    "viewAreaIndex": 0,
                    "adjacentViewAreas": [],
                    "animationDurationMillis": 0,
                },
            })

    def test_03_report678_validation_and_qm83_regression(self):
        qm83 = (ROOT / "reports/A4L/QM83.TXT").read_bytes().decode("utf-16")
        det83 = pair_check._assess(qm83, details673=True)
        self.assertTrue(det83.startswith("SD677_SCREEN_DECRYPT_90S\n"), det83)

        lines = qm83.splitlines()
        lines[0] = report676.HEADER678
        c678_row = (
            "lwC678Flags=7 lwC678CmdModesChanged=1 lwC678CmdRequestViewArea=1 "
            "lwC678CmdDisableBt=1 lwC678CmdRequestUi=0 lwC678CmdOther=0 "
            "lwC678CmdParseErr=0 lwC678EvKeyReady=1 lwC678EvUpdateSent=1 lwC678EvWriteErr=0 "
        )
        idx = next(i for i, l in enumerate(lines) if l.startswith("lwD676PpsBytes=")) + 1
        good = "\r\n".join(lines[:idx] + [c678_row] + lines[idx:]) + "\r\n"
        det = pair_check._assess(good, details673=True)
        self.assertTrue(det.startswith("SD678_CMD_VIEWAREA_90S\n"), det)
        self.assertIn("cmd678 modesChanged=1 requestViewArea=1 disableBt=1 requestUi=0 other=0 parseErr=0 evKeyReady=1 evUpdateSent=1 evWriteErr=0", det)

        # Reject sum != lwN670CommandSeen (3)
        bad_sum = good.replace("lwC678CmdModesChanged=1", "lwC678CmdModesChanged=2")
        self.assertEqual(pair_check.assess(bad_sum), "SD678_INCONSISTENT")

        # Reject EvUpdateSent=1 when EvKeyReady=0
        bad_key = good.replace("lwC678EvKeyReady=1", "lwC678EvKeyReady=0")
        self.assertEqual(pair_check.assess(bad_key), "SD678_INCONSISTENT")


if __name__ == "__main__":
    unittest.main()
