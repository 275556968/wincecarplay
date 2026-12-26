"""Offline ARMv4T tests for 6.76 screen ChaCha20-Poly1305 decryption, bplist00 parsing, and H.264 NAL verification."""
import hashlib
import hmac
import plistlib
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

import build
from driver.iphone import link668, pair_check, report675, report676
from test_timeline675 import S674_FIELDS, T675_FIELDS, synth_675_report


ROOT = build.root
BEAR_LIB = ROOT / ".build/bear46/bearssl-0.6"

D676_FIELDS = [
    "Flags", "KeyReady", "ConnIdOk", "AvccOk", "Profile",
    "Level", "NalLenSize", "SpsCount", "PpsCount", "SpsBytes",
    "PpsBytes", "DecOk", "DecFail", "TooBig", "PlainBytes",
    "MaxFrameBytes", "NalWalkOk", "NalWalkErr", "IdrFrames", "NonIdrFrames",
]


def hkdf_sha512_32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]


def make_avcc(profile=100, level=31, nal_len_size=4, sps=b"\x67\x64\x00\x1f\xac\xd9\x40", pps=b"\x68\xeb\xe3\xcb"):
    header = bytes([1, profile, 0, level, 0xfc | ((nal_len_size - 1) & 3), 0xe0 | 1])
    return b"avcC" + header + struct.pack(">H", len(sps)) + sps + bytes([1]) + struct.pack(">H", len(pps)) + pps


def make_nal_frame(nals, nal_len_size=4):
    out = bytearray()
    for n in nals:
        out += len(n).to_bytes(nal_len_size, "big")
        out += n
    return bytes(out)


def make_wire_msg(op: int, body: bytes) -> bytes:
    hdr = bytearray(128)
    struct.pack_into("<I", hdr, 0, len(body))
    hdr[4] = op
    return bytes(hdr) + body


HARNESS_C = r"""
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bearssl.h"
#include "bplist676.h"
#include "screen676.h"

static Scr676 g_scr;

static void hkdf_sha512_32_t(uint8_t out[32], const uint8_t *ikm, size_t ikm_len,
                             const char *salt, const char *info) {
    br_hmac_key_context kc;
    br_hmac_context hc;
    uint8_t prk[64], t1[64], one = 1;
    br_hmac_key_init(&kc, &br_sha512_vtable, salt, strlen(salt));
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, ikm, ikm_len);
    br_hmac_out(&hc, prk);
    br_hmac_key_init(&kc, &br_sha512_vtable, prk, 64);
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, info, strlen(info));
    br_hmac_update(&hc, &one, 1);
    br_hmac_out(&hc, t1);
    memcpy(out, t1, 32);
}

/* Dispatch op:
   0: reset()
   1: derive_from_bplist(bp_ptr, bp_len, shared_ptr, out_key_ptr) -> returns cid_ok (1/0)
   2: accept(conn_id)
   3: segment(conn_id, buf_ptr, len)
   4: seal_frame(key_ptr, ctr_lo, hdr_ptr, buf_ptr_inout_plain_plus_16_tag_space, plain_len) -> encrypts in-place + appends 16B tag
   5: get_stat(idx)
*/
unsigned dispatch(unsigned op, unsigned a1, unsigned a2, unsigned a3) {
    if (op == 0) {
        scr676_reset(&g_scr);
        return D676_COUNT;
    }
    if (op == 1) {
        const uint8_t *bp = (const uint8_t *)(uintptr_t)a1;
        size_t bp_len = (size_t)a2;
        const uint8_t *shared = (const uint8_t *)(uintptr_t)a3;
        uint64_t cid = 0;
        uint8_t key[32];
        char salt[40];
        memset(key, 0, sizeof(key));
        unsigned ok = bplist676_find_stream_conn_id(bp, bp_len, 110u, &cid) ? 1u : 0u;
        if (ok) {
            scr676_format_salt(salt, cid);
            hkdf_sha512_32_t(key, shared, 32, salt, "DataStream-Output-Encryption-Key");
        }
        scr676_set_key(&g_scr, key, 1u, ok);
        return ok;
    }
    if (op == 2) {
        scr676_on_accept(&g_scr, (uintptr_t)a1);
        return 0;
    }
    if (op == 3) {
        scr676_on_segment(&g_scr, (uintptr_t)a1, (const uint8_t *)(uintptr_t)a2, (uint32_t)a3);
        return 0;
    }
    if (op == 4) {
        /* a1=ctr, a2=hdr_and_body_ptr (128B hdr + plain_len + 16B tag), a3=plain_len */
        uint8_t *base = (uint8_t *)(uintptr_t)a2;
        uint8_t nonce[12];
        uint64_t ctr = (uint64_t)a1;
        unsigned i;
        nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
        for (i = 0; i < 8u; i++) nonce[4u + i] = (uint8_t)((ctr >> (i * 8u)) & 0xffu);
        br_poly1305_ctmul32_run(g_scr.key, nonce, base + 128u, (size_t)a3,
                                base, 128u, base + 128u + a3, br_chacha20_ct_run, 1);
        return 0;
    }
    if (op == 5) {
        return a1 < D676_COUNT ? (unsigned)g_scr.v[a1] : 0u;
    }
    if (op == 6) {
        /* copy derived key to a1 */
        memcpy((void *)(uintptr_t)a1, g_scr.key, 32);
        return 32u;
    }
    return 0xffffffffu;
}
"""


class Arm676Runner:
    CODE = 0x00100000
    DATA = 0x00400000
    STACK = 0x00700000
    STOP = 0x000ffff0

    def __init__(self):
        self._td = tempfile.TemporaryDirectory()
        td = Path(self._td.name)
        src = td / "harness.c"
        src.write_text(HARNESS_C, encoding="utf-8")
        objs = []
        cflags = ("-O2", "-ffunction-sections", "-fdata-sections",
                  "-I", str(ROOT / "net633"), "-I", str(BEAR_LIB / "inc"), "-I", str(BEAR_LIB / "src"))
        for f in (src,
                  BEAR_LIB / "src/symcipher/chacha20_ct.c",
                  BEAR_LIB / "src/symcipher/poly1305_ctmul32.c",
                  BEAR_LIB / "src/hash/sha2big.c",
                  BEAR_LIB / "src/mac/hmac.c",
                  BEAR_LIB / "src/codec/enc64be.c",
                  BEAR_LIB / "src/codec/dec64be.c"):
            o = td / (f.stem + ".o")
            build.compile_arm(f, o, *cflags)
            objs.append(o)
        # Provide minimal memcpy/memset/memcmp/strlen in a tiny libc shim
        shim = td / "shim.c"
        shim.write_text(
            "#include <stddef.h>\n#include <stdint.h>\n"
            "void *memcpy(void *d,const void *s,size_t n){uint8_t*a=d;const uint8_t*b=s;while(n--)*a++=*b++;return d;}\n"
            "void *memset(void *d,int c,size_t n){uint8_t*a=d;while(n--)*a++=(uint8_t)c;return d;}\n"
            "int memcmp(const void *x,const void *y,size_t n){const uint8_t*a=x,*b=y;while(n--){if(*a!=*b)return *a-*b;a++;b++;}return 0;}\n"
            "size_t strlen(const char *s){size_t n=0;while(s[n])n++;return n;}\n",
            encoding="utf-8",
        )
        shim_o = td / "shim.o"
        build.compile_arm(shim, shim_o, "-O2", "-fno-builtin")
        objs.append(shim_o)

        elf = td / "harness.elf"
        cmd = [str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
               "-e", "dispatch", "-o", str(elf), *(str(o) for o in objs)]
        subprocess.run(cmd, check=True)
        # Load PT_LOAD segments from ELF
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
        return {name: self.call(5, i) for i, name in enumerate(D676_FIELDS)}


class TestScreen676(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arm = Arm676Runner()

    @classmethod
    def tearDownClass(cls):
        cls.arm.close()

    def test_01_bplist_stream_conn_id_and_hkdf_key(self):
        """Real Apple bplist00 with 1B/4B/8B and high-bit-set uint64 streamConnectionID matches Python HKDF-SHA512."""
        shared = bytes(range(32))
        for cid in (7, 123456789, 0x7fffffffffffffff, 0xfedcba9876543210):
            payload = plistlib.dumps({
                "streams": [
                    {"type": 100, "streamConnectionID": 999},
                    {"type": 110, "streamConnectionID": cid, "latencyMs": 70},
                ]
            }, fmt=plistlib.FMT_BINARY)
            self.arm.call(0)
            bp_addr = self.arm.DATA
            sh_addr = self.arm.DATA + 0x2000
            out_addr = self.arm.DATA + 0x3000
            self.arm.uc.mem_write(bp_addr, payload)
            self.arm.uc.mem_write(sh_addr, shared)
            ok = self.arm.call(1, bp_addr, len(payload), sh_addr)
            self.assertEqual(ok, 1, f"failed for cid={cid}")
            self.arm.call(6, out_addr)
            got_key = bytes(self.arm.uc.mem_read(out_addr, 32))
            expected_key = hkdf_sha512_32(shared, f"DataStream-Salt{cid}".encode(), b"DataStream-Output-Encryption-Key")
            self.assertEqual(got_key, expected_key, f"HKDF mismatch for cid={cid}")

    def test_02_decrypt_avcc_and_five_h264_frames_segmented(self):
        """QH67-like stream: 1 avcC config + 5 ChaCha20-Poly1305 encrypted H.264 frames (1 IDR + 4 P-slices), arbitrary TCP splits."""
        shared = bytes(range(10, 42))
        cid = 0x9123456789abcdef
        bp = plistlib.dumps({"streams": [{"type": 110, "streamConnectionID": cid}]}, fmt=plistlib.FMT_BINARY)
        self.arm.call(0)
        self.arm.uc.mem_write(self.arm.DATA, bp)
        self.arm.uc.mem_write(self.arm.DATA + 0x2000, shared)
        self.assertEqual(self.arm.call(1, self.arm.DATA, len(bp), self.arm.DATA + 0x2000), 1)
        self.arm.call(2, 0x100)

        stream = bytearray()
        # Message 0: avcC config (op=1, unencrypted)
        avcc = make_avcc(profile=100, level=31, nal_len_size=4)
        stream += make_wire_msg(1, avcc)

        # Messages 1..5: 1 IDR frame (SEI + IDR) + 4 non-IDR P-slice frames
        frames = [
            make_nal_frame([b"\x06\x05\x01\xaa", b"\x65" + b"\x11" * 1200]),
            make_nal_frame([b"\x41" + b"\x22" * 400]),
            make_nal_frame([b"\x41" + b"\x33" * 512]),
            make_nal_frame([b"\x41" + b"\x44" * 300]),
            make_nal_frame([b"\x41" + b"\x55" * 256]),
        ]
        seal_buf = self.arm.DATA + 0x4000
        for idx, plain in enumerate(frames):
            hdr = bytearray(128)
            struct.pack_into("<I", hdr, 0, len(plain) + 16)
            hdr[4] = 0
            hdr[8] = idx
            self.arm.uc.mem_write(seal_buf, bytes(hdr) + plain + b"\x00" * 16)
            self.arm.call(4, idx, seal_buf, len(plain))
            sealed = bytes(self.arm.uc.mem_read(seal_buf, 128 + len(plain) + 16))
            stream += sealed

        # Feed in awkward small chunks (17B, 131B, 500B, rest)
        seg_buf = self.arm.DATA + 0x10000
        pos = 0
        for step in (17, 131, 500, 1024, len(stream)):
            chunk = bytes(stream[pos:pos + step])
            if not chunk:
                break
            self.arm.uc.mem_write(seg_buf, chunk)
            self.arm.call(3, 0x100, seg_buf, len(chunk))
            pos += len(chunk)

        st = self.arm.stats()
        self.assertEqual(st["KeyReady"], 1)
        self.assertEqual(st["ConnIdOk"], 1)
        self.assertEqual(st["AvccOk"], 1)
        self.assertEqual((st["Profile"], st["Level"], st["NalLenSize"]), (100, 31, 4))
        self.assertEqual((st["SpsCount"], st["PpsCount"], st["SpsBytes"], st["PpsBytes"]), (1, 1, 7, 4))
        self.assertEqual((st["DecOk"], st["DecFail"], st["TooBig"]), (5, 0, 0))
        self.assertEqual((st["NalWalkOk"], st["NalWalkErr"]), (5, 0))
        self.assertEqual((st["IdrFrames"], st["NonIdrFrames"]), (1, 4))
        self.assertEqual(st["PlainBytes"], sum(len(f) for f in frames))
        self.assertEqual(st["MaxFrameBytes"], max(len(f) for f in frames))

    def test_03_tampered_tag_oversize_and_corrupt_nal(self):
        """Tampered tag increments DecFail; >256KB frame increments TooBig without desyncing next nonce; bad NAL length increments NalWalkErr."""
        shared = bytes(range(1, 33))
        bp = plistlib.dumps({"streams": [{"type": 110, "streamConnectionID": 42}]}, fmt=plistlib.FMT_BINARY)
        self.arm.call(0)
        self.arm.uc.mem_write(self.arm.DATA, bp)
        self.arm.uc.mem_write(self.arm.DATA + 0x2000, shared)
        self.assertEqual(self.arm.call(1, self.arm.DATA, len(bp), self.arm.DATA + 0x2000), 1)
        self.arm.call(2, 0x200)

        seal_buf = self.arm.DATA + 0x4000
        seg_buf = self.arm.DATA + 0x10000

        def send_sealed(ctr, plain, tamper=False):
            hdr = bytearray(128)
            struct.pack_into("<I", hdr, 0, len(plain) + 16)
            hdr[4] = 0
            self.arm.uc.mem_write(seal_buf, bytes(hdr) + plain + b"\x00" * 16)
            self.arm.call(4, ctr, seal_buf, len(plain))
            wire = bytearray(self.arm.uc.mem_read(seal_buf, 128 + len(plain) + 16))
            if tamper:
                wire[-1] ^= 0xff
            self.arm.uc.mem_write(seg_buf, bytes(wire))
            self.arm.call(3, 0x200, seg_buf, len(wire))

        # ctr=0: tampered tag -> DecFail=1
        send_sealed(0, make_nal_frame([b"\x65\xaa\xbb"]), tamper=True)
        # ctr=1: oversized (>256KB) -> TooBig=1, still advances frame_counter to 2!
        big_sz = 262144 + 64
        hdr = bytearray(128)
        struct.pack_into("<I", hdr, 0, big_sz)
        hdr[4] = 0
        self.arm.uc.mem_write(seg_buf, bytes(hdr))
        self.arm.call(3, 0x200, seg_buf, 128)
        zeros = b"\x00" * 8192
        rem = big_sz
        while rem > 0:
            take = min(rem, len(zeros))
            self.arm.uc.mem_write(seg_buf, zeros[:take])
            self.arm.call(3, 0x200, seg_buf, take)
            rem -= take
        # ctr=2: valid tag, valid IDR -> proves counter stayed in sync after TooBig!
        send_sealed(2, make_nal_frame([b"\x65\x11\x22\x33"]))
        # ctr=3: valid tag, corrupt NAL length -> DecOk=2, NalWalkErr=1
        send_sealed(3, b"\x00\x00\x99\x99\x41\x00")

        st = self.arm.stats()
        self.assertEqual((st["DecOk"], st["DecFail"], st["TooBig"]), (2, 1, 1))
        self.assertEqual((st["NalWalkOk"], st["NalWalkErr"]), (1, 1))
        self.assertEqual((st["IdrFrames"], st["NonIdrFrames"]), (1, 0))

    def test_04_report676_verdict_contradictions_and_backward_compat(self):
        """pair_check validates 6.76 reports, rejects contradictions, and preserves QH67 (6.75)."""
        qh67 = (ROOT / "release/SD675_R2/CEProbe/QH67.TXT").read_bytes().decode("utf-16")
        self.assertTrue(pair_check._assess(qh67, details673=True).startswith("SD675_TIMELINE_METADATA\n"))

        # Synthesize a clean 6.76 report by upgrading QH67 header + adding lwD676 rows
        lines = qh67.splitlines()
        lines[0] = report676.HEADER
        d676_r0 = "lwD676Flags=223 lwD676KeyReady=1 lwD676ConnIdOk=1 lwD676AvccOk=1 lwD676Profile=100 lwD676Level=31 lwD676NalLenSize=4 lwD676SpsCount=1 lwD676PpsCount=1 lwD676SpsBytes=16 "
        d676_r1 = "lwD676PpsBytes=4 lwD676DecOk=5 lwD676DecFail=0 lwD676TooBig=0 lwD676PlainBytes=44000 lwD676MaxFrameBytes=15000 lwD676NalWalkOk=5 lwD676NalWalkErr=0 lwD676IdrFrames=1 lwD676NonIdrFrames=4 "
        idx = next(i for i, l in enumerate(lines) if l.startswith("lwT675PartialReceived=")) + 1
        good = "\r\n".join(lines[:idx] + [d676_r0, d676_r1] + lines[idx:]) + "\r\n"
        det = pair_check._assess(good, details673=True)
        self.assertTrue(det.startswith("SD676_SCREEN_DECRYPT\n"), det)
        self.assertIn("decrypt676 keyReady=1 connIdOk=1 avccOk=1 profile=100 level=31 nalLen=4 sps=1(16B) pps=1(4B) decOk=5 decFail=0 tooBig=0 plainBytes=44000 maxFrame=15000 nalOk=5 nalErr=0 idr=1 nonIdr=4", det)

        # Contradiction: DecOk=5 while NalWalkOk=4, NalWalkErr=0 -> SD676_INCONSISTENT
        bad = good.replace("lwD676NalWalkOk=5", "lwD676NalWalkOk=4")
        self.assertEqual(pair_check.assess(bad), "SD676_INCONSISTENT")

        # Contradiction: DecOk=5 while KeyReady=0 -> SD676_INCONSISTENT
        bad2 = good.replace("lwD676KeyReady=1", "lwD676KeyReady=0")
        self.assertEqual(pair_check.assess(bad2), "SD676_INCONSISTENT")

    def test_05_report677_90s_window_and_qm82_regression(self):
        """pair_check validates real QM82 (6.76) and 6.77 90s reports while rejecting 60s window on 6.77."""
        qm82 = (ROOT / "reports/A4L/QM82.TXT").read_bytes().decode("utf-16")
        det82 = pair_check._assess(qm82, details673=True)
        self.assertTrue(det82.startswith("SD676_SCREEN_DECRYPT\n"), det82)
        self.assertIn("keyReady=1 connIdOk=1 avccOk=1 profile=100 level=31 nalLen=4 sps=1(20B) pps=1(4B)", det82)
        self.assertIn("windowMs=60000", det82)

        # Upgrade QM82 to 6.77 header with 90000ms window -> SD677_SCREEN_DECRYPT_90S
        lines = qm82.splitlines()
        lines[0] = report676.HEADER677
        good677 = "\r\n".join(lines).replace("lwN658WindowMs=60000", "lwN658WindowMs=90000") + "\r\n"
        det677 = pair_check._assess(good677, details673=True)
        self.assertTrue(det677.startswith("SD677_SCREEN_DECRYPT_90S\n"), det677)
        self.assertIn("windowMs=90000", det677)

        # Reject 6.77 header if window is still 60000ms
        bad677 = "\r\n".join(lines) + "\r\n"
        self.assertEqual(pair_check.assess(bad677), "SD677_INCONSISTENT")


if __name__ == "__main__":
    unittest.main()
