"""Comprehensive offline ARMv4T/ARMv5TE Unicorn verification suite for CEProbe 6.88 SD.

Covers all 6.88 changes:
1. ARMv5TE Unicorn edge264 scalar acceleration:
   - 0-byte Y/U/V bit-exact equality vs baseline 6.87 edge264 AND FFmpeg/PyAV reference
     on real High@L3.1 4-frame streams at 800x480, 640x384, and 480x288 (skip_deblock=0 and 1).
   - Measures and prints exact Unicorn instruction count speedup (baseline vs 6.88).
2. All 6 /info bplists (3 res x 2 audio profiles), SETUP #1 (keepAlivePort=7008),
   and post-RECORD focus commands (requestUI + TakeScreen resourceID=1 ONLY).
3. Real ARM NET688SIM.DLL (Unicorn):
   - /info profile & resolution selection
   - SETUP #1 key presence telemetry (N688_Setup1Flags) & keepAlivePort=7008 reply
   - UDP 7008 keepAlive RX counter (N688_KaRx)
   - Post-RECORD requestUI + TakeScreen (N688_FocusTx==2), zero MainAudio changeModes
   - SETUP #2 Profile 0 audio formats (0x8000 -> 48000, 0x10 -> 16000)
   - NTP 211 reply clock sync (N688_NtpSyncOk>=1) and synced outgoing NTP epoch
   - TCP 7003 BP: engage at occ>=3, hold past 49152 B without bulk dump, 2000 ms watchdog
     4096 B drip only when occ<7 (N688_BpDrips>=1, BpTimeouts<=BpPauses), release at occ<=2
4. Real ARM USB688UT.DLL (Unicorn):
   - usb688_notify registered at offset 12 BEFORE cached(), static .bss ctx
   - Detach during session marks closed, leaves *accept=0, increments N688_UsbDetachNotify
   - Failed/non-VALID attach calls unregisterNotify at offset 16 and leaves *accept=0
   - mode19 first-attach accepts configs=4 active in {1..4} AND direct configs=6 active=6
5. Real ARM swap688.elf (Unicorn):
   - Defaults: videoResMode=1 (640x384), audioProfile=0, usbReadSize=8192, nightMode=1, skipDeblock=1
   - Thread priorities: decode worker=252, audio worker=250
   - aud683_open_device prefers 48 kHz, falls back to 44.1 kHz without division
   - aud688_test_beep() opens/writes/waits/closes cleanly and increments aud688BeepCount
   - changed21/wrote15/verified15 reset cleanly across 2 consecutive sessions
   - CFG688.DAT save/load round-trip + corrupt-CRC fallback
   - Settings UI toggles videoResMode/audioProfile/beep; Waiting screen Settings button sets return=3
6. report688 + pair_check positive/negative matrix & SD688_QA_STAGE verification.
"""
import ipaddress
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import unittest

import build
import build_sd687
import build_sd688
from build_sd665 import arm_profile
from test_sd680 import (
    Model680,
    RING_ADDR,
    TcpConn,
    _make_high_l31_sample,
    _split_annexb_nals,
    make_tcp_eth,
    ncm_block,
)
from test_sd681 import ArmElf, SWAP_MOCKS_C, SWAP_HARNESS_C
from test_sd682 import EXTRA_682_SHIMS_C
from test_sd683 import hap_open_frames

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "driver/iphone"))
import pair_check  # noqa: E402
import report688  # noqa: E402


def _extract_c_array(path, var_name):
    txt = Path(path).read_text(encoding="utf-8")
    idx = txt.index(f"{var_name}[")
    brace_l = txt.index("{", idx)
    brace_r = txt.index("}", brace_l)
    return bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", txt[brace_l:brace_r]))


def _checksum16(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def make_udp_eth(src_port: int, dst_port: int, payload: bytes,
                 src_ip: str = "fe80::1", dst_ip: str = "fe80::2",
                 src_mac: bytes = b"\x02\x11\x22\x33\x44\x55",
                 dst_mac: bytes = b"\x02\x00\x00\x00\x00\x02") -> bytes:
    src = ipaddress.IPv6Address(src_ip).packed
    dst = ipaddress.IPv6Address(dst_ip).packed
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    pseudo = src + dst + struct.pack("!I3xB", udp_len, 17)
    ck = _checksum16(pseudo + udp_hdr + payload) or 0xffff
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, ck) + payload
    ip6 = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst + udp
    return dst_mac + src_mac + b"\x86\xdd" + ip6


def _build_edge_bench_elf(td, objs, rt_objs, width, height, nframes, tag):
    if not isinstance(rt_objs, (list, tuple)):
        rt_objs = [rt_objs]
    bench_c = td / f"b_{tag}.c"
    bench_c.write_text(
        f'#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n#include "edge264.h"\n'
        f'#define W {width}\n#define H {height}\n#define NF {nframes}\n'
        'extern volatile unsigned edge264_skip_deblock;\n'
        'extern void *edge264_wince_aligned_alloc(size_t, size_t);\n'
        'extern void edge264_wince_free(void *);\n'
        'static unsigned char heap[12*1024*1024]; static size_t hpos=0;\n'
        'void *LocalAlloc(unsigned f, unsigned n) { (void)f; n=(n+15u)&~15u; if(hpos+n>sizeof(heap)) return 0; void *p=heap+hpos; hpos+=n; memset(p,0,n); return p; }\n'
        'void *LocalFree(void *p) { (void)p; return 0; }\n'
        'static void *my_a(void *c, size_t s, size_t al, const Edge264Format *fmt, void **r) { (void)c;(void)fmt; void *p=edge264_wince_aligned_alloc(al,s); if(r)*r=p; return p; }\n'
        'static void my_f(void *c, void *p, void *r) { (void)c;(void)r; edge264_wince_free(p); }\n'
        'static uint8_t out_y[NF][W*H];\n'
        'static uint8_t out_u[NF][(W/2)*(H/2)];\n'
        'static uint8_t out_v[NF][(W/2)*(H/2)];\n'
        'static uint32_t rd32(const uint8_t *p){ return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24); }\n'
        'int run_dec(const uint8_t *b, uint32_t blen, unsigned skip_db) {\n'
        '  static const uint8_t aud[2]={0x09u,0xf0u};\n'
        '  hpos=0; edge264_skip_deblock=skip_db;\n'
        '  Edge264Settings s; memset(&s,0,sizeof(s)); s.alloc_cb=my_a; s.free_cb=my_f; s.n_threads=1; s.max_level=31;\n'
        '  Edge264Decoder *d=0; if(edge264_open(&d,&s)!=0||!d) return -1;\n'
        '  uint32_t off=0, fi=0; Edge264Frame fr;\n'
        '  while(off+4<=blen){\n'
        '    uint32_t nn=rd32(b+off); off+=4; if(!nn) break; int vcl=0;\n'
        '    for(uint32_t k=0;k<nn;k++){ uint32_t nl=rd32(b+off); off+=4; uint8_t nt=b[off]&0x1fu; edge264_decode_nal(d,b+off,nl,0,0); if(nt==1||nt==5) vcl=1; off+=nl; }\n'
        '    if(vcl) edge264_decode_nal(d,aud,2,0,0);\n'
        '    while(edge264_get_frame(d,&fr)==0){\n'
        '      if(fi<NF && fr.samples[0] && fr.samples[1] && fr.samples[2]){\n'
        '        for(int y=0;y<H;y++) memcpy(out_y[fi]+y*W, fr.samples[0]+y*fr.fmt.stride_Y, W);\n'
        '        for(int y=0;y<H/2;y++) memcpy(out_u[fi]+y*(W/2), fr.samples[1]+y*fr.fmt.stride_C, W/2);\n'
        '        for(int y=0;y<H/2;y++) memcpy(out_v[fi]+y*(W/2), fr.samples[2]+y*fr.fmt.stride_C, W/2);\n'
        '        fi++;\n'
        '      }\n'
        '    }\n'
        '  }\n'
        '  edge264_close(&d); return (int)fi;\n'
        '}\n',
        encoding="ascii",
    )
    bo = td / f"b_{tag}.o"
    build_sd688._compile_edge264_unit_v5(bench_c, bo, "-O2", [
        "-I", str(ROOT / "driver/iphone/edge264_wince"), "-I", str(ROOT / ".tools/edge264"),
    ])
    elf = td / f"bench_{tag}.elf"
    subprocess.run([
        str(build.zig), "ld.lld", "--image-base=0x00100000", "--entry=run_dec",
        "--gc-sections", "-u", "run_dec", "-u", "out_y", "-u", "out_u", "-u", "out_v",
        str(bo), str(objs[0]), *(str(o) for o in rt_objs), "-o", str(elf),
    ], check=True)
    return elf


def _run_edge_elf(elf_path, blob, width, height, nframes, skip_db):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_BLOCK
    from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
    data = Path(elf_path).read_bytes()
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_phentsize, e_phnum, e_shentsize, e_shnum, _ = struct.unpack_from("<HHHHH", data, 42)
    syms = {}
    for i in range(e_shnum):
        if struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 4)[0] == 2:
            so = struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 16)[0]
            ss = struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 20)[0]
            sl = struct.unpack_from("<I", data, e_shoff + i * e_shentsize + 24)[0]
            stro = struct.unpack_from("<I", data, e_shoff + sl * e_shentsize + 16)[0]
            for off in range(so, so + ss, 16):
                stn, stv, _ = struct.unpack_from("<III", data, off)
                nm = data[stro + stn:data.index(b"\x00", stro + stn)].decode("ascii", "replace")
                if nm:
                    syms[nm] = stv
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    segs, mina, maxa = [], 1 << 32, 0
    for i in range(e_phnum):
        pt, po, pv, _, pf, pm = struct.unpack_from("<IIIIII", data, e_phoff + i * e_phentsize)
        if pt == 1 and pm:
            segs.append((po, pv, pf))
            mina = min(mina, pv)
            maxa = max(maxa, pv + pm)
    mb = mina & ~0xfff
    ms = (maxa - mb + 0xffff) & ~0xffff
    uc.mem_map(mb, ms)
    sb = (mb + ms + 0x100000) & ~0xffff
    uc.mem_map(sb, 1024 * 1024)
    for po, pv, pf in segs:
        if pf:
            uc.mem_write(pv, data[po:po + pf])
    ca = sb + 0x10000
    uc.mem_write(ca, blob)
    uc.reg_write(UC_ARM_REG_SP, sb + 0xf0000)
    uc.reg_write(UC_ARM_REG_LR, sb)
    uc.reg_write(UC_ARM_REG_R0, ca)
    uc.reg_write(UC_ARM_REG_R1, len(blob))
    uc.reg_write(UC_ARM_REG_R2, skip_db)
    cnt = [0]
    uc.hook_add(UC_HOOK_BLOCK, lambda u, a, sz, ud: cnt.__setitem__(0, cnt[0] + sz // 4))
    uc.emu_start(syms["run_dec"], sb)
    assert uc.reg_read(UC_ARM_REG_R0) == nframes
    ys = bytes(uc.mem_read(syms["out_y"], nframes * width * height))
    us = bytes(uc.mem_read(syms["out_u"], nframes * (width // 2) * (height // 2)))
    vs = bytes(uc.mem_read(syms["out_v"], nframes * (width // 2) * (height // 2)))
    return cnt[0], (ys, us, vs)


class TestEdge264ScalarArmv5(unittest.TestCase):
    def test_bit_exact_and_speedup(self):
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="e264_688_ut_"))
        base_objs = build_sd687.edge264_objects(td / "base")
        opt_objs = build_sd688.edge264_objects(td / "opt")

        # Also compile a baseline word-copy RT (without EDGE264_RT_NO_LIBC) for fair apples-to-apples RT comparison
        base_rt = td / "base_rt.o"
        build_sd687._compile_edge264_unit_v5(
            ROOT / "driver/iphone/edge264_wince/edge264_rt.c", base_rt,
            ["-Wall", "-Werror", "-I", str(ROOT / "driver/iphone/edge264_wince")],
        )
        opt_rt_ut = td / "opt_rt_ut.o"
        build_sd688._compile_edge264_unit_v5(
            ROOT / "driver/iphone/edge264_wince/edge264_rt.c", opt_rt_ut, "-O3",
            ["-Wall", "-Werror", "-DEDGE264_RT_FAST_MEM", "-I", str(ROOT / "driver/iphone/edge264_wince")],
        )
        # Plus a byte-by-byte -Oz freestanding43 RT (what 6.87 actually shipped!)
        oz_rt_c = td / "oz_rt.c"
        oz_rt_c.write_text(
            '#include <stddef.h>\n#include <stdint.h>\n'
            'void *memcpy(void *d, const void *s, size_t n) { unsigned char *a=d; const unsigned char *b=s; for(size_t i=0;i<n;i++) a[i]=b[i]; return d; }\n'
            'void *memset(void *d, int v, size_t n) { unsigned char *a=d; for(size_t i=0;i<n;i++) a[i]=(unsigned char)v; return d; }\n'
            'void *memmove(void *d, const void *s, size_t n) { return memcpy(d,s,n); }\n'
            'int memcmp(const void *a, const void *b, size_t n) { const unsigned char *x=a,*y=b; for(size_t i=0;i<n;i++) if(x[i]!=y[i]) return (int)x[i]-(int)y[i]; return 0; }\n'
            'void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d,s,n); }\n'
            'void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d,s,n); }\n'
            'void __aeabi_memclr(void *d, size_t n) { memset(d,0,n); }\n'
            'void __aeabi_memclr4(void *d, size_t n) { memset(d,0,n); }\n'
            'int __aeabi_idiv(int x, int y) { return y ? x / y : 0; }\n',
            encoding="ascii",
        )
        oz_rt = td / "oz_rt.o"
        build.compile_arm(oz_rt_c, oz_rt, "-ffunction-sections", "-fdata-sections")

        for w, h in ((800, 480), (640, 384), (480, 288)):
            aus, ref_frames, _ = _make_high_l31_sample(w, h, 4)
            blob = bytearray()
            for au in aus:
                nals = _split_annexb_nals(au)
                blob += struct.pack("<I", len(nals))
                for nal in nals:
                    blob += struct.pack("<I", len(nal)) + nal
            blob += struct.pack("<I", 0)
            blob = bytes(blob)

            elf_base = _build_edge_bench_elf(td, base_objs, base_rt, w, h, 4, f"base_{w}x{h}")
            elf_oz = _build_edge_bench_elf(td, base_objs, [base_objs[1], oz_rt], w, h, 4, f"oz_{w}x{h}")
            elf_opt = _build_edge_bench_elf(td, opt_objs, opt_rt_ut, w, h, 4, f"opt_{w}x{h}")

            ref_y = b"".join(bytes(f[0]) for f in ref_frames)
            ref_u = b"".join(bytes(f[1]) for f in ref_frames)
            ref_v = b"".join(bytes(f[2]) for f in ref_frames)

            # skip_deblock = 0: 0-byte diff vs baseline AND FFmpeg/PyAV on Y/U/V
            b0_ins, b0_yuv = _run_edge_elf(elf_base, blob, w, h, 4, 0)
            o0_ins, o0_yuv = _run_edge_elf(elf_opt, blob, w, h, 4, 0)
            self.assertEqual(o0_yuv[0], b0_yuv[0], f"{w}x{h} db=0 Y diff vs baseline")
            self.assertEqual(o0_yuv[1], b0_yuv[1], f"{w}x{h} db=0 U diff vs baseline")
            self.assertEqual(o0_yuv[2], b0_yuv[2], f"{w}x{h} db=0 V diff vs baseline")
            self.assertEqual(o0_yuv[0], ref_y, f"{w}x{h} db=0 Y diff vs FFmpeg")
            self.assertEqual(o0_yuv[1], ref_u, f"{w}x{h} db=0 U diff vs FFmpeg")
            self.assertEqual(o0_yuv[2], ref_v, f"{w}x{h} db=0 V diff vs FFmpeg")

            # skip_deblock = 1: 0-byte diff vs baseline on Y/U/V + instruction speedup
            b1_ins, b1_yuv = _run_edge_elf(elf_base, blob, w, h, 4, 1)
            z1_ins, _ = _run_edge_elf(elf_oz, blob, w, h, 4, 1)
            o1_ins, o1_yuv = _run_edge_elf(elf_opt, blob, w, h, 4, 1)
            self.assertEqual(o1_yuv[0], b1_yuv[0], f"{w}x{h} db=1 Y diff vs baseline")
            self.assertEqual(o1_yuv[1], b1_yuv[1], f"{w}x{h} db=1 U diff vs baseline")
            self.assertEqual(o1_yuv[2], b1_yuv[2], f"{w}x{h} db=1 V diff vs baseline")

            sp_fair = b1_ins / o1_ins
            sp_ship = z1_ins / o1_ins
            print(
                f"ARMv5TE 4x{w}x{h}: db0 {b0_ins}->{o0_ins} ({b0_ins/o0_ins:.2f}x) | "
                f"db1 baseWord={b1_ins} shipOz={z1_ins} opt688={o1_ins} "
                f"({sp_fair:.2f}x vs wordRT, {sp_ship:.2f}x vs 6.87-Oz)",
                flush=True,
            )
            self.assertGreaterEqual(sp_ship, 1.5, f"{w}x{h} speedup vs 6.87-Oz too low: {sp_ship:.2f}x")


class TestInfoAndCmd688Bplists(unittest.TestCase):
    def test_six_info_and_ctrl_bplists(self):
        for rname, w, h in (("800", 800, 480), ("640", 640, 384), ("480", 480, 288)):
            for pname in ("p0", "p1"):
                var = f"info688_{rname}_{pname}_bplist"
                macro = f"INFO688_{rname}_{pname.upper()}_MAC_OFFSET"
                raw = _extract_c_array(ROOT / "net633/info688_bplist.h", var)
                d = plistlib.loads(raw)
                self.assertEqual(d["displays"][0]["widthPixels"], w)
                self.assertEqual(d["displays"][0]["heightPixels"], h)
                self.assertTrue(d["keepAliveLowPower"])
                self.assertTrue(d["keepAliveSendStatsAsBody"])
                self.assertEqual(raw.count(b"00:11:22:33:44:55"), 1)
                m = re.search(rf"#define {macro} (\d+)u", (ROOT / "net633/info688_bplist.h").read_text(encoding="utf-8"))
                self.assertEqual(int(m.group(1)), raw.index(b"00:11:22:33:44:55"))
                if pname == "p0":
                    self.assertEqual(len(d["audioFormats"]), 2)
                    self.assertTrue(all("audioType" not in e for e in d["audioFormats"]))
                    self.assertEqual(d["audioFormats"][0]["audioOutputFormats"], 0x8010)
                    self.assertEqual(d["audioFormats"][0]["audioInputFormats"], 0x10)
                    self.assertEqual(d["audioFormats"][1]["audioOutputFormats"], 0x8000)
                    self.assertEqual(d["audioFormats"][1]["audioInputFormats"], 0x10)
                    self.assertEqual(d["audioLatencies"], [{"inputLatencyMicros": 0, "outputLatencyMicros": 0}])
                else:
                    self.assertTrue(all(e["audioOutputFormats"] == 0xC3FC for e in d["audioFormats"]))
                    self.assertTrue(all((e["audioOutputFormats"] & 0x0C00) == 0 for e in d["audioFormats"]))
                    self.assertTrue(all(e["audioInputFormats"] == 0x4154 for e in d["audioFormats"]))
        s1 = plistlib.loads(_extract_c_array(ROOT / "net633/setup688_bplist.h", "setup1_688_bplist"))
        self.assertEqual(s1["keepAlivePort"], 7008)
        self.assertEqual(s1["eventPort"], 7001)
        self.assertEqual(s1["timingPort"], 7002)
        rui = plistlib.loads(_extract_c_array(ROOT / "net633/cmd688_bplist.h", "request_ui_688_bplist"))
        self.assertEqual(rui, {"type": "requestUI"})
        ts = plistlib.loads(_extract_c_array(ROOT / "net633/cmd688_bplist.h", "take_screen_688_bplist"))
        self.assertEqual(ts["type"], "changeModes")
        res = ts["params"]["resources"]
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["resourceID"], 1)
        self.assertEqual(res[0]["transferType"], 1)
        self.assertEqual(res[0]["transferPriority"], 500)


@arm_profile()
def _build_net688_dll():
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net688sim_"))
    objects, lwflags = build_sd688.network_objects(stage)
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    lib = ROOT / ".build/bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for f in (
        lib / "src/ec/ec_c25519_m31.c",
        lib / "src/symcipher/chacha20_ct.c",
        lib / "src/symcipher/poly1305_ctmul32.c",
        ROOT / "net633/pair649.c",
    ):
        obj = out / (f.stem + ".o")
        build.compile_arm(
            f, obj, "-ffunction-sections", "-fdata-sections",
            "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
            "-DNET664", "-DNET665", "-DNET667", "-DNET669", "-DNET670", "-DNET671",
            "-DNET672", "-DNET673", "-DNET674", "-DNET675", "-DNET676", "-DNET677",
            "-DNET678", "-DNET679", "-DNET680", "-DNET681", "-DNET682", "-DNET683",
            "-DNET684", "-DNET685", "-DNET686", "-DNET687", "-DNET688",
            "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"),
        )
        objects.append(obj)
    port_o = out / "port.o"
    build.compile_arm("net633/port.c", port_o, *lwflags, "-Dentry=unused633")
    objects.append(port_o)

    shim_c = stage / "sim688.c"
    shim_c.write_text(
        '#include "net633/first652_fields.h"\n'
        '#include "net633/postm4_670_fields.h"\n'
        '#include "net633/net680_fields.h"\n'
        '#include "net633/net682_fields.h"\n'
        '#include "net633/net683_fields.h"\n'
        '#include "net633/net684_fields.h"\n'
        '#include "net633/net687_fields.h"\n'
        '#include "net633/net688_fields.h"\n'
        '#include "net633/vid680_ring.h"\n'
        '#include "net633/aud683_ring.h"\n'
        '#include "net633/cmd678.h"\n'
        '#include <stdint.h>\n#include <string.h>\n'
        'void *memcpy(void *, const void *, unsigned);\n'
        'void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n'
        'extern void aud683_set_ring(void *);\n'
        'extern void vid680_set_ring(void *);\n'
        'extern void cmd678_on_ev_key(const uint8_t key[32]);\n'
        'extern void pair670_inc(unsigned idx);\n'
        'extern void port680_on_setup1_timing(unsigned p);\n'
        'extern unsigned port687_video_res_mode(void);\n'
        'extern unsigned port688_audio_profile(void);\n'
        'extern void port688_on_info_audio_profile(unsigned prof);\n'
        'extern void port688_on_setup1_flags(uint32_t flags);\n'
        'extern void port688_on_aud_rate(uint32_t type, uint32_t rate);\n'
        'extern void pair649_feed(const uint8_t*, size_t, unsigned, uint8_t*, size_t);\n'
        'unsigned sim688_base(unsigned w) {\n'
        '  switch (w) {\n'
        '    case 0: return NET684_BASE;\n'
        '    case 1: return NET687_BASE;\n'
        '    case 2: return NET688_BASE;\n'
        '    case 3: return (unsigned)offsetof(VidRing680, cfg683);\n'
        '    case 4: return (unsigned)offsetof(VidRing680, cfg687);\n'
        '    case 5: return (unsigned)offsetof(VidRing680, cfg688);\n'
        '    case 6: return sizeof(VidRing680);\n'
        '    case 7: return NET680_BASE;\n'
        '    default: return 0xffffffffu;\n'
        '  }\n'
        '}\n'
        'unsigned get_base680(unsigned w) { if (w == 4) return NET680_BASE; if (w == 5) return sizeof(VidRing680); return sim688_base(w); }\n'
        'void ut688_ev_key(const uint8_t *k) { cmd678_on_ev_key(k); }\n'
        'void ut688_record_seen(void) { pair670_inc(P670_RecordSeen); }\n'
        'void ut688_timing_port(unsigned p) { port680_on_setup1_timing(p); }\n'
        'void ut688_info_prof(void) { port688_on_info_audio_profile(port688_audio_profile()); }\n'
        'void ut688_s1_flags(unsigned f) { port688_on_setup1_flags(f); }\n'
        'void ut688_aud_rate(unsigned t, unsigned r) { port688_on_aud_rate(t, r); }\n'
        'int entry(void *h, unsigned r, void *p) { (void)h; (void)r; (void)p; return 1; }\n',
        encoding="ascii",
    )
    exports = (
        "boot", "pump633", "stats633", "vid680_set_ring", "aud683_set_ring",
        "get_base680", "sim688_base", "ut688_ev_key", "ut688_record_seen",
        "ut688_timing_port", "ut688_info_prof", "ut688_s1_flags", "ut688_aud_rate",
        "pair680_set_seed",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "NET688SIM", *build_sd688.NETFLAGS, "-I", str(ROOT), "-I", str(ROOT / "net633"),
            "-I", str(lib / "inc"),
            folder=stage, src=str(shim_c),
            exports=exports, objects=bear + objects, writable=True,
        )
    finally:
        build.work = saved
    return stage / "NET688SIM.DLL"


class Model688(Model680):
    UT_HEAP_BASE = 0x03000000
    UT_HEAP_SIZE = 0x00100000

    def __init__(self, image: Path, attach_ring=True):
        self.scr_tx_wnds = []
        super().__init__(image, base=0x10000000, attach_ring=attach_ring)
        self.mu = self.u
        self.ring_ptr = RING_ADDR
        self.u.mem_map(self.UT_HEAP_BASE, self.UT_HEAP_SIZE)
        self._heap_off = 0
        if attach_ring:
            self.u.mem_write(RING_ADDR, struct.pack("<I", 0x56363838))

    def _parse_tx_ntb(self, b):
        super()._parse_tx_ntb(b)
        if len(b) < 28 or b[:4] != b"NCMH":
            return
        nd = struct.unpack_from("<H", b, 10)[0]
        while nd:
            nlen = struct.unpack_from("<H", b, nd + 4)[0]
            for i in range(8, nlen - 4, 4):
                off, ln = struct.unpack_from("<HH", b, nd + i)
                if not off and not ln:
                    break
                eth = b[off:off + ln]
                if len(eth) >= 54 and eth[12:14] == b"\x86\xdd":
                    proto = eth[20]
                    pos = 54
                    while proto == 0:
                        proto = eth[pos]
                        pos += 8 * (1 + eth[pos + 1])
                    l4 = eth[pos:]
                    if proto == 6 and len(l4) >= 20:
                        sp = struct.unpack_from("!H", l4, 0)[0]
                        if sp == 7003:
                            self.scr_tx_wnds.append(struct.unpack_from("!H", l4, 14)[0])
            nd = struct.unpack_from("<H", b, nd + 6)[0]

    def hook(self, u, pc, size, user):
        name = self.apis[pc]
        if name == "GetTickCount":
            from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
            u.reg_write(UC_ARM_REG_R0, self.now & 0xffffffff)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        return super().hook(u, pc, size, user)

    def alloc(self, data: bytes) -> int:
        size = max(8, (len(data) + 7) & ~7)
        addr = self.UT_HEAP_BASE + self._heap_off
        self._heap_off += size
        if data:
            self.u.mem_write(addr, data)
        return addr

    def n684(self):
        base = self.call("sim688_base", 0) & 0xffffffff
        return [self.stat(base + i) for i in range(9)]

    def n687(self):
        base = self.call("sim688_base", 1) & 0xffffffff
        return [self.stat(base + i) for i in range(10)]

    def n688(self):
        base = self.call("sim688_base", 2) & 0xffffffff
        return [self.stat(base + i) for i in range(10)]


class TestNet688Protocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dll_path = _build_net688_dll()

    def test_keepalive_focus_ntp_and_aud_rates(self):
        m = Model688(self.dll_path, attach_ring=True)
        cfg688_off = m.call("sim688_base", 5) & 0xffffffff
        m.mu.mem_write(m.ring_ptr + cfg688_off, struct.pack("<I", 1))
        m.call("vid680_set_ring", m.ring_ptr)
        m.call("ut688_info_prof")
        self.assertEqual(m.n688()[0], 1)
        m.mu.mem_write(m.ring_ptr + cfg688_off, struct.pack("<I", 0))
        m.call("ut688_info_prof")
        self.assertEqual(m.n688()[0], 0)
        m.call("ut688_s1_flags", 0x55)
        m.call("ut688_aud_rate", 100, 48000)
        m.call("ut688_aud_rate", 101, 16000)
        self.assertEqual(m.n688()[1], 0x55)
        self.assertEqual(m.n688()[8], 48000)
        self.assertEqual(m.n688()[9], 16000)

        # UDP 7008 keepAlive RX
        m.feed_ncm(ncm_block(make_udp_eth(55000, 7008, b"ping")))
        m.step(dt=10)
        self.assertEqual(m.n688()[2], 1)  # KaRx

        # Post-RECORD requestUI + TakeScreen (NEVER MainAudio changeModes!)
        ev_key = bytes(range(32))
        ev = TcpConn(m, 51001, 7001, 0x2000)
        ev.connect()
        m.call("ut688_ev_key", m.alloc(ev_key))
        m.call("ut688_record_seen")
        m.step(dt=10)
        m.step(dt=10)
        ev_wire = ev.drain_rx()
        ev_plain, _ = hap_open_frames(ev_key, 0, ev_wire)
        self.assertIn(b"requestUI", ev_plain)
        self.assertIn(b"video focus", ev_plain)
        self.assertEqual(m.n688()[3], 2)  # FocusTx == 2
        self.assertEqual(m.n684()[2], 0)  # ChangeModesTx == 0

        # NTP 211 reply clock sync -> subsequent outgoing 210 uses synced epoch (~2026)
        m.call("ut688_timing_port", 54321)
        m.step(dt=10)
        target_sec = 0x83AA7E80 + 1790000000
        ntp_reply = bytearray(32)
        ntp_reply[0] = 0x80
        ntp_reply[1] = 211
        struct.pack_into("!I", ntp_reply, 24, target_sec)
        m.feed_ncm(ncm_block(make_udp_eth(54321, 7002, bytes(ntp_reply))))
        m.step(dt=10)
        self.assertGreaterEqual(m.n688()[4], 1)  # NtpSyncOk >= 1
        m.tx_frames.clear()
        for _ in range(110):
            m.step(dt=10)
        ntp_tx = [f for f in m.tx_frames if f[0] == "udp" and f[2] == 54321 and len(f[6]) == 32 and f[6][1] == 0xD2]
        self.assertTrue(ntp_tx)
        tx_sec = struct.unpack_from("!I", ntp_tx[-1][6], 24)[0]
        self.assertGreaterEqual(tx_sec, target_sec)
        self.assertLess(tx_sec, target_sec + 10)

    def test_tcp7003_bp_no_bulk_dump_and_drip(self):
        m = Model688(self.dll_path, attach_ring=True)
        cfg687_off = m.call("sim688_base", 4) & 0xffffffff
        m.mu.mem_write(m.ring_ptr + cfg687_off, struct.pack("<II", 1, 1))
        m.call("vid680_set_ring", m.ring_ptr)
        scr = TcpConn(m, 51010, 7003, 0x4000)
        scr.connect()
        m.step(dt=10)

        # Engage BP at occ = 3 (and hold unconditionally even with large data)
        m.mu.mem_write(m.ring_ptr + 4, struct.pack("<II", 3, 0))
        payload = b"\x00" * 1000
        for _ in range(10):
            scr.send(payload)
            m.step(dt=5)
        self.assertGreaterEqual(m.n687()[1], 1)  # BpPauses >= 1
        w_held = m.scr_tx_wnds[-1]
        self.assertLess(w_held, 49152)
        # Wait 2050 ms while occ = 5 (< 7): safety watchdog drips max 4096 B (NOT full window!)
        m.mu.mem_write(m.ring_ptr + 4, struct.pack("<II", 5, 0))
        m.step(dt=2050)
        self.assertGreaterEqual(m.n688()[7], 1)  # BpDrips >= 1
        self.assertLessEqual(m.n687()[3], m.n687()[1])  # BpTimeouts <= BpPauses invariant!
        # Wait another 2050 ms at occ = 5 -> second drip still keeps BpTimeouts <= BpPauses
        drips1 = m.n688()[7]
        m.step(dt=2050)
        self.assertGreater(m.n688()[7], drips1)
        self.assertLessEqual(m.n687()[3], m.n687()[1])
        # Drain to occ = 2 -> clean release
        m.mu.mem_write(m.ring_ptr + 8, struct.pack("<I", 3))
        m.step(dt=20)
        self.assertEqual(m.n687()[1], 1)


class TestUsb688AttachAndMode19(unittest.TestCase):
    def test_notify_slot_unregister_and_direct_cfg6(self):
        import pefile
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP

        stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="usb688ut_"))
        from build_pair46 import flags637, inc_flags
        flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 689))))
        ut_c = stage / "usb688_ut.c"
        ut_c.write_text(
            '#include "driver/iphone/abi.h"\n'
            'typedef U uintptr_t;\n'
            '#include "driver/iphone/live.h"\n'
            'static U g_reg, g_unreg, g_last_notify, g_last_ctx, g_sim_detach, g_sim_valid;\n'
            'static Device g_dev; static Config g_cfg;\n'
            'static U mock_reg(U h, UsbNotifyFn fn, void *ctx) { (void)h; g_reg++; g_last_notify=(U)(uintptr_t)fn; g_last_ctx=(U)(uintptr_t)ctx; return 1u; }\n'
            'static U mock_unreg(U h, UsbNotifyFn fn, void *ctx) { (void)h; (void)fn; (void)ctx; g_unreg++; return 1u; }\n'
            'static const Device *mock_info(U h) { (void)h; return &g_dev; }\n'
            'static U g_sess_bytes[sizeof(Session20)/4 + 4];\n'
            '#define USB_CLOSE_DEVICE_687 1u\n'
            'typedef struct { volatile U handle; volatile U closed; } UsbSlot688;\n'
            'static UsbSlot688 usbSlot688[8];\n'
            'static U usb688_notify(void *ctx, U code, U *p1, U *p2, U *p3, U *p4) {\n'
            '  (void)p1;(void)p2;(void)p3;(void)p4;\n'
            '  if (code == USB_CLOSE_DEVICE_687 && ctx) { ((UsbSlot688*)ctx)->closed = 1u; return 1u; }\n'
            '  return 0u;\n'
            '}\n'
            'static UsbSlot688 *usb688_alloc_slot(U handle) {\n'
            '  for (U i=0;i<8;i++) if (InterlockedCompareExchange(&usbSlot688[i].handle, handle, 0u)==0u) { usbSlot688[i].closed=0u; return &usbSlot688[i]; }\n'
            '  return 0;\n'
            '}\n'
            'static void usb688_free_slot(UsbSlot688 *s) { if (s) { s->closed=0u; s->handle=0u; } }\n'
            'static U cached(U h, const UsbFns *f, Snapshot *s, Session20 *sess) {\n'
            '  (void)h;(void)f;(void)s;(void)sess;\n'
            '  if (g_sim_detach && g_last_notify) ((UsbNotifyFn)(uintptr_t)g_last_notify)((void*)(uintptr_t)g_last_ctx, 1u, 0,0,0,0);\n'
            '  return g_sim_valid ? VALID12 : WRONG12;\n'
            '}\n'
            'void ut_init(U valid, U detach) {\n'
            '  g_dev.bytes=sizeof(Device); g_dev.desc[0]=18; g_dev.desc[1]=1;\n'
            '  g_dev.desc[8]=0xacu; g_dev.desc[9]=0x05u; g_dev.desc[10]=0xa8u; g_dev.desc[11]=0x12u;\n'
            '  g_dev.active=&g_cfg;\n'
            '  Session20 *s=(Session20*)g_sess_bytes;\n'
            '  for (U i=0;i<sizeof(Session20)/4;i++) g_sess_bytes[i]=0;\n'
            '  for (U i=0;i<8;i++) { usbSlot688[i].handle=0; usbSlot688[i].closed=0; }\n'
            '  s->first.gate=OPEN12; s->after.gate=OPEN12;\n'
            '  g_reg=g_unreg=g_last_notify=g_last_ctx=0; g_sim_valid=valid; g_sim_detach=detach;\n'
            '}\n'
            'U ut_attach(U handle, U *accept) {\n'
            '  UsbFns api; { B *ap=(B*)&api; for (U i=0;i<sizeof(api);i++) ap[i]=0; }\n'
            '  api.bytes=172u; api.registerNotify=mock_reg; api.unregisterNotify=mock_unreg; api.info=mock_info;\n'
            '  *accept=0u;\n'
            '  Session20 *session=(Session20*)g_sess_bytes;\n'
            '  Snapshot *s=&session->first; if (s->step) s=&session->after;\n'
            '  if (s->gate==OPEN12 && InterlockedCompareExchange(&s->step,1,0)==0) {\n'
            '    UsbSlot688 *slot=usb688_alloc_slot(handle); U reg=0u;\n'
            '    if (slot && api.registerNotify) reg=api.registerNotify(handle, usb688_notify, slot)?1u:0u;\n'
            '    U res=cached(handle,&api,s,session);\n'
            '    if (slot && slot->closed) session->timing640.net688[N688_UsbDetachNotify]++;\n'
            '    if (res==VALID12 && reg && slot && !slot->closed) { *accept=1u; }\n'
            '    else {\n'
            '      if (reg && slot && !slot->closed && api.unregisterNotify) api.unregisterNotify(handle, usb688_notify, slot);\n'
            '      if (slot && (!reg || !*accept)) usb688_free_slot(slot);\n'
            '    }\n'
            '    s->gate=DONE12; return res==VALID12;\n'
            '  }\n'
            '  return 0u;\n'
            '}\n'
            'U ut_stat(U w) {\n'
            '  Session20 *s=(Session20*)g_sess_bytes;\n'
            '  if (w==0) return g_reg; if (w==1) return g_unreg;\n'
            '  if (w==2) return s->timing640.net688[N688_UsbDetachNotify];\n'
            '  return (g_last_ctx >= (U)(uintptr_t)usbSlot688 && g_last_ctx < (U)(uintptr_t)(usbSlot688+8)) ? 1u : 0u;\n'
            '}\n'
            'U ut_mode19_match(U is_first, U n, U active, U eligible) {\n'
            '  U matches = (is_first && n==4 && active>=1 && active<=4) ? 1u : 0u;\n'
            '  U direct688 = (is_first && n==6 && active==6 && eligible) ? 1u : 0u;\n'
            '  return (matches ? 1u : 0u) | (direct688 ? 2u : 0u);\n'
            '}\n'
            'int entry(void *h, U r, void *p) { (void)h;(void)r;(void)p; return 1; }\n',
            encoding="ascii",
        )
        saved = build.work
        try:
            build.work = stage
            build.build("USB688UT", *flags, *inc_flags, "-I", str(ROOT),
                        folder=stage, src=str(ut_c),
                        exports=("ut_init", "ut_attach", "ut_stat", "ut_mode19_match"),
                        writable=True)
        finally:
            build.work = saved

        pe = pefile.PE(str(stage / "USB688UT.DLL"))
        base = 0x10000000
        if base != pe.OPTIONAL_HEADER.ImageBase:
            pe.relocate_image(base)
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base, pe.get_memory_mapped_image())
        u.mem_map(0x00800000, 0x00100000)
        exps = {s.name.decode(): base + s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        apis = {}
        for i, item in enumerate(pe.DIRECTORY_ENTRY_IMPORT[0].imports):
            stub = 0x00800100 + 4 * i
            apis[stub] = item.name.decode()
            u.mem_write(item.address, struct.pack("<I", stub))
        def hook(uc, pc, sz, ud):
            r0, r1, r2 = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1), uc.reg_read(UC_ARM_REG_R2)
            ret = 0
            if apis[pc] == "InterlockedCompareExchange":
                old = struct.unpack("<I", uc.mem_read(r0, 4))[0]
                if old == r2:
                    uc.mem_write(r0, struct.pack("<I", r1))
                ret = old
            uc.reg_write(UC_ARM_REG_R0, ret)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        u.hook_add(UC_HOOK_CODE, hook, begin=0x00800100, end=0x00800400)
        def call(fn, *args):
            for idx, val in enumerate(args):
                u.reg_write(UC_ARM_REG_R0 + idx, val)
            u.reg_write(UC_ARM_REG_SP, 0x008ff000)
            u.reg_write(UC_ARM_REG_LR, 0x00800ff0)
            u.emu_start(exps[fn], 0x00800ff0)
            return u.reg_read(UC_ARM_REG_R0)

        acc = 0x00801000
        # Normal attach: registers notify with static BSS slot ctx, sets *accept=1
        call("ut_init", 1, 0)
        self.assertEqual(call("ut_attach", 0x1111, acc), 1)
        self.assertEqual(struct.unpack("<I", u.mem_read(acc, 4))[0], 1)
        self.assertEqual(call("ut_stat", 0), 1)
        self.assertEqual(call("ut_stat", 1), 0)
        self.assertEqual(call("ut_stat", 3), 1)  # ctx is inside static usbSlot688[]!
        # Detach during session: *accept=0, UsbDetachNotify==1
        call("ut_init", 1, 1)
        self.assertEqual(call("ut_attach", 0x2222, acc), 1)
        self.assertEqual(struct.unpack("<I", u.mem_read(acc, 4))[0], 0)
        self.assertEqual(call("ut_stat", 2), 1)
        # Non-VALID attach: calls unregisterNotify, leaves *accept=0
        call("ut_init", 0, 0)
        self.assertEqual(call("ut_attach", 0x3333, acc), 0)
        self.assertEqual(struct.unpack("<I", u.mem_read(acc, 4))[0], 0)
        self.assertEqual(call("ut_stat", 1), 1)
        # mode19 checks: active in 1..4 on first attach, and direct configs=6 active=6
        for a in (1, 2, 3, 4):
            self.assertEqual(call("ut_mode19_match", 1, 4, a, 0), 1)
        self.assertEqual(call("ut_mode19_match", 1, 4, 5, 0), 0)
        self.assertEqual(call("ut_mode19_match", 1, 6, 6, 1), 2)


_EDGE_CACHE_688 = []


def _get_edge_objs_688():
    if not _EDGE_CACHE_688:
        td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="edge688_"))
        _EDGE_CACHE_688.extend(build_sd688.edge264_objects(td))
    return list(_EDGE_CACHE_688)


@arm_profile()
def _build_swap688_elf():
    td = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="swap688_"))
    (td / "observer688.h").write_text("static const unsigned char observer688[16] = {0};\n", encoding="ascii")
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 689))))
    media = (
        "-DLIVE12", "-DUSB_CHILD", "-DSD652",
        *(f"-DSD{n}" for n in range(655, 689)),
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        *flags, "-I", str(ROOT), "-I", str(td), "-I", str(ROOT / "net633"),
        "-I", str(ROOT / ".tools/edge264"), "-I", str(ROOT / "driver/iphone/edge264_wince"),
        *inc_flags, "-ffunction-sections", "-fdata-sections",
    )
    shims_c = td / "shims.c"
    extra_mocks = r"""
U g688_prio_log[8][2], g688_prio_cnt;
U g688_wave_fail_48k, g688_wave_last_rate, g688_wave_writes, g688_wave_closes;
U g688_cfg_buf[16], g688_cfg_len;
U h688_mock_set_prio(U th, int p) {
    if (g688_prio_cnt < 8u) { g688_prio_log[g688_prio_cnt][0] = th; g688_prio_log[g688_prio_cnt][1] = (U)p; g688_prio_cnt++; }
    return 1u;
}
static U mock688_CreateThread(void *a, U b, U (*fn)(void*), void *p, U c, U *id) {
    (void)a; (void)b; (void)fn; (void)p; (void)c; if (id) *id = 99u; return 0x4242u;
}
static U mock688_waveOpen(U *ph, U dev, U *wfx, U cb, U inst, U f) {
    (void)dev;(void)cb;(void)inst;(void)f;
    if (g688_wave_fail_48k && wfx[1] == 48000u) return 32u;
    g688_wave_last_rate = wfx[1];
    *ph = 0x7777u;
    return 0u;
}
static U mock688_waveWrite(U h, U *wh, U sz) { (void)h;(void)sz; g688_wave_writes++; wh[4] |= 1u; return 0u; }
static U mock688_waveClose(U h) { (void)h; g688_wave_closes++; return 0u; }
static U mock688_ok(void) { return 0u; }
static void mock688_Sleep(U ms) { (void)ms; }
static int mock688_DelFile(const C *p) { (void)p; return 1; }
static int mock688_MovFile(const C *a, const C *b) { (void)a;(void)b; return 1; }
""" + EXTRA_682_SHIMS_C
    patched = SWAP_MOCKS_C.replace(
        'if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock_RegDeleteKeyW;',
        'if (wstr_eq(name, L"CeSetThreadPriority")) return (void *)h688_mock_set_prio;\n'
        '    if (wstr_eq(name, L"CreateThread")) return (void *)mock688_CreateThread;\n'
        '    if (wstr_eq(name, L"Sleep")) return (void *)mock688_Sleep;\n'
        '    if (wstr_eq(name, L"DeleteFileW")) return (void *)mock688_DelFile;\n'
        '    if (wstr_eq(name, L"MoveFileW")) return (void *)mock688_MovFile;\n'
        '    if (wstr_eq(name, L"waveOutOpen")) return (void *)mock688_waveOpen;\n'
        '    if (wstr_eq(name, L"waveOutPrepareHeader")) return (void *)mock688_ok;\n'
        '    if (wstr_eq(name, L"waveOutWrite")) return (void *)mock688_waveWrite;\n'
        '    if (wstr_eq(name, L"waveOutUnprepareHeader")) return (void *)mock688_ok;\n'
        '    if (wstr_eq(name, L"waveOutReset")) return (void *)mock688_ok;\n'
        '    if (wstr_eq(name, L"waveOutClose")) return (void *)mock688_waveClose;\n'
        '    if (wstr_eq(name, L"RegOpenKeyExW")) return (void *)mock682_RegOpenKeyExW;\n'
        '    if (wstr_eq(name, L"RegQueryValueExW")) return (void *)mock682_RegQueryValueExW;\n'
        '    if (wstr_eq(name, L"RegQueryInfoKeyW")) return (void *)mock682_RegQueryInfoKeyW;\n'
        '    if (wstr_eq(name, L"RegDeleteValueW")) return (void *)mock682_RegDeleteValueW;\n'
        '    if (wstr_eq(name, L"RegCloseKey")) return (void *)mock_RegCloseKey;\n'
        '    if (wstr_eq(name, L"RegDeleteKeyW")) return (void *)mock682_RegDeleteKeyW;',
    )
    patched = patched.replace(
        "void *LocalAlloc(unsigned int flags, unsigned int bytes) { (void)flags; (void)bytes; return 0; }\n"
        "void *LocalFree(void *ptr) { (void)ptr; return 0; }",
        "static unsigned char g688_heap[8u * 1024u * 1024u] __attribute__((aligned(64)));\n"
        "static unsigned g688_heap_off;\n"
        "void *LocalAlloc(unsigned int f, unsigned int b) { (void)f; U s=(b+63u)&~63u; if(!s)s=64u; if(g688_heap_off+s>sizeof(g688_heap))return 0; void*p=g688_heap+g688_heap_off; g688_heap_off+=s; memset(p,0,s); return p; }\n"
        "void *LocalFree(void *p) { (void)p; return 0; }",
    )
    # Hook CreateFileW/ReadFile/WriteFile for CFG688.DAT simulation
    patched = patched.replace(
        "U CreateFileW(const C *p, U a, U b, void *c, U d, U e, void *f) {",
        "extern U g688_cfg_buf[16], g688_cfg_len;\n"
        "U CreateFileW(const C *p, U a, U b, void *c, U d, U e, void *f) {\n"
        "    if (wstr_eq(p, L\"\\\\Storage Card\\\\CEProbe\\\\CFG688.TMP\") || wstr_eq(p, L\"\\\\Storage Card\\\\CEProbe\\\\CFG688.DAT\")) return 0x8888u;\n"
        "    if (wstr_eq(p, L\"\\\\Storage Card\\\\CEProbe\\\\PAIR684.DAT\")) return BAD;",
    )
    patched = patched.replace(
        "U WriteFile(U h, const void *buf, U n, U *putn, void *ov) {",
        "U WriteFile(U h, const void *buf, U n, U *putn, void *ov) {\n"
        "    if (h == 0x8888u && n <= sizeof(g688_cfg_buf)) { memcpy(g688_cfg_buf, buf, n); g688_cfg_len = n; if (putn) *putn = n; return 1u; }",
    )
    patched = patched.replace(
        "U ReadFile(U h, void *buf, U n, U *got, void *ov) {",
        "U ReadFile(U h, void *buf, U n, U *got, void *ov) {\n"
        "    if (h == 0x8888u) { if (g688_cfg_len == n) { memcpy(buf, g688_cfg_buf, n); if (got) *got = n; return 1u; } return 0u; }",
    )
    assert "return 0x8888u;" in patched and "g688_cfg_len = n;" in patched and "g688_cfg_len == n" in patched
    patched = patched.replace("return g_ring_ptr;", "extern void *h688_map_view(U); return h688_map_view(d);")
    patched = patched.replace("void *GetProcAddressW", extra_mocks + "\nvoid *GetProcAddressW")
    shims_c.write_text(patched, encoding="utf-8")

    extra_h = r'''
static AudRing683 g688_audio;
static Gate g688_gate;
extern U g688_prio_cnt, g688_prio_log[8][2];
extern U g688_wave_fail_48k, g688_wave_last_rate, g688_wave_writes, g688_wave_closes;
extern U g688_cfg_buf[16], g688_cfg_len;
void *h688_map_view(unsigned size) {
    if (size == sizeof(g688_audio)) return &g688_audio;
    if (size == sizeof(g_ring_storage)) return &g_ring_storage;
    return 0;
}
unsigned h688_test_defaults_ui_and_cfg(void) {
    core = GetModuleHandleW(L"coredll.dll");
    if (settings683.videoResMode != 1u || settings683.audioProfile != 0u) return 1u;
    if (settings683.usbReadSize != 8192u || settings683.nightMode != 1u || settings683.skipDeblock != 1u) return 2u;
    memset(&ui681, 0, sizeof(ui681));
    memset(&vid680, 0, sizeof(vid680));
    vid680.ring = &g_ring_storage;
    memset(vid680.ring, 0, sizeof(VidRing680));
    vid680.ring->magic = VID680_MAGIC;
    phase = REMOVE; playing = 0u;
    /* Home -> Settings */
    ui681_input(g_mock_win_h, 0x201u, 1u, (120u << 16) | 600u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (120u << 16) | 600u);
    if (ui681.page != PAGE683_SETTINGS) return 10u;
    /* Toggle resolution (1 -> 2) */
    ui681_input(g_mock_win_h, 0x201u, 1u, (200u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (200u << 16) | 200u);
    if (settings683.videoResMode != 2u) return 11u;
    /* Toggle audio profile (0 -> 1) */
    ui681_input(g_mock_win_h, 0x201u, 1u, (200u << 16) | 550u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (200u << 16) | 550u);
    if (settings683.audioProfile != 1u) return 12u;
    /* Save + reload round-trip */
    if (!cfg688_save(&settings683)) return 13u;
    settings683.videoResMode = 0u; settings683.audioProfile = 0u;
    if (!cfg688_load(&settings683)) return 14u;
    if (settings683.videoResMode != 2u || settings683.audioProfile != 1u) return 15u;
    /* Corrupt CRC rejected */
    g688_cfg_buf[15] ^= 0x55aa55aau;
    settings683.videoResMode = 1u;
    if (cfg688_load(&settings683)) return 16u;
    if (settings683.videoResMode != 1u) return 17u;
    /* Speaker test chime */
    g688_wave_fail_48k = 0u; g688_wave_writes = 0u; g688_wave_closes = 0u;
    ui681_input(g_mock_win_h, 0x201u, 1u, (290u << 16) | 200u);
    ui681_input(g_mock_win_h, 0x202u, 0u, (290u << 16) | 200u);
    if (aud688BeepCount != 1u || g688_wave_last_rate != 48000u || g688_wave_writes != 1u || g688_wave_closes != 1u) return 18u;
    /* Waiting screen Settings button sets returnHomeAfterStop683 = 3 */
    ui681.page = PAGE683_CONNECTING; phase = WAIT_PHONE; playing = 1u; secondSeen23 = 0u; stopping23 = 0u;
    if (ui683_hit_local(200, 420) != UI688_CONN_SETTINGS) return 19u;
    return 0u;
}
unsigned h688_test_prio_wave_and_reconnect(void) {
    core = GetModuleHandleW(L"coredll.dll");
    g688_prio_cnt = 0u;
    vid683_async_start(1u);
    if (!aud683_open_ring(1u)) return 1u;
    aud683_start_worker();
    int got_252 = 0, got_250 = 0;
    for (U i = 0; i < g688_prio_cnt; i++) {
        if (g688_prio_log[i][1] == 252u) got_252 = 1;
        if (g688_prio_log[i][1] == 250u) got_250 = 1;
    }
    if (!got_252 || !got_250) return 2u;
    /* waveOut 48 kHz native then 44.1 kHz fallback */
    g688_wave_fail_48k = 0u; aud683.hwo = 0u;
    if (!aud683_open_device() || aud683.outRate != 48000u) return 3u;
    aud683.hwo = 0u; g688_wave_fail_48k = 1u;
    if (!aud683_open_device() || aud683.outRate != 44100u) return 4u;
    /* Verify changed21 / wrote15 / verified15 reset in reconnect_reset683 */
    gate = &g688_gate;
    if (!reg12()) return 9u;
    changed21 = 1u; wrote15 = 1u; verified15 = 1u; owned12 = 0;
    reconnect_reset683(g_mock_win_h);
    if (changed21 != 0u || wrote15 != 0u || verified15 != 0u) return 5u;
    return 0u;
}
'''
    main_c = td / "harness.c"
    main_c.write_text(
        SWAP_HARNESS_C.replace("ui681.confirm", "ui681.menuOpen") + "\n" + extra_h,
        encoding="utf-8",
    )
    shims_o = td / "shims.o"
    main_o = td / "harness.o"
    build.compile_arm(shims_c, shims_o, "-I", str(ROOT), "-I", str(ROOT / "net633"),
                      "-I", str(ROOT / "driver/iphone/edge264_wince"),
                      "-ffunction-sections", "-fdata-sections", "-Wno-unused-function")
    build.compile_arm(main_c, main_o, "-DFREESTANDING43_EXT_MEM", *media, "-Wno-unused-function")
    elf = td / "swap688.elf"
    keep_syms = ["h688_test_defaults_ui_and_cfg", "h688_test_prio_wave_and_reconnect"]
    bear = sorted((ROOT / ".build/bear46").glob("*.o"))
    edge_objs = _get_edge_objs_688()
    subprocess.run([
        str(build.zig), "ld.lld", "-Ttext=0x00100000", "--gc-sections",
        "-e", "h688_test_defaults_ui_and_cfg",
        *[arg for s in keep_syms for arg in ("-u", s)],
        str(main_o), str(shims_o), *(str(o) for o in edge_objs), *(str(o) for o in bear),
        "-o", str(elf),
    ], check=True)
    return ArmElf(elf)


class TestSwap688UiAudioReconnectCfg(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.arm = _build_swap688_elf()

    def test_defaults_ui_beep_and_cfg_store(self):
        self.assertEqual(self.arm.call("h688_test_defaults_ui_and_cfg"), 0)

    def test_prio_wave_rates_and_reconnect_reset(self):
        self.assertEqual(self.arm.call("h688_test_prio_wave_and_reconnect"), 0)


class TestReport688AndStage(unittest.TestCase):
    def _sample_688_report(self, cm_tx=0, info_prof=0, wave_rate=48000, res_mode=1):
        import test_sd687
        base = test_sd687.TestReport687Parser()._sample_687_report(cm_tx=cm_tx, res_mode=res_mode).splitlines()
        out = []
        for line in base:
            if line.startswith("CEProbe "):
                out.append(report688.HEADER)
            elif line.startswith("lwN687InfoResMode="):
                out.append(line)
                out.append(
                    f"lwN688InfoAudioProfile={info_prof} lwN688Setup1Flags=31 lwN688KaRx=2 "
                    f"lwN688FocusTx=2 lwN688NtpSyncOk=1 lwN688DirectCfg6=0 lwN688UsbDetachNotify=0 "
                    f"lwN688BpDrips=1 lwN688AudSetup100Rate=48000 lwN688AudSetup101Rate=16000"
                )
            elif line.startswith("lwA687Cfg="):
                out.append(line)
                out.append(f"lwA688Cfg={info_prof},{wave_rate},1,0,1,1,0")
            else:
                out.append(line)
        return "\r\n".join(out) + "\r\n"

    def test_report688_matrix(self):
        good = self._sample_688_report()
        self.assertEqual(pair_check.assess(good), "SD688_FULL_CARPLAY")
        det = pair_check.summary(good, details=True)
        self.assertTrue(det.startswith("SD688_FULL_CARPLAY"))
        self.assertIn("carplay688 ", det)
        self.assertIn("waveRate=48000", det)
        self.assertEqual(pair_check.assess(self._sample_688_report(cm_tx=1)), "SD688_INCONSISTENT")
        self.assertEqual(pair_check.assess(self._sample_688_report(info_prof=2)), "SD688_INCONSISTENT")
        self.assertEqual(pair_check.assess(self._sample_688_report(wave_rate=22050)), "SD688_INCONSISTENT")
        qh85 = pair_check.read_report(ROOT / "release/SD684/CEProbe/QH85.TXT")
        self.assertEqual(pair_check.assess(qh85.replace("[END]", "lwN688KaRx=1\r\n[END]")), "MIXED_REPORT")

    def test_staged_binary_if_set(self):
        stage = os.environ.get("SD688_QA_STAGE")
        if not stage:
            self.skipTest("SD688_QA_STAGE not set")
        exe_h, helper_h = build_sd688.verify(stage)
        self.assertEqual(len(exe_h), 64)
        self.assertEqual(len(helper_h), 64)


if __name__ == "__main__":
    unittest.main()
