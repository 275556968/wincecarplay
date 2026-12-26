"""Exercise the real 6.66 counters and UTF-16 formatter in offline ARMv4 models."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1
import build
from build_sd665 import arm_profile
from driver.iphone import link666

ROOT = Path(__file__).resolve().parent

HARNESS = r"""
typedef unsigned U;
typedef unsigned short C;
#include "driver/iphone/trace666.h"
@FORMATTER@
#include "driver/iphone/trace666_report.h"
static struct { volatile U before; Trace666 d; volatile U after; } guarded;
U entry(U mode,C **out) {
    *out=report;
    Trace666 *d=&guarded.d;
    guarded.before=0x45678u; guarded.after=0x1234u;
    /* Reserve the previous helper's entire usable buffer before logging.
       mode 0: all polls trigger failed retries, plus independent timers.
       mode 1: force two surplus writes; mode 2: maximum character widths.
       mode 3: timeouts & errors must carry no stale message metadata. */
    for(U k=0;k<16383;k++) put('x');
    add(L"\r\n");
    if(mode==4) {
        /* 6.73: synthetic 50 ms ticks with the poll count observed in QH64. */
        send666(d,1,START666_FALLBACK,0);
        for(U i=1;i<=1109;i++) poll666(d,i*50,2,0,0);
    } else if(mode==3) {
        send666(d,1000,START666_FALLBACK,0);
        for(U st=2;st<=5;st++) poll666(d,1000+st*250,st,0x4300,65535);
    } else {
        U origin=mode==2?4000000000u:1000u;
        send666(d,origin,START666_ARMED,mode==2?999u:0u);
        for(U i=1;i<=POLLS666;i++) {
            U at=origin+i*250;
            if(i==25 || i==61)
                send666(d,at,i==25?START666_6S:START666_15S,30u);
            poll666(d,at,1,mode==2?65535u:0x4300u,65535u);
            send666(d,at,START666_AVAIL,30u);
        }
        if(mode==1) {
            poll666(d,62000,1,0x4300,55);
            send666(d,62001,START666_AVAIL,0u);
        }
    }
    report666(d);
    field(L"cleanupCode=",0); add(L"\r\n[END]\r\n");
    if(guarded.before!=0x45678u || guarded.after!=0x1234u) return 0;
    return len;
}
"""


def build_models():
    # Compile the same put/add/field definitions and buffer bound as the SD helper.
    swap = (ROOT / "probe/swap.c").read_text(encoding="utf8")
    start = swap.index("#ifdef NEXT666", swap.index("#define VIDEO\n"))
    end = swap.index('#include "ui.h"', start)
    fmt = swap[start:end]
    assert "#define LIMIT 40960" in fmt and "static void field" in fmt
    with tempfile.TemporaryDirectory(dir=ROOT / ".build", prefix="trace666_") as path, arm_profile():
        tmp = Path(path)
        src = tmp / "trace.c"
        src.write_text(HARNESS.replace("@FORMATTER@", fmt), encoding="utf8")
        obj = tmp / "trace.o"
        build.compile_arm(src, obj, "-I", str(ROOT), "-DNEXT666")
        for base in (0x10000000, 0x32000000):
            binary = tmp / f"model_{base:x}.elf"
            subprocess.run([build.zig, "ld.lld", "-Ttext", hex(base), "--entry=entry",
                            str(obj), "-o", str(binary)], check=True)
            with binary.open("rb") as f:
                elf = ELFFile(f)
                sections = [(s["sh_addr"], s["sh_size"],
                             b"" if s["sh_type"] == "SHT_NOBITS" else s.data())
                            for s in elf.iter_sections() if s["sh_flags"] & 2 and s["sh_size"]]
                yield base, elf["e_entry"], sections


def simulate(model, mode):
    base, start, sections = model
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    end = max(addr+size for addr, size, _ in sections)
    cpu.mem_map(base, (end-base+4095) & ~4095)
    for addr, size, data in sections:
        if data:
            cpu.mem_write(addr, data)
    cpu.mem_map(0x40000000, 0x10000)
    cpu.reg_write(UC_ARM_REG_SP, 0x40010000)
    cpu.reg_write(UC_ARM_REG_LR, 0x40000000)
    cpu.reg_write(UC_ARM_REG_R0, mode)
    cpu.reg_write(UC_ARM_REG_R1, 0x40000010)
    cpu.emu_start(start, 0x40000000, count=10000000)
    used = cpu.reg_read(UC_ARM_REG_R0)
    assert 16383 < used < 40959, used
    buf = int.from_bytes(cpu.mem_read(0x40000010, 4), "little")
    text = bytes(cpu.mem_read(buf, used*2)).decode("utf-16le")
    assert text.startswith("x"*16383+"\r\n") and text.endswith("cleanupCode=0\r\n[END]\r\n")
    return used, text.splitlines()[1:-2]


class Trace666ARM(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.models = list(build_models())

    def both(self, mode):
        low, high = [simulate(m, mode) for m in self.models]
        self.assertEqual(low, high)
        return low

    def test_full_window_same_tick_and_failed_retries(self):
        size, rows = self.both(0)
        expected = ["trace666Polls=240 trace666Sends=243 trace666Lost=0", "S66 1000 1 0"]
        for i in range(1, 241):
            at = 1000+i*250
            if i in (25, 61):
                expected.append(f"S66 {at} {2 if i == 25 else 3} 30")
            expected.extend([f"P66 {at} 17152 65535", f"S66 {at} 4 30"])
        self.assertEqual(rows, expected)
        print(f"ARM x2: 240 polls + 243 attempts + old 16383-unit budget + footer: {size} units")

    def test_overflow_counted_not_written(self):
        _, rows = self.both(1)
        self.assertEqual(rows[0], "trace666Polls=240 trace666Sends=243 trace666Lost=2")
        self.assertEqual(len(rows), 484)
        self.assertFalse(link666.consistent(rows))

    def test_sd673_poll_detail_capacity(self):
        # A full poll trace is not a count of missing USB transfers or screen packets.
        _, rows = self.both(4)
        self.assertEqual(rows[:2], ["trace666Polls=240 trace666Sends=1 trace666Lost=869",
                                    "S66 1 5 0"])
        self.assertEqual(rows[2:], [f"P66 {i * 50} 2 0" for i in range(1, 241)])

    def test_maximum_decimal_widths(self):
        size, rows = self.both(2)
        self.assertEqual(rows[1], "S66 4000000000 1 31")
        self.assertEqual(rows[-2:], ["P66 4000060000 65535 65535", "S66 4000060000 4 30"])
        self.assertLess(size, 29000)
        print(f"ARM x2: maximum-width records incl. legacy budget + footer: {size}/40959 units")

    def test_poll_failure_never_reports_stale_kind(self):
        _, rows = self.both(3)
        self.assertEqual(rows, ["trace666Polls=4 trace666Sends=1 trace666Lost=0",
                               "S66 1000 5 0", "P66 1500 2 0", "P66 1750 3 0",
                               "P66 2000 4 0", "P66 2250 5 0"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
