"""Offline only: run the C parser on synthetic DNS records, no network I/O."""
import ctypes as ct
import struct
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = """
typedef unsigned char B;
typedef unsigned int U;
static U dn65_streq(const char *a,const char *b) {
    while (*a && *a==*b) { a++; b++; }
    return *a==*b;
}
static U ncm65_get32(const B *p) {
    return ((U)p[0]<<24)|((U)p[1]<<16)|((U)p[2]<<8)|p[3];
}
#if defined(PARSER_MODE_NEXT629)
#define NEXT629
#define NEXT628
#define NEXT627
#define NEXT626
#elif defined(PARSER_MODE_NEXT628)
#define NEXT628
#define NEXT627
#define NEXT626
#elif defined(PARSER_MODE_NEXT627)
#define NEXT627
#define NEXT626
#elif defined(PARSER_MODE_NEXT626)
#define NEXT626
#elif defined(PARSER_MODE_NEXT625)
#define NEXT625
#else
#define NEXT624
#endif
#define MDNS_PARSER_ONLY
#include "driver/iphone/mdns623.h"
__declspec(dllexport) U parse(const B *d,U n,U *bits,Records624 *out) {
    return records624(d,n,bits,out);
}
"""

SIZE = 83


def rr(kind, data, ttl=120, cls=0x8001, owner=b"\0"):
    return owner+struct.pack(">HHIH",kind,cls,ttl,len(data))+data


def name(*labels):
    return b"".join(bytes([len(x)])+x for x in labels)+b"\0"


def packet(*rows):
    return struct.pack(">6H",0,0x8400,0,len(rows),0,0)+b"".join(rows)


def fnv(text):
    h = 2166136261
    for ch in text.encode("ascii"):
        h = ((h ^ ch) * 16777619) & 0xFFFFFFFF
    return h


def build(tmp, name_, extra=(), check=None):
    path = Path(tmp)
    src = path/(name_+".c")
    src.write_text(SOURCE, encoding="ascii")
    dll = path/(name_+".dll")
    subprocess.run([ROOT/".tools/ziglang/zig.exe","cc","-shared","-O2","-I",ROOT,
                    *extra, src,"-o",dll], cwd=path, check=True)
    lib = ct.CDLL(str(dll))
    try:
        (check or run)(lib.parse)
    finally:
        import _ctypes
        _ctypes.FreeLibrary(lib._handle)


def main():
    with tempfile.TemporaryDirectory(dir=ROOT/".build") as tmp:
        build(tmp, "check624")
        build(tmp, "check625", ("-DPARSER_MODE_NEXT625",))
        build(tmp, "check626", ("-DPARSER_MODE_NEXT626",), run626)
        build(tmp, "check627", ("-DPARSER_MODE_NEXT627",), run626)
        build(tmp, "check628", ("-DPARSER_MODE_NEXT628",), run626)
        build(tmp, "check629", ("-DPARSER_MODE_NEXT629",), run626)
        print("PASS: NEXT624, NEXT625, NEXT626, NEXT627, NEXT628 and NEXT629 parsers")


def run(parse):
    u = ct.c_uint32
    parse.argtypes = [ct.c_char_p,u,ct.POINTER(u),ct.POINTER(u)]
    totals = (u*10)()
    def check(data, ok=1, mask=0):
        before = tuple(totals)
        bits = u()
        assert parse(data,len(data),ct.byref(bits),totals)==ok
        assert bits.value==mask
        if not ok:
            assert tuple(totals)==before
    a = rr(1,bytes(4))
    v6 = rr(28,bytes(16))
    check(packet(a,v6,a))
    check(packet())
    assert list(totals)==[2,1,0,0,0,0,0,0,1,1]
    service = b"\x08_AirPlay\x04_tcp\x05local\0"
    ptr = rr(12,b"\x01X\xc0\x0c",owner=service)
    srv = rr(33,bytes(6)+b"\x04host\x05local\0",0,owner=b"\x01X\xc0\x0c")
    txt = rr(16,b"\x03x=y",0)
    opt = rr(41,b"",0,1)
    check(packet(ptr,srv,txt,opt,rr(47,b"\0")),mask=1)
    assert list(totals)==[2,1,1,1,1,2,2,1,1,1]
    check(packet(rr(12,service,0)))
    assert totals[6:8]==[3,2]
    mixed = packet(ptr,txt)
    check(mixed,mask=1)
    for i in range(len(mixed)):
        check(mixed[:i],0)
    check(mixed+b"x",0)
    check(packet(rr(12,b"\xc0\x0c",owner=b"\xc0\x0c")),0)
    check(bytes(12),0)
    check(struct.pack(">6H",0,0x8400,1,0,1,1)+service+bytes(4)+a+v6)
    assert totals[8]==2
    print("PASS: mixed, compressed, goodbye, OPT, address-only, empty, sections, atomic rejection,",len(mixed),"truncations")


def run626(parse):
    u = ct.c_uint32
    parse.argtypes = [ct.c_char_p,u,ct.POINTER(u),ct.POINTER(u)]
    totals = (u*SIZE)()
    def reset():
        for i in range(SIZE):
            totals[i] = 0
    def check(data, ok=1, mask=0):
        before = tuple(totals)
        bits = u()
        assert parse(data,len(data),ct.byref(bits),totals)==ok, len(data)
        assert bits.value==mask
        if not ok:
            assert tuple(totals)==before
    def expect(rr10, rn, slots, miss=0):
        assert list(totals[:10]) == list(rr10), list(totals[:10])
        assert list(totals[10:34]) == list(rn), list(totals[10:34])
        for i in range(8):
            want = slots[i] if i < len(slots) else (0,0,0,0,0,0)
            got = (totals[34+i],totals[42+i],totals[50+i],totals[58+i],
                   totals[66+i],totals[74+i])
            assert got == want, (i, got, want)
        assert totals[82] == miss, totals[82]

    S = name(b"_services",b"_dns-sd",b"_udp",b"local")
    def srv_rdata(port=7000, target=None):
        return struct.pack(">3H",0,0,port)+(target if target is not None else name(b"host",b"local"))

    # Every class for PTR (by RDATA target) and SRV (by owner), live and zero TTL.
    rows = [
        rr(12,name(b"_airplay",b"_tcp",b"local"),owner=S),
        rr(12,name(b"_raop",b"_tcp",b"local"),owner=S),
        rr(12,name(b"_carplay-ctrl",b"_tcp",b"local"),owner=S),
        rr(12,name(b"_companion-link",b"_tcp",b"local"),owner=S),
        rr(12,S,owner=S),
        rr(12,name(b"A",b"_airplay",b"_tcp",b"local"),owner=S),
        rr(12,name(b"B",b"_RAOP",b"_TCP",b"LOCAL"),owner=S),
        rr(12,name(b"a",b"_hap",b"_tcp",b"local"),owner=S),
        rr(12,name(b"_airplay",b"_tcp",b"local"),ttl=0,owner=S),
        rr(12,name(b"_companion-link",b"_tcp",b"local"),ttl=0,owner=S),
        rr(12,S,ttl=0,owner=S),
        rr(12,name(b"a",b"_hap",b"_tcp",b"local"),ttl=0,owner=S),
        rr(33,srv_rdata(),owner=name(b"Inst",b"_airplay",b"_tcp",b"local")),
        rr(33,srv_rdata(),owner=name(b"Inst",b"_raop",b"_tcp",b"local")),
        rr(33,srv_rdata(),owner=name(b"Inst",b"_carplay-ctrl",b"_tcp",b"local")),
        rr(33,srv_rdata(),owner=name(b"Inst",b"_companion-link",b"_tcp",b"local")),
        rr(33,srv_rdata(),owner=S),
        rr(33,srv_rdata(),owner=name(b"foo",b"bar")),
        rr(33,srv_rdata(),ttl=0,owner=name(b"Z",b"_airplay",b"_tcp",b"local")),
        rr(12,name(b"not",b"internet"),ttl=0,cls=2,owner=S),
    ]
    reset()
    check(packet(*rows), mask=15)
    expect((0,0,12,7,0,1,5,5,0,0),
           [2,2,1,1,1,1, 1,0,0,1,1,1, 1,1,1,1,1,1, 1,0,0,0,0,0],
           [(17,fnv("a._hap._tcp.local"),1,1,0,0),
            (7,fnv("foo.bar"),0,0,1,0)])

    # Compression pointers in owner, target and partial labels; lowercasing and
    # dedupe by (length, hash). The label with an embedded zero byte maps to '?'.
    comp = packet(
        rr(16,b"",owner=name(b"Foo",b"Bar")),
        rr(12,b"\xc0\x0c",owner=S),
        rr(33,srv_rdata(),owner=b"\xc0\x0c"),
        rr(12,name(b"FOO",b"BAR"),owner=S),
        rr(12,b"\x01A\xc0\x0c",owner=S),
        rr(33,srv_rdata(),owner=b"\x01Z\xc0\x0c"),
        rr(12,b"\x03A\x00b\x00",owner=S),
    )
    reset()
    check(comp)
    expect((0,0,4,2,1,0,0,0,0,0),
           [0,0,0,0,0,4, 0,0,0,0,0,0, 0,0,0,0,0,2, 0,0,0,0,0,0],
           [(7,fnv("foo.bar"),2,0,1,0),
            (9,fnv("a.foo.bar"),1,0,0,0),
            (9,fnv("z.foo.bar"),0,0,1,0),
            (3,fnv("a?b"),1,0,0,0)])

    # Table overflow: first-fit slots, duplicates merge even when full, misses counted.
    def other(lbl):
        return rr(12,name(lbl,b"x",b"local"),owner=S)
    over = packet(*[other(f"h{i}".encode()) for i in range(1,10)],
                  other(b"h1"), other(b"h10"))
    reset()
    check(over)
    slots = [(10,fnv("h1.x.local"),2,0,0,0)]
    slots += [(10,fnv(f"h{i}.x.local"),1,0,0,0) for i in range(2,9)]
    expect((0,0,11,0,0,0,0,0,0,0),
           [0,0,0,0,0,11, 0,0,0,0,0,0, 0,0,0,0,0,0, 0,0,0,0,0,0],
           slots, miss=2)
    check(packet(other(b"h2"), other(b"h11")))
    slots[1] = (10,fnv("h2.x.local"),2,0,0,0)
    expect((0,0,13,0,0,0,0,0,0,0),
           [0,0,0,0,0,13, 0,0,0,0,0,0, 0,0,0,0,0,0, 0,0,0,0,0,0],
           slots, miss=3)

    # Atomic rejection: a broken record must not partially update counters or slots.
    bad = packet(rr(12,name(b"keep",b"me",b"local"),owner=S), S+b"\x01x")
    check(bad[:len(bad)-1], 0)
    check(packet(rr(12,b"\xc0\x00",owner=S)), 0)
    check(packet(rr(12,name(b"_airplay",b"_tcp",b"local")+b"\x00",owner=S)), 0)
    print("PASS: NEXT626 name classes, PTR/SRV target vs owner, live/zero TTL, non-IN, "
          "compression, lowercase, FNV-1a slots, dedupe, overflow, rnMiss, atomic rejection")


if __name__=="__main__":
    main()
