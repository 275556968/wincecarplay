"""ARM verification of 6.67 Pair-Setup M4 generation metadata (no payload leak)."""
from pathlib import Path
import tempfile

import build
import test_pair649 as t49

ROOT = build.root
BASE = ROOT / ".build"
BEAR_DIR = BASE / "bear46"
BEAR_SRC = BEAR_DIR / "bearssl-0.6"


def compile_dll():
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="m4_667_"))
    flags = [
        "-ffunction-sections", "-fdata-sections", "-I", "net633",
        "-I", str(BEAR_SRC / "inc"), "-I", str(BEAR_SRC / "src"),
        "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657",
        "-DNET658", "-DNET664", "-DNET665", "-DNET667",
    ]
    objs = sorted(BEAR_DIR.glob("*.o"))
    lib = BEAR_SRC / "src"
    for src in (lib / "ec/ec_c25519_m31.c", lib / "symcipher/chacha20_ct.c",
                lib / "symcipher/poly1305_ctmul32.c", ROOT / "net633/pair649.c"):
        obj = stage / (src.stem + ".o")
        build.compile_arm(src, obj, *flags)
        objs.append(obj)
    entry = stage / "entry.c"
    entry.write_text(
        '#include "postm4_667_fields.h"\n'
        "void *memcpy(void *, const void *, unsigned);\n"
        "void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n"
        "static unsigned seen[POSTM4_667_COUNT];\n"
        "void pair667_set(unsigned i, unsigned v) { if (i < POSTM4_667_COUNT) seen[i] = v; }\n"
        "void pair667_inc(unsigned i) { if (i < POSTM4_667_COUNT) seen[i]++; }\n"
        "unsigned get667(unsigned i) { return i < POSTM4_667_COUNT ? seen[i] : 0; }\n"
        "void clear667(void) { unsigned i; for (i = 0; i < POSTM4_667_COUNT; i++) seen[i] = 0; }\n"
        "int entry(void *h, unsigned r, void *p) { return 1; }\n",
        encoding="ascii",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR667TEST", "-I", str(ROOT / "net633"), folder=stage, src=str(entry),
            exports=("pair649_init", "pair649_reset_conn", "pair649_feed",
                     "pair651_set_mfi", "pair651_clear_mfi", "pair665_pending",
                     "pair665_cancel", "pair665_step", "get667", "clear667"),
            objects=objs, writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR667TEST.DLL"


def step_m4(runner, start_ms):
    out_addr = runner.work + 0x20000
    ticks = 0
    while True:
        n = runner.call("pair665_step", start_ms + ticks, out_addr, 4096, 16)
        now = start_ms + ticks
        ticks += 1
        if n > 0:
            return bytes(runner.u.mem_read(out_addr, n)), now, ticks
        assert ticks < 200


def exercise(dll, base, method):
    from cryptography.hazmat.primitives.asymmetric import ec
    import hashlib

    N, N_bytes = t49.rfc5054_3072_N()
    g = 5
    mac = bytes([0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    r = t49.ArmRunner(dll, base)
    r.call("clear667")
    r.u.mem_write(r.work + 0x4000, mac)
    r.call("pair649_init", r.work + 0x4000)
    priv = ec.generate_private_key(ec.SECP256R1()).private_numbers().private_value.to_bytes(32, "big")
    cert = bytes((i * 37 + 13) & 0xff for i in range(558))
    r.u.mem_write(r.work + 0x5000, cert)
    r.u.mem_write(r.work + 0x5800, priv)
    r.call("pair651_set_mfi", r.work + 0x5000, len(cert), r.work + 0x5800)
    m1 = t49.tlv_pack([(0x00, bytes([method])), (0x06, b"\x01")])
    m2 = r.feed(t49.rtsp_req("POST", "/pair-setup", 0, m1), 847)
    _, body2 = t49.parse_rtsp_resp(m2)
    t2 = t49.tlv_unpack(body2)
    salt, B_min = t2[0x02], t2[0x03]
    B_int = int.from_bytes(B_min, "big")
    a_int = int.from_bytes(hashlib.sha256(b"m4-667-test").digest(), "big")
    A_pad = pow(g, a_int, N).to_bytes(384, "big")
    B_pad = B_int.to_bytes(384, "big")
    k = int.from_bytes(hashlib.sha512(N_bytes + b"\x00" * 383 + b"\x05").digest(), "big") % N
    x = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
    u = int.from_bytes(hashlib.sha512(A_pad + B_pad).digest(), "big")
    S = pow((B_int - k * pow(g, x, N)) % N, a_int + u * x, N)
    K = hashlib.sha512(S.to_bytes(384, "big").lstrip(b"\x00")).digest()
    hnx = bytes(a ^ b for a, b in zip(hashlib.sha512(N_bytes).digest(), hashlib.sha512(b"\x05").digest()))
    M1 = hashlib.sha512(hnx + hashlib.sha512(b"Pair-Setup").digest() + salt +
                        A_pad.lstrip(b"\x00") + B_min + K).digest()
    m3 = t49.rtsp_req("POST", "/pair-setup", 1, t49.tlv_pack([(0x06, b"\x03"), (0x03, A_pad.lstrip(b"\x00")), (0x04, M1)]))
    assert r.feed(m3, 1020) == b""
    m4, now, ticks = step_m4(r, 1021)
    _, body4 = t49.parse_rtsp_resp(m4)
    t4 = t49.tlv_unpack(body4)
    assert t4[0x06] == b"\x04" and len(t4[0x04]) == 64
    # Enum positions are the compiled header contract.
    F = ("GenMs", "GenLen", "GenBodyLen", "GenCseq", "GenTlvMask", "GenTlvCnt",
         "GenState", "GenProofLen", "GenEncLen", "GenCertLen", "GenSigLen", "GenMfiLen")
    vals = {k: r.call("get667", i) for i, k in enumerate(F)}
    expected = {
        "GenMs": now, "GenLen": len(m4), "GenBodyLen": len(body4), "GenCseq": 1,
        "GenTlvMask": 3 if method == 0 else 7,
        "GenTlvCnt": 2 if method == 0 else vals["GenTlvCnt"],
        "GenState": 4, "GenProofLen": 64,
        "GenEncLen": 0 if method == 0 else len(t4[0x05]),
        "GenCertLen": 0 if method == 0 else len(cert),
        "GenSigLen": 0 if method == 0 else 64,
    }
    for key, value in expected.items():
        assert vals[key] == value, (method, key, vals, now, len(m4), len(body4), ticks)
    if method == 0:
        assert vals["GenMfiLen"] == 0
    else:
        assert vals["GenTlvCnt"] >= 3 and vals["GenMfiLen"] > 64, vals
    print(f"PASS M4 metadata 6.67 base={base:#x} method={method} len={len(m4)} mask={vals['GenTlvMask']} ticks={ticks}")


if __name__ == "__main__":
    dll = compile_dll()
    for base in (0x10000000, 0x32000000):
        for method in (0, 1):
            exercise(dll, base, method)
    print("ALL 6.67 M4 generation metadata tests PASSED!")
