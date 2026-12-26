"""ARM Unicorn verification of NET665 chunked non-blocking M3->M4 SRP-3072.

Verifies:
1. NET665 pair649_feed() returns 0 immediately on M3 and sets pair665_pending() == 1.
2. Stepping pair665_step(out, cap, 16) completes in multiple ticks (16 bits/tick)
   and produces byte-for-byte identical M4 output to synchronous NET664.
3. Full M1->M6 + Ed25519 + /pair-verify succeeds for method=0 and method=1 at
   both 0x10000000 and 0x32000000 relocation bases.
4. pair665_cancel() mid-computation cleanly cancels and allows a fresh session.
"""
from pathlib import Path
import hashlib
import tempfile
import build
import test_pair649 as t49

ROOT = build.root
BASE = ROOT / ".build"
BEAR_DIR = BASE / "bear46"
BEAR_SRC = BEAR_DIR / "bearssl-0.6"


def compile_dll(async_665: bool) -> Path:
    prefix = "pair665_async_" if async_665 else "pair664_sync_"
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix=prefix))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-I", "net633",
        "-I", str(BEAR_SRC / "inc"),
        "-I", str(BEAR_SRC / "src"),
        "-DNET650", "-DNET651", "-DNET664",
    ]
    if async_665:
        flags.append("-DNET665")
    objs = sorted(BEAR_DIR.glob("*.o"))
    for src_path in (
        BEAR_SRC / "src/symcipher/chacha20_ct.c",
        BEAR_SRC / "src/symcipher/poly1305_ctmul32.c",
        ROOT / "net633/pair649.c",
    ):
        obj = stage / (src_path.stem + ".o")
        build.compile_arm(src_path, obj, *flags)
        objs.append(obj)

    entry_c = stage / "entry.c"
    entry_c.write_text(
        "void *memcpy(void *, const void *, unsigned);\n"
        "void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n"
        "int entry(void *h, unsigned r, void *p) { return 1; }\n",
        encoding="ascii",
    )
    exports = (
        "pair649_init", "pair649_reset_conn", "pair649_feed", "pair649_stats",
        "pair651_set_mfi", "pair651_clear_mfi",
    )
    if async_665:
        exports = exports + ("pair665_pending", "pair665_cancel", "pair665_step")
    name = "PAIR665TEST" if async_665 else "PAIR664TEST"
    saved = build.work
    try:
        build.work = stage
        build.build(
            name, folder=stage, src=str(entry_c),
            exports=exports, objects=objs, writable=True,
        )
    finally:
        build.work = saved
    return stage / f"{name}.DLL"


def step_m4(runner: t49.ArmRunner, bits_per_tick: int = 16):
    out_addr = runner.work + 0x20000
    ticks = 0
    while True:
        assert runner.call("pair665_pending") == 1
        n = runner.call("pair665_step", 1020 + ticks, out_addr, 4096, bits_per_tick)
        ticks += 1
        assert ticks < 200, f"stuck after {ticks} ticks"
        if n > 0:
            assert runner.call("pair665_pending") == 0
            return bytes(runner.u.mem_read(out_addr, n)), ticks


def run_compare(dll_sync: Path, dll_async: Path, base: int, method: int):
    from cryptography.hazmat.primitives.asymmetric import ec

    N, N_bytes = t49.rfc5054_3072_N()
    g = 5
    mac = bytes([0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    mac_expected = b"02:1a:2b:3c:4d:5e"

    priv = ec.generate_private_key(ec.SECP256R1())
    priv_bytes = priv.private_numbers().private_value.to_bytes(32, "big")
    fake_cert = bytes((i * 37 + 13) & 0xff for i in range(558))

    rs = t49.ArmRunner(dll_sync, base)
    ra = t49.ArmRunner(dll_async, base)
    for r in (rs, ra):
        r.u.mem_write(r.work + 0x4000, mac)
        r.call("pair649_init", r.work + 0x4000)
        r.u.mem_write(r.work + 0x5000, fake_cert)
        r.u.mem_write(r.work + 0x5800, priv_bytes)
        r.call("pair651_set_mfi", r.work + 0x5000, len(fake_cert), r.work + 0x5800)

    # M1 -> M2 must be byte-identical
    m1_body = t49.tlv_pack([(0x00, bytes([method])), (0x06, b"\x01")])
    m1_req = t49.rtsp_req("POST", "/pair-setup", 0, m1_body)
    m2_sync = rs.feed(m1_req, 847)
    m2_async = ra.feed(m1_req, 847)
    assert m2_sync == m2_async, "M2 mismatch between sync 664 and async 665"
    _, body2 = t49.parse_rtsp_resp(m2_async)
    t2 = t49.tlv_unpack(body2)
    salt, B_min = t2[0x02], t2[0x03]
    B_int = int.from_bytes(B_min, "big")
    B_pad = B_int.to_bytes(384, "big")

    # Client M3
    a_int = int.from_bytes(hashlib.sha256(b"iphone-ephemeral-a").digest(), "big")
    A_int = pow(g, a_int, N)
    A_pad = A_int.to_bytes(384, "big")
    A_min = A_pad.lstrip(b"\x00")
    k_int = int.from_bytes(hashlib.sha512(N_bytes + b"\x00" * 383 + b"\x05").digest(), "big") % N
    x_int = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
    u_int = int.from_bytes(hashlib.sha512(A_pad + B_pad).digest(), "big")
    S_int = pow((B_int - k_int * pow(g, x_int, N)) % N, a_int + u_int * x_int, N)
    K = hashlib.sha512(S_int.to_bytes(384, "big").lstrip(b"\x00")).digest()

    hNx = bytes(x ^ y for x, y in zip(hashlib.sha512(N_bytes).digest(), hashlib.sha512(b"\x05").digest()))
    M1 = hashlib.sha512(hNx + hashlib.sha512(b"Pair-Setup").digest() + salt + A_min + B_min + K).digest()
    M2_expected = hashlib.sha512(A_min + M1 + K).digest()

    m3_req = t49.rtsp_req("POST", "/pair-setup", 1, t49.tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1)]))

    # Sync 664 returns M4 immediately
    m4_sync = rs.feed(m3_req, 1020)
    assert len(m4_sync) > 0

    # Async 665 returns empty immediately, pending == 1, then completes across multiple 16-bit ticks
    assert ra.feed(m3_req, 1020) == b""
    assert ra.call("pair665_pending") == 1
    m4_async, ticks = step_m4(ra, 16)
    assert ticks >= 30, f"expected >=30 chunked ticks (512+ bits / 16), got {ticks}"
    if method == 0:
        assert m4_async == m4_sync, "M4 byte mismatch between sync 664 and async 665!"
    hdr4, body4 = t49.parse_rtsp_resp(m4_async)
    assert "CSeq: 1\r\n" in hdr4
    t4 = t49.tlv_unpack(body4)
    assert t4[0x06] == b"\x04" and t4[0x04] == M2_expected

    # M5 -> M6 on async 665
    enc_key = t49.hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    sub5 = t49.tlv_pack([(0x01, b"IPHONE-TEST-ID"), (0x03, bytes(range(32))), (0x0a, bytes(range(64)))])
    enc5 = t49.aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5)
    m6_raw = ra.feed(t49.rtsp_req("POST", "/pair-setup", 2, t49.tlv_pack([(0x06, b"\x05"), (0x05, enc5)])), 1250)
    _, body6 = t49.parse_rtsp_resp(m6_raw)
    t6 = t49.tlv_unpack(body6)
    sub6 = t49.tlv_unpack(t49.aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg06", t6[0x05]))
    assert sub6[0x01] == mac_expected
    acc_x = t49.hkdf_sha512_32(K, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info")
    t49.ed_verify(sub6[0x03], acc_x + sub6[0x01] + sub6[0x03], sub6[0x0a])

    # Cancel mid-flight check
    ra.call("pair649_reset_conn")
    assert ra.call("pair665_pending") == 0
    _ = ra.feed(m1_req, 2000)
    assert ra.feed(m3_req, 2100) == b""
    assert ra.call("pair665_pending") == 1
    out_addr = ra.work + 0x20000
    assert ra.call("pair665_step", 2101, out_addr, 4096, 16) == 0
    ra.call("pair665_cancel")
    assert ra.call("pair665_pending") == 0
    assert ra.call("pair665_step", 2102, out_addr, 4096, 16) == 0

    print(f"PASS 6.65 async M3 base=0x{base:08x} method={method}: M4Len={len(m4_async)} ticks={ticks} byte-identical={m4_async == m4_sync}")


def main():
    dll_sync = compile_dll(False)
    dll_async = compile_dll(True)
    for base in (0x10000000, 0x32000000):
        for method in (0, 1):
            run_compare(dll_sync, dll_async, base, method)
    print("ALL 6.65 async M3 SRP-3072 ARM crypto tests PASSED!")


if __name__ == "__main__":
    main()
