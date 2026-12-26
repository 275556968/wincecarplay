"""Standalone ARM Unicorn verification of 6.57 (M6RespLen + non-sensitive RTSP request header metadata).

Verifies on dual ARM relocation bases (0x10000000 and 0x32000000):
1. Full POST /pair-setup M1..M6 with extra headers (Content-Type, X-Apple-HKP, User-Agent, Session)
2. Full POST /pair-verify M1..M4 with distinct Content-Type / X-Apple-HKP / X-Apple-ProtocolVersion / Connection
3. Exact 6.57 telemetry: M1Ct, M1Hkp, M1HdrCnt, M1HdrMask, PvM1Ct, PvM1Hkp, PvM1HdrMask,
   PvM3Ct, PvM3Hkp, PvM3HdrCnt, PvM3HdrMask, M6RespLen
"""
from pathlib import Path
import struct
import tempfile
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import hashlib
import build
from test_pair649 import (
    AIRPLAY_PUB_HEX, hkdf_sha512_32, rfc5054_3072_N,
    aead_enc, aead_dec, ed_verify, tlv_pack, tlv_unpack,
    parse_rtsp_resp,
)
from test_pair655 import BEAR_DIR, BEAR_SRC, ArmRunner655


def h512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def pad384(b: bytes) -> bytes:
    return b"\x00" * (384 - len(b)) + b


def srp_n() -> int:
    return rfc5054_3072_N()[0]


def srp_g() -> int:
    return 5


def srp_k() -> int:
    _, n_bytes = rfc5054_3072_N()
    return int.from_bytes(h512(n_bytes + pad384(bytes([5]))), "big")

ROOT = build.root
BASE = ROOT / ".build"


def compile_test_dll():
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair657_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657",
        "-I", "net633",
        "-I", str(BEAR_SRC / "inc"),
        "-I", str(BEAR_SRC / "src"),
    ]
    objs = sorted(BEAR_DIR.glob("*.o"))
    for src_path in (
        BEAR_SRC / "src/ec/ec_c25519_m31.c",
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
        "pair649_init", "pair649_reset_conn", "pair649_feed",
        "pair649_stats", "pair655_stats", "pair656_stats", "pair657_stats",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR657TEST",
            folder=stage,
            src=str(entry_c),
            exports=exports,
            objects=objs,
            writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR657TEST.DLL"


class ArmRunner657(ArmRunner655):
    def stats657(self):
        ptr = self.call("pair657_stats")
        return struct.unpack("<24I", self.u.mem_read(ptr, 24 * 4))


def rtsp_req_extra(method, path, cseq, body, extra_headers):
    lines = [
        f"{method} {path} RTSP/1.0",
        f"CSeq: {cseq}",
        *extra_headers,
        f"Content-Length: {len(body)}",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body


def run_suite(dll_path: Path, base: int):
    mac = bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
    mac_str = "02:aa:bb:cc:dd:ee"
    arm = ArmRunner657(dll_path, base)
    arm.init(mac, 0x12345678)

    # M1 with Content-Type: application/octet-stream, X-Apple-HKP: 4, User-Agent, Session
    m1_body = tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")])
    m1_req = rtsp_req_extra("POST", "/pair-setup", 0, m1_body, [
        "Content-Type: application/octet-stream",
        "X-Apple-HKP: 4",
        "User-Agent: AirPlay/950.7",
        "Session: 12345",
    ])
    resp_m2 = arm.feed(m1_req, 100)
    _, body_m2 = parse_rtsp_resp(resp_m2)
    t_m2 = tlv_unpack(body_m2)
    salt = t_m2[0x02]
    B = int.from_bytes(t_m2[0x03], "big")
    N = srp_n()
    a = int.from_bytes(b"\x11" * 32, "big")
    A = pow(srp_g(), a, N)
    A_bytes = A.to_bytes((A.bit_length() + 7) // 8, "big")
    B_bytes = t_m2[0x03]
    u = int.from_bytes(h512(pad384(A_bytes) + pad384(B_bytes)), "big")
    x = int.from_bytes(h512(salt + h512(b"Pair-Setup:3939")), "big")
    S = pow((B - srp_k() * pow(srp_g(), x, N)) % N, a + u * x, N)
    K = h512(S.to_bytes((S.bit_length() + 7) // 8, "big"))
    hn_xor_hg = bytes(x ^ y for x, y in zip(h512(N.to_bytes(384, "big")), h512(bytes([srp_g()]))))
    M1_proof = h512(hn_xor_hg + h512(b"Pair-Setup") + salt + A_bytes + B_bytes + K)

    resp_m4 = arm.feed(rtsp_req_extra("POST", "/pair-setup", 1, tlv_pack([
        (0x06, b"\x03"), (0x03, A_bytes), (0x04, M1_proof),
    ]), ["Content-Type: application/octet-stream"]), 200)
    _, body_m4 = parse_rtsp_resp(resp_m4)
    assert tlv_unpack(body_m4)[0x06] == b"\x04"

    enc_key = hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    ios_x = hkdf_sha512_32(K, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info")
    cli_ed = Ed25519PrivateKey.generate()
    cli_pub = cli_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cli_id = b"iPhone-657"
    cli_sig = cli_ed.sign(ios_x + cli_id + cli_pub)
    sub5 = tlv_pack([(0x01, cli_id), (0x03, cli_pub), (0x0A, cli_sig)])
    m5_body = tlv_pack([(0x06, b"\x05"), (0x05, aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5))])
    resp_m6 = arm.feed(rtsp_req_extra("POST", "/pair-setup", 2, m5_body, [
        "Content-Type: application/octet-stream",
    ]), 300)
    _, body_m6 = parse_rtsp_resp(resp_m6)
    assert tlv_unpack(body_m6)[0x06] == b"\x06"

    # PV-M1 with Content-Type: application/octet-stream, X-Apple-HKP: 4, DACP-ID, Active-Remote
    cli_x_priv = X25519PrivateKey.generate()
    cli_x_pub = cli_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pv_m1 = tlv_pack([(0x06, b"\x01"), (0x03, cli_x_pub)])
    resp_pv2 = arm.feed(rtsp_req_extra("POST", "/pair-verify", 3, pv_m1, [
        "Content-Type: application/octet-stream",
        "X-Apple-HKP: 4",
        "DACP-ID: 1234",
        "Active-Remote: 5678",
    ]), 400)
    _, body_pv2 = parse_rtsp_resp(resp_pv2)
    t_pv2 = tlv_unpack(body_pv2)
    acc_x_pub = t_pv2[0x03]
    shared = cli_x_priv.exchange(X25519PublicKey.from_public_bytes(acc_x_pub))
    pv_key = hkdf_sha512_32(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
    sub_pv2 = tlv_unpack(aead_dec(pv_key, b"\x00\x00\x00\x00PV-Msg02", t_pv2[0x05]))
    ed_verify(bytes.fromhex(AIRPLAY_PUB_HEX), acc_x_pub + mac_str.encode("ascii") + cli_x_pub, sub_pv2[0x0A])

    # PV-M3 with Content-Type: application/x-apple-binary-plist, X-Apple-HKP: 6, X-Apple-ProtocolVersion, Connection
    cli_pv_sig = cli_ed.sign(cli_x_pub + cli_id + acc_x_pub)
    sub_pv3 = tlv_pack([(0x01, cli_id), (0x0A, cli_pv_sig)])
    pv_m3 = tlv_pack([(0x06, b"\x03"), (0x05, aead_enc(pv_key, b"\x00\x00\x00\x00PV-Msg03", sub_pv3))])
    resp_pv4 = arm.feed(rtsp_req_extra("POST", "/pair-verify", 4, pv_m3, [
        "Content-Type: application/x-apple-binary-plist",
        "X-Apple-HKP: 6",
        "X-Apple-ProtocolVersion: 1.1",
        "Connection: keep-alive",
    ]), 500)
    _, body_pv4 = parse_rtsp_resp(resp_pv4)
    assert tlv_unpack(body_pv4)[0x06] == b"\x04"

    s657 = arm.stats657()
    # Row 1 indices: 12:M1Ct 13:M1Hkp 14:M1HdrCnt 15:M1HdrMask
    #                16:PvM1Ct 17:PvM1Hkp 18:PvM1HdrMask
    #                19:PvM3Ct 20:PvM3Hkp 21:PvM3HdrCnt 22:PvM3HdrMask 23:M6RespLen
    assert s657[12] == 1, f"M1Ct={s657[12]}"
    assert s657[13] == 4, f"M1Hkp={s657[13]}"
    assert s657[14] == 6, f"M1HdrCnt={s657[14]}"
    assert s657[15] == (1 | 2 | 4 | 128), f"M1HdrMask=0x{s657[15]:x}"
    assert s657[16] == 1, f"PvM1Ct={s657[16]}"
    assert s657[17] == 4, f"PvM1Hkp={s657[17]}"
    assert s657[18] == (1 | 2 | 8 | 16), f"PvM1HdrMask=0x{s657[18]:x}"
    assert s657[19] == 2, f"PvM3Ct={s657[19]}"
    assert s657[20] == 6, f"PvM3Hkp={s657[20]}"
    assert s657[21] == 6, f"PvM3HdrCnt={s657[21]}"
    assert s657[22] == (1 | 2 | 32 | 64), f"PvM3HdrMask=0x{s657[22]:x}"
    assert s657[23] == len(resp_m6) and s657[23] > 200, f"M6RespLen={s657[23]}"
    print(f"[PASS] base=0x{base:08x} M6RespLen={s657[23]} M1Mask=0x{s657[15]:x} PvM1Mask=0x{s657[18]:x} PvM3Mask=0x{s657[22]:x}")


def main():
    dll = compile_test_dll()
    for base in (0x10000000, 0x32000000):
        run_suite(dll, base)
    print("ALL 6.57 ARM Unicorn tests PASSED!")


if __name__ == "__main__":
    main()
