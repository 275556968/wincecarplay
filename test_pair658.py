"""Standalone ARM Unicorn verification of 6.58 (POST /auth-setup responder, extended RTSP header names, post-M4 raw/plain probe)."""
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
from test_pair657 import h512, pad384, srp_n, srp_g, srp_k, rtsp_req_extra


from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def hap_wrap(key: bytes, ctr: int, plain: bytes) -> bytes:
    out = bytearray()
    off = 0
    c = ChaCha20Poly1305(key)
    while off < len(plain):
        chunk = plain[off:off + 1024]
        aad = struct.pack("<H", len(chunk))
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", ctr)
        out.extend(aad)
        out.extend(c.encrypt(nonce, chunk, aad))
        ctr += 1
        off += len(chunk)
    return bytes(out)


def hap_unwrap(key: bytes, ctr: int, data: bytes):
    out = bytearray()
    off = 0
    c = ChaCha20Poly1305(key)
    while off < len(data):
        blen = struct.unpack_from("<H", data, off)[0]
        aad = data[off:off + 2]
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", ctr)
        out.extend(c.decrypt(nonce, data[off + 2:off + 2 + blen + 16], aad))
        ctr += 1
        off += 2 + blen + 16
    return bytes(out), ctr

ROOT = build.root
BASE = ROOT / ".build"


def compile_test_dll():
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair658_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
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
        "pair649_stats", "pair655_stats", "pair656_stats", "pair657_stats", "pair658_stats",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR658TEST",
            folder=stage,
            src=str(entry_c),
            exports=exports,
            objects=objs,
            writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR658TEST.DLL"


class ArmRunner658(ArmRunner655):
    def stats656(self):
        ptr = self.call("pair656_stats")
        return struct.unpack("<24I", self.u.mem_read(ptr, 24 * 4))

    def stats658(self):
        ptr = self.call("pair658_stats")
        return struct.unpack("<12I", self.u.mem_read(ptr, 12 * 4))


def do_pair_to_m4(arm, mac_str):
    m1_body = tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")])
    m1_req = rtsp_req_extra("POST", "/pair-setup", 0, m1_body, [
        "Content-Type: application/x-apple-binary-plist",
        "X-Apple-HKP: 0",
        "User-Agent: AirPlay/950.7",
        "X-Apple-Client-Name: iPhone",
        "X-Apple-Device-ID: 00:11:22:33:44:55",
        "X-Apple-Mystery: 1",
        "Custom-Header: foo",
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
    assert tlv_unpack(parse_rtsp_resp(resp_m4)[1])[0x06] == b"\x04"

    enc_key = hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    ios_x = hkdf_sha512_32(K, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info")
    cli_ed = Ed25519PrivateKey.generate()
    cli_pub = cli_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cli_id = b"iPhone-658"
    cli_sig = cli_ed.sign(ios_x + cli_id + cli_pub)
    sub5 = tlv_pack([(0x01, cli_id), (0x03, cli_pub), (0x0A, cli_sig)])
    m5_body = tlv_pack([(0x06, b"\x05"), (0x05, aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5))])
    resp_m6 = arm.feed(rtsp_req_extra("POST", "/pair-setup", 2, m5_body, [
        "Content-Type: application/octet-stream",
    ]), 300)
    assert tlv_unpack(parse_rtsp_resp(resp_m6)[1])[0x06] == b"\x06"

    cli_x_priv = X25519PrivateKey.generate()
    cli_x_pub = cli_x_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pv_m1 = tlv_pack([(0x06, b"\x01"), (0x03, cli_x_pub)])
    resp_pv2 = arm.feed(rtsp_req_extra("POST", "/pair-verify", 3, pv_m1, [
        "Content-Type: application/octet-stream",
        "X-Apple-HKP: 0",
        "X-Apple-AbsoluteTime: 123456789",
    ]), 400)
    t_pv2 = tlv_unpack(parse_rtsp_resp(resp_pv2)[1])
    acc_x_pub = t_pv2[0x03]
    shared = cli_x_priv.exchange(X25519PublicKey.from_public_bytes(acc_x_pub))
    pv_key = hkdf_sha512_32(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
    sub_pv2 = tlv_unpack(aead_dec(pv_key, b"\x00\x00\x00\x00PV-Msg02", t_pv2[0x05]))
    ed_verify(bytes.fromhex(AIRPLAY_PUB_HEX), acc_x_pub + mac_str.encode("ascii") + cli_x_pub, sub_pv2[0x0A])

    cli_pv_sig = cli_ed.sign(cli_x_pub + cli_id + acc_x_pub)
    sub_pv3 = tlv_pack([(0x01, cli_id), (0x0A, cli_pv_sig)])
    pv_m3 = tlv_pack([(0x06, b"\x03"), (0x05, aead_enc(pv_key, b"\x00\x00\x00\x00PV-Msg03", sub_pv3))])
    resp_pv4 = arm.feed(rtsp_req_extra("POST", "/pair-verify", 4, pv_m3, [
        "Content-Type: application/octet-stream",
        "X-Apple-HKP: 0",
        "Accept: */*",
    ]), 500)
    assert tlv_unpack(parse_rtsp_resp(resp_pv4)[1])[0x06] == b"\x04"
    return shared


def run_suite(dll_path: Path, base: int):
    mac = bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
    mac_str = "02:aa:bb:cc:dd:ee"

    # Case 1: encrypted POST /auth-setup after PV-M4
    arm = ArmRunner658(dll_path, base)
    arm.init(mac, 0x12345678)
    shared = do_pair_to_m4(arm, mac_str)
    wkey = hkdf_sha512_32(shared, b"Control-Salt", b"Control-Write-Encryption-Key")
    rkey = hkdf_sha512_32(shared, b"Control-Salt", b"Control-Read-Encryption-Key")

    auth_req = rtsp_req_extra("POST", "/auth-setup", 5, b"\x01" + b"\x00" * 32, [
        "Content-Type: application/octet-stream",
    ])
    enc_auth = hap_wrap(wkey, 0, auth_req)
    enc_resp = arm.feed(enc_auth, 600)
    assert len(enc_resp) > 0, "Expected encrypted 200 OK for POST /auth-setup"
    plain_resp, _ = hap_unwrap(rkey, 0, enc_resp)
    hdrs, body = parse_rtsp_resp(plain_resp)
    assert "RTSP/1.0 200 OK" in hdrs and "CSeq: 5" in hdrs and body == b""

    s658 = arm.stats658()
    # 0:M1Proto 1:PvM1Proto 2:M1HdrMask2 3:PvM1HdrMask2 4:PvM3HdrMask2 5:M1UnkHdrs
    # 6:AuthSetupMode 7:AuthSetupResp 8:PostM4First2 9:PostM4Plain 10:PostM4BytesRaw 11:WindowMs
    assert s658[0] == 1, f"M1Proto={s658[0]}"
    assert s658[1] == 1, f"PvM1Proto={s658[1]}"
    assert s658[2] == (1 | 2 | 32768), f"M1HdrMask2=0x{s658[2]:x}"
    assert s658[3] == 4, f"PvM1HdrMask2=0x{s658[3]:x}"
    assert s658[4] == 64, f"PvM3HdrMask2=0x{s658[4]:x}"
    assert s658[5] == 1, f"M1UnkHdrs={s658[5]}"
    assert s658[6] == 1, f"AuthSetupMode={s658[6]}"
    assert s658[7] == 1, f"AuthSetupResp={s658[7]}"
    assert s658[8] == ((enc_auth[0] << 8) | enc_auth[1]), f"PostM4First2=0x{s658[8]:04x}"
    assert s658[9] == 0, f"PostM4Plain={s658[9]}"
    assert s658[10] == len(enc_auth), f"PostM4BytesRaw={s658[10]}"

    # Case 2: plaintext probe after PV-M4
    arm2 = ArmRunner658(dll_path, base)
    arm2.init(mac, 0x12345678)
    do_pair_to_m4(arm2, mac_str)
    arm2.feed(b"POST /auth-setup RTSP/1.0\r\nCSeq: 5\r\nContent-Length: 0\r\n\r\n", 600)
    s2 = arm2.stats658()
    assert s2[8] == 0x504F and s2[9] == 1 and s2[10] > 0, f"PlainProbe={s2}"
    print(f"[PASS] base=0x{base:08x} M1Mask2=0x{s658[2]:x} Unk={s658[5]} AuthResp={s658[7]} PlainProbe=OK")


def main():
    dll = compile_test_dll()
    for base in (0x10000000, 0x32000000):
        run_suite(dll, base)
    print("ALL 6.58 ARM Unicorn tests PASSED!")


if __name__ == "__main__":
    main()
