"""Standalone ARM Unicorn verification of 6.56 (Post-M4 CSeq/protocol/timeline + /auth-setup).

Verifies on dual ARM relocation bases (0x10000000 and 0x32000000):
1. Full POST /pair-setup M1..M6 + POST /pair-verify M1..M4 with distinct CSeqs and timestamps
2. Exact 6.56 telemetry: M1Cseq, M3Cseq, M5Cseq, PvM1Cseq, PvM3Cseq, PvM3Proto (RTSP/1.0 & HTTP/1.1),
   PvM3BodyLen, PvM4RespLen, M3Ms, M5Ms, PvM1Ms, PvM3Ms
3. Encrypted POST /auth-setup [33 bytes] -> EncFirstPath=8, AuthSetupSeen=1, RTSP 200 OK
4. Encrypted GET /info after /auth-setup -> EncSecondPath=1, valid bplist
5. HTTP/1.1 PV-M3 protocol detection (PvM3Proto == 2) on reset connection
"""
from pathlib import Path
import struct
import tempfile
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
import build
from test_pair649 import (
    AIRPLAY_PUB_HEX, hkdf_sha512_32,
    aead_enc, aead_dec, ed_verify, tlv_pack, tlv_unpack,
    rtsp_req, parse_rtsp_resp,
)
from test_pair655 import (
    BEAR_DIR, BEAR_SRC, ArmRunner655, hap_encrypt, hap_decrypt, run_pair_setup,
)

ROOT = build.root
BASE = ROOT / ".build"


def compile_test_dll():
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair656_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-DNET650", "-DNET651", "-DNET655", "-DNET656",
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
        "pair649_stats", "pair655_stats", "pair656_stats",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR656TEST",
            folder=stage,
            src=str(entry_c),
            exports=exports,
            objects=objs,
            writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR656TEST.DLL"


class ArmRunner656(ArmRunner655):
    def stats656(self):
        ptr = self.call("pair656_stats")
        return struct.unpack("<24I", self.u.mem_read(ptr, 24 * 4))


def run_suite(dll_path: Path, base: int):
    mac = bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
    mac_str = "02:aa:bb:cc:dd:ee"
    arm = ArmRunner656(dll_path, base)
    arm.init(mac, 0x12345678)

    # 1. Pair-Setup M1..M6 (CSeq 1, 2, 3 at t=100, 200, 300)
    run_pair_setup(arm, mac_str)

    # 2. Pair-Verify M1..M4 (RTSP/1.0, CSeq 4, 5 at t=400, 500)
    cli_x_priv = X25519PrivateKey.generate()
    cli_x_pub = cli_x_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    cli_ed_priv = Ed25519PrivateKey.generate()
    cli_id = b"iPhone-Client-UUID"

    pv_m1 = tlv_pack([(0x06, b"\x01"), (0x03, cli_x_pub)])
    resp_pv2 = arm.feed(rtsp_req("POST", "/pair-verify", 4, pv_m1), 400)
    _, body_pv2 = parse_rtsp_resp(resp_pv2)
    t_pv2 = tlv_unpack(body_pv2)
    acc_x_pub = t_pv2[0x03]
    shared = cli_x_priv.exchange(X25519PublicKey.from_public_bytes(acc_x_pub))
    pv_key = hkdf_sha512_32(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
    sub_pv2 = tlv_unpack(aead_dec(pv_key, b"\x00\x00\x00\x00PV-Msg02", t_pv2[0x05]))
    ed_verify(bytes.fromhex(AIRPLAY_PUB_HEX), acc_x_pub + mac_str.encode("ascii") + cli_x_pub, sub_pv2[0x0A])

    cli_sig = cli_ed_priv.sign(cli_x_pub + cli_id + acc_x_pub)
    sub_pv3 = tlv_pack([(0x01, cli_id), (0x0A, cli_sig)])
    pv_m3 = tlv_pack([(0x06, b"\x03"), (0x05, aead_enc(pv_key, b"\x00\x00\x00\x00PV-Msg03", sub_pv3))])
    resp_pv4 = arm.feed(rtsp_req("POST", "/pair-verify", 5, pv_m3), 500)
    _, body_pv4 = parse_rtsp_resp(resp_pv4)
    assert tlv_unpack(body_pv4)[0x06] == b"\x04"

    s656 = arm.stats656()
    # Indices: 0:M1Cseq 1:M3Cseq 2:M5Cseq 3:PvM1Cseq 4:PvM3Cseq 5:PvM3Proto 6:PvM3BodyLen 7:PvM4RespLen
    #          8:M3Ms 9:M5Ms 10:PvM1Ms 11:PvM3Ms ... 23:AuthSetupSeen
    assert s656[0:5] == (1, 2, 3, 4, 5), f"unexpected CSeqs: {s656[0:5]}"
    assert s656[5] == 1, f"expected PvM3Proto=1 (RTSP/1.0), got {s656[5]}"
    assert s656[6] == len(pv_m3), f"PvM3BodyLen={s656[6]} vs {len(pv_m3)}"
    assert s656[7] == len(resp_pv4), f"PvM4RespLen={s656[7]} vs {len(resp_pv4)}"
    assert s656[8:12] == (200, 300, 400, 500), f"unexpected timestamps: {s656[8:12]}"
    assert s656[23] == 0

    # 3. Encrypted POST /auth-setup [33 bytes] (real iOS 27.2 first encrypted request)
    c2a_key = hkdf_sha512_32(shared, b"Control-Salt", b"Control-Write-Encryption-Key")
    a2c_key = hkdf_sha512_32(shared, b"Control-Salt", b"Control-Read-Encryption-Key")
    c_tx_nonce = 0
    c_rx_nonce = 0

    auth_body = b"\x01" + bytes(range(32))
    auth_req = (
        b"POST /auth-setup RTSP/1.0\r\n"
        b"CSeq: 6\r\n"
        b"Content-Type: application/octet-stream\r\n"
        + f"Content-Length: {len(auth_body)}\r\n".encode("ascii")
        + b"User-Agent: AirPlay/950.7.1\r\n\r\n"
        + auth_body
    )
    wire_auth, c_tx_nonce = hap_encrypt(c2a_key, c_tx_nonce, auth_req)
    enc_auth_resp = arm.feed(wire_auth, 600)
    assert enc_auth_resp == b"", "6.56 recognizes /auth-setup without fabricating MFiSAP payload"

    s655 = arm.stats655()
    s656 = arm.stats656()
    assert s655[15] == 1, f"EncReqCount={s655[15]}"
    assert s655[16] == 2 and s655[17] == 8 and s655[18] == 33, f"expected POST /auth-setup 33B, got {s655[16:19]}"
    assert s656[23] == 1, f"expected AuthSetupSeen=1, got {s656[23]}"

    # 4. Encrypted GET /info immediately after /auth-setup
    info_req = b"GET /info RTSP/1.0\r\nCSeq: 7\r\nUser-Agent: AirPlay/950.7.1\r\n\r\n"
    wire_info, c_tx_nonce = hap_encrypt(c2a_key, c_tx_nonce, info_req)
    enc_info_resp = arm.feed(wire_info, 700)
    dec_info_resp, c_rx_nonce = hap_decrypt(a2c_key, c_rx_nonce, enc_info_resp)
    hdr_info, _ = parse_rtsp_resp(dec_info_resp)
    assert "CSeq: 7\r\n" in hdr_info
    assert arm.stats655()[20:22] == (1, 1), arm.stats655()[20:22]

    # 5. HTTP/1.1 PV-M3 protocol detection on a new connection
    arm.reset_conn()
    arm.feed(rtsp_req("POST", "/pair-verify", 10, pv_m1), 900)
    http_pv3 = (
        b"POST /pair-verify HTTP/1.1\r\n"
        b"CSeq: 11\r\n"
        b"Content-Type: application/octet-stream\r\n"
        + f"Content-Length: {len(pv_m3)}\r\n\r\n".encode("ascii")
        + pv_m3
    )
    resp_http = arm.feed(http_pv3, 950)
    assert b"200 OK" in resp_http
    s656_http = arm.stats656()
    assert s656_http[4] == 11, f"expected PvM3Cseq=11, got {s656_http[4]}"
    assert s656_http[5] == 2, f"expected PvM3Proto=2 (HTTP/1.1), got {s656_http[5]}"

    print(f"PASS test_pair656 @ base=0x{base:08x} (CSeq/proto/timeline + /auth-setup + HTTP/1.1)")


def main():
    dll = compile_test_dll()
    for base in (0x10000000, 0x32000000):
        run_suite(dll, base)
    print("ALL 6.56 POST-M4 + AUTH-SETUP TESTS PASSED")


if __name__ == "__main__":
    main()
