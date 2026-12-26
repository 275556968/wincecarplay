"""ARM Unicorn end-to-end cryptographic & protocol verification for NET670.

Verifies on compiled ARMv4T code:
1. /pair-setup M1->M6 & /pair-verify M1->M4 -> HAP Control-Write/Read keys.
2. POST /auth-setup with a 1280-byte (>1024 B) PKCS#7-sized certificate blob:
   - Proves expanded mfi_cert[3072] and sap_body669[3200] accept >1024 B .p7b blobs.
   - Independently verifies X25519 + SHA1("AES-KEY"/"AES-IV") + AES-128-CTR + P-256 ECDSA over SHA256(acc_pub||peer_pub).
   - Verifies exact byte-for-byte preservation of the 1280-byte cert blob in the MFi-SAP response.
   - Verifies 2-frame HAP encryption (>1024 B response split cleanly across nonces 0 and 1).
3. GET /info -> 2-frame HAP response with valid bplist (mac patched, sourceVersion 320.17).
4. SETUP Phase 1 (no "streams" key) -> bplist {"enabledFeatures":["viewAreas"],"eventPort":7001,"timingPort":7002}.
5. POST /command, RECORD, POST /feedback -> 200 OK.
6. SETUP Phase 2 (with "streams" key) -> bplist {"streams":[{"dataPort":7003,"type":110}]}.
7. TEARDOWN -> 200 OK; verifies all NET670 counters (MfiCertLen, SapBodyLen, Setup1Seen, Setup2Seen, RecordSeen, CommandSeen, FeedbackSeen, TeardownSeen, EncRespErr == 0).
"""
from pathlib import Path
import hashlib
import plistlib
import struct
import tempfile

from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature, Prehashed
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import build
import test_pair649 as t49
from test_proto669 import hap_seal, hap_open_all, step_m4, feed_big

ROOT = build.root
BASE = ROOT / ".build"
BEAR_DIR = BASE / "bear46"
BEAR_SRC = BEAR_DIR / "bearssl-0.6"


def compile_670_dll() -> Path:
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair670_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-I", "net633",
        "-I", str(BEAR_SRC / "inc"),
        "-I", str(BEAR_SRC / "src"),
        "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
        "-DNET664", "-DNET665", "-DNET667", "-DNET669", "-DNET670",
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
        '#include "postm4_670_fields.h"\n'
        "void *memcpy(void *, const void *, unsigned);\n"
        "void __aeabi_memcpy4(void *d, const void *s, unsigned n) { memcpy(d, s, n); }\n"
        "void pair667_set(unsigned i, unsigned v) { (void)i; (void)v; }\n"
        "void pair667_inc(unsigned i) { (void)i; }\n"
        "static unsigned st670[POSTM4_670_COUNT];\n"
        "void pair670_set(unsigned i, unsigned v) { if (i < POSTM4_670_COUNT) st670[i] = v; }\n"
        "void pair670_inc(unsigned i) { if (i < POSTM4_670_COUNT) st670[i]++; }\n"
        "unsigned get670(unsigned i) { return i < POSTM4_670_COUNT ? st670[i] : 0; }\n"
        "int entry(void *h, unsigned r, void *p) { return 1; }\n",
        encoding="ascii",
    )
    exports = (
        "pair649_init", "pair649_reset_conn", "pair649_feed", "pair649_stats",
        "pair651_set_mfi", "pair651_clear_mfi", "pair655_stats",
        "pair665_pending", "pair665_cancel", "pair665_step", "get670",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR670TEST", "-I", "net633", folder=stage, src=str(entry_c),
            exports=exports, objects=objs, writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR670TEST.DLL"


def main():
    dll = compile_670_dll()
    r = t49.ArmRunner(dll, 0x10000000)

    N, N_bytes = t49.rfc5054_3072_N()
    g = 5
    mac = bytes([0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    mac_str = "02:1a:2b:3c:4d:5e"

    # Real P-256 test keypair + 1280-byte synthetic PKCS#7-sized cert blob (>1024 B!)
    mfi_priv = ec.generate_private_key(ec.SECP256R1())
    mfi_pub = mfi_priv.public_key()
    mfi_priv_bytes = mfi_priv.private_numbers().private_value.to_bytes(32, "big")
    mfi_p7b = b"\x30\x82\x04\xfc" + bytes((i * 73 + 19) & 0xff for i in range(1276))

    r.u.mem_write(r.work + 0x4000, mac)
    r.call("pair649_init", r.work + 0x4000)
    r.u.mem_write(r.work + 0x5000, mfi_p7b)
    r.u.mem_write(r.work + 0x6000, mfi_priv_bytes)
    r.call("pair651_set_mfi", r.work + 0x5000, len(mfi_p7b), r.work + 0x6000)
    assert r.call("get670", 0) == len(mfi_p7b), "MfiCertLen mismatch"

    # 1. /pair-setup M1 -> M6
    m1 = t49.rtsp_req("POST", "/pair-setup", 0, t49.tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")]))
    m2_raw = feed_big(r, m1, 500)
    _, body2 = t49.parse_rtsp_resp(m2_raw)
    t2 = t49.tlv_unpack(body2)
    salt, B_min = t2[0x02], t2[0x03]
    B_int = int.from_bytes(B_min, "big")
    a_int = int.from_bytes(hashlib.sha256(b"test670-a").digest(), "big")
    A_pad = pow(g, a_int, N).to_bytes(384, "big")
    A_min = A_pad.lstrip(b"\x00")
    u_int = int.from_bytes(hashlib.sha512(A_pad + B_min).digest(), "big")
    k_int = int.from_bytes(hashlib.sha512(N_bytes + bytes(383) + b"\x05").digest(), "big")
    x_int = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
    S_int = pow((B_int - k_int * pow(g, x_int, N)) % N, a_int + u_int * x_int, N)
    K_srp = hashlib.sha512(S_int.to_bytes(384, "big").lstrip(b"\x00")).digest()
    hN, hg = hashlib.sha512(N_bytes).digest(), hashlib.sha512(b"\x05").digest()
    hI = hashlib.sha512(b"Pair-Setup").digest()
    M1_client = hashlib.sha512(bytes(x ^ y for x, y in zip(hN, hg)) + hI + salt + A_pad + B_min + K_srp).digest()
    m3 = t49.rtsp_req("POST", "/pair-setup", 1, t49.tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1_client)]))
    assert feed_big(r, m3, 1000) == b""
    m4_raw = step_m4(r)
    _, body4 = t49.parse_rtsp_resp(m4_raw)
    assert t49.tlv_unpack(body4)[0x06] == b"\x04"

    # M5 -> M6
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    c_ed = ed25519.Ed25519PrivateKey.generate()
    c_pub = c_ed.public_key().public_bytes_raw()
    c_id = b"11223344-5566-7788-99aa-bbccddeeff00"
    enc_key = t49.hkdf_sha512_32(K_srp, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    csign_key = t49.hkdf_sha512_32(K_srp, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info")
    c_sig = c_ed.sign(csign_key + c_id + c_pub)
    m5_sub = t49.tlv_pack([(0x01, c_id), (0x03, c_pub), (0x0a, c_sig)])
    m5_enc = ChaCha20Poly1305(enc_key).encrypt(b"\x00\x00\x00\x00PS-Msg05", m5_sub, None)
    m6_raw = feed_big(r, t49.rtsp_req("POST", "/pair-setup", 2, t49.tlv_pack([(0x06, b"\x05"), (0x05, m5_enc)])), 1500)
    _, body6 = t49.parse_rtsp_resp(m6_raw)
    assert t49.tlv_unpack(body6)[0x06] == b"\x06"

    # 2. /pair-verify M1 -> M4
    c_x = x25519.X25519PrivateKey.generate()
    c_xpub = c_x.public_key().public_bytes_raw()
    pv2_raw = feed_big(r, t49.rtsp_req("POST", "/pair-verify", 3, t49.tlv_pack([(0x06, b"\x01"), (0x03, c_xpub)])), 2000)
    _, pv2_body = t49.parse_rtsp_resp(pv2_raw)
    t_pv2 = t49.tlv_unpack(pv2_body)
    acc_xpub = t_pv2[0x03]
    pv_shared = c_x.exchange(x25519.X25519PublicKey.from_public_bytes(acc_xpub))
    pv_key = t49.hkdf_sha512_32(pv_shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
    pv3_sig = c_ed.sign(c_xpub + c_id + acc_xpub)
    pv3_enc = ChaCha20Poly1305(pv_key).encrypt(b"\x00\x00\x00\x00PV-Msg03", t49.tlv_pack([(0x01, c_id), (0x0a, pv3_sig)]), None)
    pv4_raw = feed_big(r, t49.rtsp_req("POST", "/pair-verify", 4, t49.tlv_pack([(0x06, b"\x03"), (0x05, pv3_enc)])), 2500)
    _, pv4_body = t49.parse_rtsp_resp(pv4_raw)
    assert t49.tlv_unpack(pv4_body)[0x06] == b"\x04"

    tx_key = t49.hkdf_sha512_32(pv_shared, b"Control-Salt", b"Control-Write-Encryption-Key")
    rx_key = t49.hkdf_sha512_32(pv_shared, b"Control-Salt", b"Control-Read-Encryption-Key")
    c_tx, c_rx = 0, 0

    def enc_req(method: str, path: str, cseq: int, body: bytes = b"", ct: str = "") -> tuple[str, bytes]:
        nonlocal c_tx, c_rx
        hdr = f"{method} {path} RTSP/1.0\r\nCSeq: {cseq}\r\n"
        if ct:
            hdr += f"Content-Type: {ct}\r\n"
        hdr += f"Content-Length: {len(body)}\r\n\r\n"
        wire, c_tx = hap_seal(tx_key, c_tx, hdr.encode("ascii") + body)
        resp_wire = feed_big(r, wire, 3000 + cseq * 100)
        assert resp_wire, f"Empty encrypted response for {method} {path}"
        resp_plain, c_rx = hap_open_all(rx_key, c_rx, resp_wire)
        return t49.parse_rtsp_resp(resp_plain)

    # 3. POST /auth-setup with 1280B PKCS#7 blob (2-frame HAP response!)
    sap_sk = x25519.X25519PrivateKey.generate()
    sap_peer = sap_sk.public_key().public_bytes_raw()
    hdr, body = enc_req("POST", "/auth-setup", 5, b"\x01" + sap_peer, "application/octet-stream")
    assert "200 OK" in hdr and "application/octet-stream" in hdr
    acc_pub = body[:32]
    clen = struct.unpack_from(">I", body, 32)[0]
    assert clen == len(mfi_p7b)
    cert_got = body[36:36 + clen]
    assert cert_got == mfi_p7b, "PKCS#7 blob was altered!"
    slen = struct.unpack_from(">I", body, 36 + clen)[0]
    assert slen == 64
    enc_sig = body[40 + clen:40 + clen + slen]
    shared = sap_sk.exchange(x25519.X25519PublicKey.from_public_bytes(acc_pub))
    aes_k = hashlib.sha1(b"AES-KEY" + shared).digest()[:16]
    aes_iv = hashlib.sha1(b"AES-IV" + shared).digest()[:16]
    dec = Cipher(algorithms.AES(aes_k), modes.CTR(aes_iv)).decryptor()
    raw_sig = dec.update(enc_sig) + dec.finalize()
    r_int = int.from_bytes(raw_sig[:32], "big")
    s_int = int.from_bytes(raw_sig[32:], "big")
    digest = hashlib.sha256(acc_pub + sap_peer).digest()
    mfi_pub.verify(encode_dss_signature(r_int, s_int), digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    print("[PASS] POST /auth-setup 1280B PKCS#7 verbatim + 2-frame HAP + P-256 ECDSA verified")

    # 4. GET /info
    hdr, body = enc_req("GET", "/info", 6)
    info = plistlib.loads(body)
    assert info["deviceID"] == mac_str and info["sourceVersion"] == "320.17"
    print(f"[PASS] GET /info {len(body)}B bplist verified")

    # 5. SETUP Phase 1 (session)
    s1_req = plistlib.dumps({"deviceID": "AA:BB:CC:DD:EE:FF", "timingPort": 50001, "features": ["viewAreas"]}, fmt=plistlib.FMT_BINARY)
    hdr, body = enc_req("SETUP", "rtsp://fe80::2/12345", 7, s1_req, "application/x-apple-binary-plist")
    s1_resp = plistlib.loads(body)
    assert s1_resp == {"enabledFeatures": ["viewAreas"], "eventPort": 7001, "timingPort": 7002}, s1_resp
    print("[PASS] SETUP Phase 1 -> eventPort=7001 timingPort=7002 enabledFeatures=['viewAreas']")

    # 6. POST /command, RECORD, POST /feedback
    hdr, body = enc_req("POST", "/command", 8, plistlib.dumps({"type": "modesChanged"}, fmt=plistlib.FMT_BINARY), "application/x-apple-binary-plist")
    assert "200 OK" in hdr and body == b""
    hdr, body = enc_req("RECORD", "rtsp://fe80::2/12345", 9)
    assert "200 OK" in hdr and body == b""
    hdr, body = enc_req("POST", "/feedback", 10)
    assert "200 OK" in hdr and body == b""
    print("[PASS] POST /command + RECORD + POST /feedback -> 200 OK")

    # 7. SETUP Phase 2 (screen stream type 110)
    s2_req = plistlib.dumps({"streams": [{"type": 110, "streamConnectionID": 42}]}, fmt=plistlib.FMT_BINARY)
    hdr, body = enc_req("SETUP", "rtsp://fe80::2/12345", 11, s2_req, "application/x-apple-binary-plist")
    s2_resp = plistlib.loads(body)
    assert s2_resp == {"streams": [{"dataPort": 7003, "type": 110}]}, s2_resp
    print("[PASS] SETUP Phase 2 -> type=110 dataPort=7003")

    # 8. TEARDOWN + counters audit
    hdr, body = enc_req("TEARDOWN", "rtsp://fe80::2/12345", 12)
    assert "200 OK" in hdr
    vals = [r.call("get670", i) for i in range(10)]
    # MfiCertLen, SapBodyLen, EncRespErr, Setup1Seen, Setup2Seen, RecordSeen, CommandSeen, FeedbackSeen, TeardownSeen, OtherRtspSeen
    assert vals == [1280, 32 + 4 + 1280 + 4 + 64, 0, 1, 1, 1, 1, 1, 1, 0], vals
    print("[PASS] ALL NET670 counters verified:", vals)


if __name__ == "__main__":
    main()
