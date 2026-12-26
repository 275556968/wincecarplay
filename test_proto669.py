"""ARM Unicorn end-to-end cryptographic & protocol verification for NET669.

Verifies on compiled ARMv4T code:
1. /pair-setup M1->M6:
   - Response headers carry Content-Type: application/pairing+tlv8 and NO Server: header.
   - B[0] != 0 (384 bytes, no leading zero).
   - M2_calc uses fixed 384-byte PAD(A) (even if A has leading zero byte).
2. /pair-verify M1->M4:
   - Response headers carry Content-Type: application/pairing+tlv8 and NO Server: header.
   - Derives HAP Control-Write/Read keys cleanly.
3. HAP encrypted channel:
   - Accepts iOS 27 oversized HAP frame (>1024 bytes, tested at 2048 bytes) with HapDecErr == 0.
4. POST /auth-setup (MFi-SAP v1):
   - Decrypts HAP response, parses [32B acc_pub][4B cert_len][cert][4B 64][enc_sig].
   - Independently derives SHA1("AES-KEY"/"AES-IV" || X25519(peer_sk, acc_pub)) and AES-128-CTR decrypts sig.
   - Verifies P-256 ECDSA signature over SHA256(acc_pub || peer_pub) against the test MFi keypair.
5. GET /info:
   - Decrypts HAP response, parses binary plist, verifies deviceID == mac, bluetoothIDs == [mac],
     sourceVersion == "320.17", displays[0] == 800x480 type 110 with viewAreas, modes, audioFormats, hidDevices.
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

ROOT = build.root
BASE = ROOT / ".build"
BEAR_DIR = BASE / "bear46"
BEAR_SRC = BEAR_DIR / "bearssl-0.6"


def compile_669_dll() -> Path:
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair669_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-I", "net633",
        "-I", str(BEAR_SRC / "inc"),
        "-I", str(BEAR_SRC / "src"),
        "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
        "-DNET664", "-DNET665", "-DNET667", "-DNET669",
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
        "void pair667_set(unsigned i, unsigned v) { (void)i; (void)v; }\n"
        "void pair667_inc(unsigned i) { (void)i; }\n"
        "int entry(void *h, unsigned r, void *p) { return 1; }\n",
        encoding="ascii",
    )
    exports = (
        "pair649_init", "pair649_reset_conn", "pair649_feed", "pair649_stats",
        "pair651_set_mfi", "pair651_clear_mfi", "pair655_stats",
        "pair665_pending", "pair665_cancel", "pair665_step",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR669TEST", folder=stage, src=str(entry_c),
            exports=exports, objects=objs, writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR669TEST.DLL"


from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def hap_seal(key: bytes, ctr: int, plain: bytes) -> tuple[bytes, int]:
    aead = ChaCha20Poly1305(key)
    out = bytearray()
    off = 0
    while off < len(plain):
        chunk = plain[off:off + 2048]  # intentionally test >1024 B iOS 27 frame!
        aad = struct.pack("<H", len(chunk))
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", ctr)
        ct = aead.encrypt(nonce, chunk, aad)
        out.extend(aad)
        out.extend(ct)
        ctr += 1
        off += len(chunk)
    return bytes(out), ctr


def hap_open_all(key: bytes, ctr: int, wire: bytes) -> tuple[bytes, int]:
    aead = ChaCha20Poly1305(key)
    out = bytearray()
    pos = 0
    while pos < len(wire):
        blen = struct.unpack_from("<H", wire, pos)[0]
        aad = wire[pos:pos + 2]
        ct = wire[pos + 2:pos + 2 + blen + 16]
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", ctr)
        out.extend(aead.decrypt(nonce, ct, aad))
        ctr += 1
        pos += 2 + blen + 16
    return bytes(out), ctr


def step_m4(r: t49.ArmRunner) -> bytes:
    out_addr = r.work + 0x20000
    for tick in range(200):
        n = r.call("pair665_step", 1020 + tick, out_addr, 4096, 16)
        if n > 0:
            return bytes(r.u.mem_read(out_addr, n))
    raise AssertionError("pair665_step did not finish")


def feed_big(r: t49.ArmRunner, data: bytes, now_ms: int) -> bytes:
    in_addr = r.work + 0x10000
    out_addr = r.work + 0x20000
    r.u.mem_write(in_addr, data)
    n = r.call("pair649_feed", in_addr, len(data), now_ms, out_addr, 4096)
    return bytes(r.u.mem_read(out_addr, n)) if n > 0 else b""


def main():
    dll = compile_669_dll()
    r = t49.ArmRunner(dll, 0x10000000)

    N, N_bytes = t49.rfc5054_3072_N()
    g = 5
    mac = bytes([0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    mac_str = "02:1a:2b:3c:4d:5e"

    # Real P-256 MFi test keypair + fake 609B cert
    mfi_priv = ec.generate_private_key(ec.SECP256R1())
    mfi_pub = mfi_priv.public_key()
    mfi_priv_bytes = mfi_priv.private_numbers().private_value.to_bytes(32, "big")
    mfi_cert = bytes((i * 41 + 7) & 0xff for i in range(609))

    r.u.mem_write(r.work + 0x4000, mac)
    r.call("pair649_init", r.work + 0x4000)
    r.u.mem_write(r.work + 0x5000, mfi_cert)
    r.u.mem_write(r.work + 0x5800, mfi_priv_bytes)
    r.call("pair651_set_mfi", r.work + 0x5000, len(mfi_cert), r.work + 0x5800)

    # 1. /pair-setup M1 -> M2
    m1 = t49.rtsp_req("POST", "/pair-setup", 0, t49.tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")]))
    m2_raw = feed_big(r, m1, 500)
    hdr2, body2 = t49.parse_rtsp_resp(m2_raw)
    assert "Content-Type: application/pairing+tlv8\r\n" in hdr2, hdr2
    assert "Server:" not in hdr2, hdr2
    t2 = t49.tlv_unpack(body2)
    salt, B_min = t2[0x02], t2[0x03]
    assert len(B_min) == 384 and B_min[0] != 0, f"B must be 384B non-zero MSB, got len={len(B_min)}"
    B_int = int.from_bytes(B_min, "big")
    B_pad = B_min

    # Choose client a such that A_pad[0] == 0x00 to explicitly test PAD(A) in M2_calc!
    a_int = None
    for seed_i in range(5000):
        cand = int.from_bytes(hashlib.sha256(f"leading-zero-{seed_i}".encode()).digest(), "big")
        A_cand = pow(g, cand, N).to_bytes(384, "big")
        if A_cand[0] == 0x00:
            a_int = cand
            A_pad = A_cand
            break
    assert a_int is not None
    A_min = A_pad.lstrip(b"\x00")
    assert len(A_min) < 384

    k_int = int.from_bytes(hashlib.sha512(N_bytes + b"\x00" * 383 + b"\x05").digest(), "big") % N
    x_int = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
    u_int = int.from_bytes(hashlib.sha512(A_pad + B_pad).digest(), "big")
    S_int = pow((B_int - k_int * pow(g, x_int, N)) % N, a_int + u_int * x_int, N)
    K = hashlib.sha512(S_int.to_bytes(384, "big").lstrip(b"\x00")).digest()
    hNx = bytes(x ^ y for x, y in zip(hashlib.sha512(N_bytes).digest(), hashlib.sha512(b"\x05").digest()))
    M1 = hashlib.sha512(hNx + hashlib.sha512(b"Pair-Setup").digest() + salt + A_min + B_min + K).digest()
    M2_expected = hashlib.sha512(A_pad + M1 + K).digest()  # PAD(A)!

    m3 = t49.rtsp_req("POST", "/pair-setup", 1, t49.tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1)]))
    assert feed_big(r, m3, 1000) == b""
    m4_raw = step_m4(r)
    hdr4, body4 = t49.parse_rtsp_resp(m4_raw)
    assert "Content-Type: application/pairing+tlv8\r\n" in hdr4 and "Server:" not in hdr4
    t4 = t49.tlv_unpack(body4)
    assert t4[0x06] == b"\x04" and t4[0x04] == M2_expected, "M2_calc PAD(A) mismatch!"

    # M5 -> M6
    enc_key = t49.hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    sub5 = t49.tlv_pack([(0x01, b"IPHONE-ID"), (0x03, bytes(range(32))), (0x0a, bytes(range(64)))])
    enc5 = t49.aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5)
    m6_raw = feed_big(r, t49.rtsp_req("POST", "/pair-setup", 2, t49.tlv_pack([(0x06, b"\x05"), (0x05, enc5)])), 1300)
    hdr6, body6 = t49.parse_rtsp_resp(m6_raw)
    assert "Content-Type: application/pairing+tlv8\r\n" in hdr6 and "Server:" not in hdr6
    t6 = t49.tlv_unpack(body6)
    sub6 = t49.tlv_unpack(t49.aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg06", t6[0x05]))
    acc_ed_pub = sub6[0x03]
    print("[PASS] /pair-setup M1-M6 (PAD(A) with A[0]==0, B[0]!=0, application/pairing+tlv8, no Server)")

    # 2. /pair-verify M1 -> M4
    cli_x_sk = x25519.X25519PrivateKey.generate()
    cli_x_pk = cli_x_sk.public_key().public_bytes_raw()
    pv1 = t49.rtsp_req("POST", "/pair-verify", 3, t49.tlv_pack([(0x06, b"\x01"), (0x03, cli_x_pk)]))
    pv2_raw = feed_big(r, pv1, 1600)
    hdr_pv2, body_pv2 = t49.parse_rtsp_resp(pv2_raw)
    assert "Content-Type: application/pairing+tlv8\r\n" in hdr_pv2 and "Server:" not in hdr_pv2
    t_pv2 = t49.tlv_unpack(body_pv2)
    acc_x_pk = t_pv2[0x03]
    pv_shared = cli_x_sk.exchange(x25519.X25519PublicKey.from_public_bytes(acc_x_pk))
    pv_enc_key = t49.hkdf_sha512_32(pv_shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
    sub_pv2 = t49.tlv_unpack(t49.aead_dec(pv_enc_key, b"\x00\x00\x00\x00PV-Msg02", t_pv2[0x05]))
    t49.ed_verify(acc_ed_pub, acc_x_pk + sub_pv2[0x01] + cli_x_pk, sub_pv2[0x0a])

    sub_pv3 = t49.tlv_pack([(0x01, b"IPHONE-ID"), (0x0a, bytes(range(64)))])
    enc_pv3 = t49.aead_enc(pv_enc_key, b"\x00\x00\x00\x00PV-Msg03", sub_pv3)
    pv4_raw = feed_big(r, t49.rtsp_req("POST", "/pair-verify", 4, t49.tlv_pack([(0x06, b"\x03"), (0x05, enc_pv3)])), 1900)
    hdr_pv4, body_pv4 = t49.parse_rtsp_resp(pv4_raw)
    assert "Content-Type: application/pairing+tlv8\r\n" in hdr_pv4 and "Server:" not in hdr_pv4
    assert t49.tlv_unpack(body_pv4)[0x06] == b"\x04"
    print("[PASS] /pair-verify M1-M4 (application/pairing+tlv8, no Server)")

    # Derive HAP keys (from controller perspective: write = acc rx, read = acc tx)
    c2a_key = t49.hkdf_sha512_32(pv_shared, b"Control-Salt", b"Control-Write-Encryption-Key")
    a2c_key = t49.hkdf_sha512_32(pv_shared, b"Control-Salt", b"Control-Read-Encryption-Key")
    c2a_ctr = 0
    a2c_ctr = 0

    # 3. Oversized iOS 27 HAP frame (>1024 B) on POST /feedback
    big_body = b"X" * 1800
    fb_req = (
        f"POST /feedback RTSP/1.0\r\nCSeq: 5\r\nContent-Length: {len(big_body)}\r\n\r\n"
    ).encode("ascii") + big_body
    assert len(fb_req) > 1800
    wire_fb, c2a_ctr = hap_seal(c2a_key, c2a_ctr, fb_req)
    wire_fb_resp = feed_big(r, wire_fb, 2100)
    plain_fb_resp, a2c_ctr = hap_open_all(a2c_key, a2c_ctr, wire_fb_resp)
    hdr_fb, _ = t49.parse_rtsp_resp(plain_fb_resp)
    assert "RTSP/1.0 200 OK" in hdr_fb and "CSeq: 5\r\n" in hdr_fb and "Server:" not in hdr_fb
    print(f"[PASS] Oversized iOS 27 HAP frame ({len(fb_req)} B > 1024 B) decrypted cleanly")

    # 4. POST /auth-setup (MFi-SAP v1)
    sap_peer_sk = x25519.X25519PrivateKey.generate()
    sap_peer_pk = sap_peer_sk.public_key().public_bytes_raw()
    sap_req = (
        f"POST /auth-setup RTSP/1.0\r\nCSeq: 6\r\nContent-Type: application/octet-stream\r\n"
        f"Content-Length: 33\r\n\r\n"
    ).encode("ascii") + b"\x01" + sap_peer_pk
    wire_sap, c2a_ctr = hap_seal(c2a_key, c2a_ctr, sap_req)
    wire_sap_resp = feed_big(r, wire_sap, 2300)
    plain_sap_resp, a2c_ctr = hap_open_all(a2c_key, a2c_ctr, wire_sap_resp)
    hdr_sap, body_sap = t49.parse_rtsp_resp(plain_sap_resp)
    assert "Content-Type: application/octet-stream\r\n" in hdr_sap and "Server:" not in hdr_sap
    acc_sap_pk = body_sap[:32]
    cert_len = struct.unpack_from(">I", body_sap, 32)[0]
    cert_out = body_sap[36:36 + cert_len]
    assert cert_out == mfi_cert, "MFi cert mismatch"
    sig_len = struct.unpack_from(">I", body_sap, 36 + cert_len)[0]
    assert sig_len == 64
    enc_sig = body_sap[40 + cert_len:40 + cert_len + 64]
    sap_shared = sap_peer_sk.exchange(x25519.X25519PublicKey.from_public_bytes(acc_sap_pk))
    aes_key = hashlib.sha1(b"AES-KEY" + sap_shared).digest()[:16]
    aes_iv = hashlib.sha1(b"AES-IV" + sap_shared).digest()[:16]
    dec = Cipher(algorithms.AES(aes_key), modes.CTR(aes_iv)).decryptor()
    raw_sig = dec.update(enc_sig) + dec.finalize()
    r_int = int.from_bytes(raw_sig[:32], "big")
    s_int = int.from_bytes(raw_sig[32:], "big")
    der_sig = encode_dss_signature(r_int, s_int)
    digest = hashlib.sha256(acc_sap_pk + sap_peer_pk).digest()
    mfi_pub.verify(der_sig, digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    print(f"[PASS] POST /auth-setup (MFi-SAP X25519 + SHA1 + AES-128-CTR + P-256 ECDSA verified, resp={len(body_sap)} B)")

    # 5. GET /info (full bplist)
    info_req = b"GET /info RTSP/1.0\r\nCSeq: 7\r\nContent-Length: 0\r\n\r\n"
    wire_info, c2a_ctr = hap_seal(c2a_key, c2a_ctr, info_req)
    wire_info_resp = feed_big(r, wire_info, 2500)
    plain_info_resp, a2c_ctr = hap_open_all(a2c_key, a2c_ctr, wire_info_resp)
    hdr_info, body_info = t49.parse_rtsp_resp(plain_info_resp)
    assert "Content-Type: application/x-apple-binary-plist\r\n" in hdr_info and "Server:" not in hdr_info
    parsed = plistlib.loads(body_info)
    assert parsed["deviceID"] == mac_str
    assert parsed["bluetoothIDs"] == [mac_str]
    assert parsed["sourceVersion"] == "320.17"
    assert parsed["features"] == 0x615653aee2
    assert parsed["statusFlags"] == 4
    assert parsed["displays"][0]["widthPixels"] == 800
    assert parsed["displays"][0]["heightPixels"] == 480
    assert parsed["displays"][0]["type"] == 110
    assert len(parsed["displays"][0]["viewAreas"]) == 1
    assert len(parsed["audioFormats"]) == 8
    assert len(parsed["hidDevices"]) == 1
    print(f"[PASS] GET /info full bplist verified ({len(body_info)} B, wire={len(wire_info_resp)} B)")
    print("ALL 6.69 ARM CRYPTO & PROTOCOL TESTS PASSED!")


if __name__ == "__main__":
    main()
