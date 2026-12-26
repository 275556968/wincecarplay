"""Standalone ARM Unicorn cryptographic & protocol verification of 6.55 (Pair-Verify + HAP).

Verifies on dual ARM relocation bases (0x10000000 and 0x32000000):
1. Full POST /pair-setup M1..M6
2. Full POST /pair-verify M1..M4 with independent X25519 (cryptography) + Ed25519 signature check
3. HAP Control Session encryption (Control-Salt / Write / Read keys, 2-byte LE AAD, 64-bit LE nonce)
4. Encrypted GET /info -> decrypted RTSP 200 OK + plistlib.loads() validation (800x480@30fps, MAC, pk)
5. Encrypted POST /feedback -> decrypted RTSP 200 OK (split-chunk reassembly + nonce increment)
6. Negative tests: corrupted M3 AEAD tag, corrupted HAP AEAD tag, connection reset cleanup
"""
from pathlib import Path
import hashlib
import hmac
import plistlib
import re
import struct
import tempfile
import pefile
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)
import build
from test_pair649 import (
    AIRPLAY_PUB_HEX, rfc5054_3072_N, hkdf_sha512_32,
    aead_enc, aead_dec, ed_verify, tlv_pack, tlv_unpack,
    rtsp_req, parse_rtsp_resp,
)

ROOT = build.root
BASE = ROOT / ".build"
BEAR_DIR = BASE / "bear46"
BEAR_SRC = BEAR_DIR / "bearssl-0.6"


def hap_nonce(counter: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack("<Q", counter)


def hap_encrypt(key: bytes, counter: int, plaintext: bytes):
    out = bytearray()
    c = counter
    aead = ChaCha20Poly1305(key)
    for off in range(0, len(plaintext), 1024):
        blk = plaintext[off:off + 1024]
        aad = struct.pack("<H", len(blk))
        ct_tag = aead.encrypt(hap_nonce(c), blk, aad)
        out.extend(aad)
        out.extend(ct_tag)
        c += 1
    return bytes(out), c


def hap_decrypt(key: bytes, counter: int, wire: bytes):
    out = bytearray()
    c = counter
    pos = 0
    aead = ChaCha20Poly1305(key)
    while pos < len(wire):
        assert pos + 2 <= len(wire), f"short HAP header at {pos}"
        aad = wire[pos:pos + 2]
        blen = struct.unpack("<H", aad)[0]
        assert blen > 0 and pos + 2 + blen + 16 <= len(wire), f"bad HAP block {blen}"
        ct_tag = wire[pos + 2:pos + 2 + blen + 16]
        out.extend(aead.decrypt(hap_nonce(c), ct_tag, aad))
        pos += 2 + blen + 16
        c += 1
    return bytes(out), c


def compile_test_dll():
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair655_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-DNET650", "-DNET651", "-DNET655",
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
        "pair649_stats", "pair655_stats",
    )
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR655TEST",
            folder=stage,
            src=str(entry_c),
            exports=exports,
            objects=objs,
            writable=True,
        )
    finally:
        build.work = saved
    return stage / "PAIR655TEST.DLL"


class ArmRunner655:
    def __init__(self, dll_path: Path, base: int):
        pe = pefile.PE(str(dll_path))
        if base != pe.OPTIONAL_HEADER.ImageBase:
            pe.relocate_image(base)
        self.exports = {s.name.decode(): base + s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage + 0xfff) & ~0xfff)
        u.mem_write(base, pe.get_memory_mapped_image())
        self.work = 0x800000
        u.mem_map(self.work, 0x80000)
        self.apis = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            idx = 0
            for desc in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in desc.imports:
                    stub = 0x800100 + 4 * idx
                    self.apis[stub] = imp.name.decode()
                    u.mem_write(imp.address, struct.pack("<I", stub))
                    idx += 1
        u.hook_add(UC_HOOK_CODE, self._hook, begin=0x800100, end=0x800400)
        self.end = 0x800ff0

    def _hook(self, u, pc, size, user):
        name = self.apis[pc]
        a, b, c, _ = [u.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        if name == "memset":
            u.mem_write(a, bytes([b & 0xff]) * c)
            ret = a
        elif name == "memcpy":
            u.mem_write(a, bytes(u.mem_read(b, c)))
            ret = a
        elif name == "memmove":
            u.mem_write(a, bytes(u.mem_read(b, c)))
            ret = a
        elif name == "memcmp":
            ba = bytes(u.mem_read(a, c))
            bb = bytes(u.mem_read(b, c))
            ret = 0
            for x, y in zip(ba, bb):
                if x != y:
                    ret = (x - y) & 0xffffffff
                    break
        elif name == "strlen":
            n = 0
            while bytes(u.mem_read(a + n, 1)) != b"\x00":
                n += 1
            ret = n
        else:
            raise AssertionError(f"unexpected import {name}")
        u.reg_write(UC_ARM_REG_R0, ret)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def call(self, fn: str, *args):
        u = self.u
        sp = self.work + 0x7e000
        if len(args) > 4:
            for val in reversed(args[4:]):
                sp -= 4
                u.mem_write(sp, struct.pack("<I", val & 0xffffffff))
        for i, val in enumerate(args[:4]):
            u.reg_write(UC_ARM_REG_R0 + i, val & 0xffffffff)
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, self.end)
        u.emu_start(self.exports[fn], self.end, timeout=30_000_000)
        return u.reg_read(UC_ARM_REG_R0)

    def init(self, mac: bytes, seed: int = 0):
        mac_ptr = self.work + 0x1000
        self.u.mem_write(mac_ptr, mac)
        self.call("pair649_init", mac_ptr)

    def reset_conn(self):
        self.call("pair649_reset_conn")

    def feed(self, data: bytes, now_ms: int) -> bytes:
        in_ptr = self.work + 0x2000
        out_ptr = self.work + 0x10000
        self.u.mem_write(in_ptr, data)
        out_len = self.call("pair649_feed", in_ptr, len(data), now_ms, out_ptr, 8192)
        return bytes(self.u.mem_read(out_ptr, out_len))

    def stats649(self):
        ptr = self.call("pair649_stats")
        return struct.unpack("<20I", self.u.mem_read(ptr, 80))

    def stats655(self):
        ptr = self.call("pair655_stats")
        return struct.unpack("<28I", self.u.mem_read(ptr, 28 * 4))


def run_pair_setup(arm: ArmRunner655, mac_str: str):
    N, N_bytes = rfc5054_3072_N()
    g = 5
    # M1 -> M2
    m1 = tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")])
    resp2 = arm.feed(rtsp_req("POST", "/pair-setup", 1, m1), 100)
    _, body2 = parse_rtsp_resp(resp2)
    t2 = tlv_unpack(body2)
    assert t2[0x06] == b"\x02"
    salt, B_min = t2[0x02], t2[0x03]
    assert len(salt) == 16 and 380 <= len(B_min) <= 384
    B = int.from_bytes(B_min, "big")
    B_pad = B.to_bytes(384, "big")

    # Client SRP-6a
    a = int.from_bytes(hashlib.sha256(b"client-srp-655").digest(), "big") | (1 << 255)
    A = pow(g, a, N)
    A_pad = A.to_bytes(384, "big")
    A_min = A_pad.lstrip(b"\x00")
    u_val = int.from_bytes(hashlib.sha512(A_pad + B_pad).digest(), "big")
    k_val = int.from_bytes(hashlib.sha512(N_bytes + g.to_bytes(384, "big")).digest(), "big") % N
    x = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
    S = pow((B - (k_val * pow(g, x, N)) % N) % N, a + u_val * x, N)
    S_min = S.to_bytes(384, "big").lstrip(b"\x00")
    K = hashlib.sha512(S_min).digest()
    H_N = hashlib.sha512(N_bytes).digest()
    H_g = hashlib.sha512(b"\x05").digest()
    H_Ng = bytes(x ^ y for x, y in zip(H_N, H_g))
    H_I = hashlib.sha512(b"Pair-Setup").digest()
    M1_proof = hashlib.sha512(H_Ng + H_I + salt + A_min + B_min + K).digest()

    # M3 -> M4
    m3 = tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1_proof)])
    resp4 = arm.feed(rtsp_req("POST", "/pair-setup", 2, m3), 200)
    _, body4 = parse_rtsp_resp(resp4)
    t4 = tlv_unpack(body4)
    assert t4[0x06] == b"\x04"
    expected_M2 = hashlib.sha512(A_min + M1_proof + K).digest()
    assert t4[0x04] == expected_M2

    # M5 -> M6
    enc_key = hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    sub5 = tlv_pack([(0x01, b"iPhone-Test"), (0x03, b"\x11" * 32), (0x0A, b"\x22" * 64)])
    m5 = tlv_pack([(0x06, b"\x05"), (0x05, aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5))])
    resp6 = arm.feed(rtsp_req("POST", "/pair-setup", 3, m5), 300)
    _, body6 = parse_rtsp_resp(resp6)
    t6 = tlv_unpack(body6)
    assert t6[0x06] == b"\x06"
    sub6 = tlv_unpack(aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg06", t6[0x05]))
    assert sub6[0x01] == mac_str.encode("ascii")
    assert sub6[0x03] == bytes.fromhex(AIRPLAY_PUB_HEX)


def run_suite(dll_path: Path, base: int):
    mac = bytes([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
    mac_str = "02:aa:bb:cc:dd:ee"
    arm = ArmRunner655(dll_path, base)
    arm.init(mac, 0x12345678)

    # 1. Pair-Setup M1..M6
    run_pair_setup(arm, mac_str)

    # 2. Pair-Verify M1 -> M2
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
    assert t_pv2[0x06] == b"\x02", t_pv2
    acc_x_pub = t_pv2[0x03]
    assert len(acc_x_pub) == 32
    shared = cli_x_priv.exchange(X25519PublicKey.from_public_bytes(acc_x_pub))
    pv_key = hkdf_sha512_32(shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info")
    sub_pv2 = tlv_unpack(aead_dec(pv_key, b"\x00\x00\x00\x00PV-Msg02", t_pv2[0x05]))
    assert sub_pv2[0x01] == mac_str.encode("ascii"), sub_pv2[0x01]
    ed_verify(bytes.fromhex(AIRPLAY_PUB_HEX), acc_x_pub + mac_str.encode("ascii") + cli_x_pub, sub_pv2[0x0A])

    # 3. Pair-Verify M3 -> M4
    cli_sig = cli_ed_priv.sign(cli_x_pub + cli_id + acc_x_pub)
    sub_pv3 = tlv_pack([(0x01, cli_id), (0x0A, cli_sig)])
    pv_m3 = tlv_pack([(0x06, b"\x03"), (0x05, aead_enc(pv_key, b"\x00\x00\x00\x00PV-Msg03", sub_pv3))])
    resp_pv4 = arm.feed(rtsp_req("POST", "/pair-verify", 5, pv_m3), 500)
    _, body_pv4 = parse_rtsp_resp(resp_pv4)
    t_pv4 = tlv_unpack(body_pv4)
    assert t_pv4[0x06] == b"\x04"

    s655 = arm.stats655()
    assert s655[0] == 1 and s655[1] == 1 and s655[3] == 1 and s655[4] == 1 and s655[5] == 1 and s655[6] == 1, s655
    assert s655[8] == 0 and s655[9] == 1, f"expected HapActive=1, err=0: {s655}"

    # 4. Derive HAP Control Session Keys
    # Client -> Accessory uses Control-Write-Encryption-Key; Accessory -> Client uses Control-Read-Encryption-Key
    c2a_key = hkdf_sha512_32(shared, b"Control-Salt", b"Control-Write-Encryption-Key")
    a2c_key = hkdf_sha512_32(shared, b"Control-Salt", b"Control-Read-Encryption-Key")
    c_tx_nonce = 0
    c_rx_nonce = 0

    # 5. Encrypted GET /info (split across 2 TCP chunks to verify HAP reassembly)
    info_req = (
        b"GET /info RTSP/1.0\r\n"
        b"CSeq: 10\r\n"
        b"X-Apple-ProtocolVersion: 1\r\n"
        b"User-Agent: AirPlay/950.7.1\r\n\r\n"
    )
    wire_info, c_tx_nonce = hap_encrypt(c2a_key, c_tx_nonce, info_req)
    part1 = arm.feed(wire_info[:17], 600)
    assert part1 == b"", "partial HAP frame should not emit response"
    enc_info_resp = arm.feed(wire_info[17:], 605)
    assert len(enc_info_resp) > 0, "expected encrypted GET /info response"
    dec_info_resp, c_rx_nonce = hap_decrypt(a2c_key, c_rx_nonce, enc_info_resp)
    hdr_info, body_info = parse_rtsp_resp(dec_info_resp)
    assert "CSeq: 10\r\n" in hdr_info, hdr_info
    assert "Content-Type: application/x-apple-binary-plist\r\n" in hdr_info, hdr_info
    info_plist = plistlib.loads(body_info)
    assert info_plist["deviceID"] == mac_str, info_plist
    assert info_plist["pk"] == bytes.fromhex(AIRPLAY_PUB_HEX)
    assert info_plist["sourceVersion"] == "220.68"
    assert info_plist["features"] == 0x5A7FFFF7
    assert info_plist["statusFlags"] == 0x44
    assert len(info_plist["displays"]) == 1
    assert info_plist["displays"][0]["widthPixels"] == 800
    assert info_plist["displays"][0]["heightPixels"] == 480
    assert info_plist["displays"][0]["maxFPS"] == 30

    # 6. Encrypted POST /feedback (verifies nonce increment on both sides)
    fb_req = (
        b"POST /feedback RTSP/1.0\r\n"
        b"CSeq: 11\r\n"
        b"Content-Length: 0\r\n"
        b"User-Agent: AirPlay/950.7.1\r\n\r\n"
    )
    wire_fb, c_tx_nonce = hap_encrypt(c2a_key, c_tx_nonce, fb_req)
    enc_fb_resp = arm.feed(wire_fb, 700)
    assert len(enc_fb_resp) > 0
    dec_fb_resp, c_rx_nonce = hap_decrypt(a2c_key, c_rx_nonce, enc_fb_resp)
    hdr_fb, body_fb = parse_rtsp_resp(dec_fb_resp)
    assert "CSeq: 11\r\n" in hdr_fb and body_fb == b""

    s655 = arm.stats655()
    assert s655[10] == 2, f"HapDecFrames={s655[10]}"
    assert s655[12] == 0, f"HapDecErr={s655[12]}"
    assert s655[13] >= 2, f"HapEncFrames={s655[13]}"
    assert s655[15] == 2, f"EncReqCount={s655[15]}"
    assert s655[16] == 1 and s655[17] == 1, f"first=GET /info: {s655[16:18]}"
    assert s655[20] == 2 and s655[21] == 3, f"second=POST /feedback: {s655[20:22]}"
    assert s655[22] == 1 and s655[23] == 2, f"infoSent/respCount: {s655[22:24]}"

    # 7. Negative test: corrupted HAP Poly1305 tag
    bad_wire, _ = hap_encrypt(c2a_key, c_tx_nonce, fb_req)
    bad_wire = bad_wire[:-1] + bytes([bad_wire[-1] ^ 0xFF])
    bad_resp = arm.feed(bad_wire, 800)
    assert bad_resp == b""
    assert arm.stats655()[12] == 1, "expected HapDecErr=1"

    # 8. Negative test: reset_conn wipes live hap_active (accepts plaintext M1 again) while keeping report counter
    arm.reset_conn()
    assert arm.stats655()[9] == 1, "HapActive report counter must persist across TCP close"
    resp_pv2_b = arm.feed(rtsp_req("POST", "/pair-verify", 1, pv_m1), 900)
    assert b"200 OK" in resp_pv2_b
    bad_m3 = bytearray(pv_m3)
    bad_m3[-1] ^= 0x55
    resp_bad_m3 = arm.feed(rtsp_req("POST", "/pair-verify", 2, bytes(bad_m3)), 950)
    _, bad_m3_body = parse_rtsp_resp(resp_bad_m3)
    t_bad = tlv_unpack(bad_m3_body)
    assert t_bad[0x06] == b"\x04" and t_bad[0x07] == b"\x02", t_bad
    assert arm.stats655()[6] == 1 and arm.stats655()[8] != 0

    print(f"PASS test_pair655 @ base=0x{base:08x} (PV M1..M4 + HAP GET /info bplist + POST /feedback + negative tests)")


def main():
    dll = compile_test_dll()
    for base in (0x10000000, 0x32000000):
        run_suite(dll, base)
    print("ALL 6.55 PAIR-VERIFY + HAP CRYPTO TESTS PASSED")


if __name__ == "__main__":
    main()
