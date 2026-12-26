"""Standalone ARM Unicorn cryptographic verification of net633/pair649.c.

Tests full HAP Pair-Setup M1->M2->M3->M4->M5->M6 (SRP-6a 3072-bit PIN "3939",
HKDF-SHA-512, ChaCha20-Poly1305, Ed25519 M6 signature against airplay_pub637)
and POST /pair-verify M1 observation at dual ARM relocation bases.
"""
from pathlib import Path
import hashlib
import hmac
import re
import struct
import tempfile
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)
import build

ROOT = build.root
BASE = ROOT / ".build"
BEAR_DIR = BASE / "bear46"
BEAR_SRC = BEAR_DIR / "bearssl-0.6"

AIRPLAY_PUB_HEX = "202008b44d96910bba5989647da2f760592ec10e9a028cb5d17d7600f5d33d9c"

# --- Pure-Python reference crypto (independent of BearSSL / C) ---
def rfc5054_3072_N():
    text = (ROOT / "net633/pair649_n.h").read_text(encoding="ascii")
    bs = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", text))
    assert len(bs) == 384
    return int.from_bytes(bs, "big"), bs

def hkdf_sha512_32(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]

def _rotl32(v, n):
    return ((v << n) & 0xffffffff) | (v >> (32 - n))

def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl32(s[b] ^ s[c], 7)

def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = st[:]
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12); _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14); _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15); _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13); _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + st[i]) & 0xffffffff for i in range(16)))

def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, counter + off // 64, nonce)
        chunk = data[off:off + 64]
        out.extend(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)

def poly1305_mac(otk: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        blk = msg[off:off + 16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")

def aead_enc(key: bytes, nonce: bytes, pt: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, pt)
    pad = (-len(ct)) % 16
    mac_in = ct + b"\x00" * pad + struct.pack("<QQ", 0, len(ct))
    return ct + poly1305_mac(otk, mac_in)

def aead_dec(key: bytes, nonce: bytes, ct_tag: bytes) -> bytes:
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = chacha20_block(key, 0, nonce)[:32]
    pad = (-len(ct)) % 16
    mac_in = ct + b"\x00" * pad + struct.pack("<QQ", 0, len(ct))
    assert poly1305_mac(otk, mac_in) == tag, "Poly1305 tag mismatch!"
    return chacha20_xor(key, 1, nonce, ct)

# Ed25519 verification
_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P

def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * pow(2, (_ED_P - 1) // 4, _ED_P)) % _ED_P
    if x & 1:
        x = _ED_P - x
    return x

_ED_B = (_ed_xrecover(_ED_BY), _ED_BY)

def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + _ED_D * x1 * x2 * y1 * y2, _ED_P - 2, _ED_P) % _ED_P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - _ED_D * x1 * x2 * y1 * y2, _ED_P - 2, _ED_P) % _ED_P
    return (x3, y3)

def _ed_mul(P, e):
    R = (0, 1)
    while e > 0:
        if e & 1:
            R = _ed_add(R, P)
        P = _ed_add(P, P)
        e >>= 1
    return R

def ed_decode(b: bytes):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    x = _ed_xrecover(y)
    if (x & 1) != sign:
        x = _ED_P - x
    return (x, y)

def ed_verify(pub: bytes, msg: bytes, sig: bytes):
    assert len(sig) == 64 and len(pub) == 32
    R = ed_decode(sig[:32])
    A = ed_decode(pub)
    S = int.from_bytes(sig[32:], "little")
    assert S < _ED_L
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _ED_L
    lhs = _ed_mul(_ED_B, S)
    rhs = _ed_add(R, _ed_mul(A, h))
    assert lhs == rhs, "Ed25519 signature verification failed!"

# TLV8 helpers
def tlv_pack(items):
    out = bytearray()
    for tag, val in items:
        if not val:
            out.extend([tag, 0])
        else:
            for off in range(0, len(val), 255):
                ch = val[off:off + 255]
                out.extend([tag, len(ch)])
                out.extend(ch)
    return bytes(out)

def tlv_unpack(data: bytes):
    res = {}
    i = 0
    while i + 2 <= len(data):
        t, l = data[i], data[i + 1]
        i += 2
        res[t] = res.get(t, b"") + data[i:i + l]
        i += l
    assert i == len(data)
    return res

def rtsp_req(method, path, cseq, body=b""):
    hdr = (
        f"{method} {path} RTSP/1.0\r\n"
        f"CSeq: {cseq}\r\n"
        f"Content-Type: application/octet-stream\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"User-Agent: AirPlay/950.7.1\r\n\r\n"
    ).encode("ascii")
    return hdr + body

def parse_rtsp_resp(raw: bytes):
    idx = raw.index(b"\r\n\r\n")
    hdr = raw[:idx].decode("ascii")
    body = raw[idx + 4:]
    assert hdr.startswith("RTSP/1.0 200 OK\r\n"), hdr
    m = re.search(r"Content-Length:\s*(\d+)", hdr)
    assert m and int(m.group(1)) == len(body)
    return hdr, body


def compile_test_dll(net651: bool = False):
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="pair651_test_" if net651 else "pair649_test_"))
    flags = [
        "-ffunction-sections", "-fdata-sections",
        "-I", "net633",
        "-I", str(BEAR_SRC / "inc"),
        "-I", str(BEAR_SRC / "src"),
    ]
    if net651:
        flags.extend(["-DNET650", "-DNET651"])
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
    exports = ("pair649_init", "pair649_reset_conn", "pair649_feed", "pair649_stats")
    if net651:
        exports = exports + ("pair651_set_mfi", "pair651_clear_mfi")
    saved = build.work
    try:
        build.work = stage
        build.build(
            "PAIR651TEST" if net651 else "PAIR649TEST",
            folder=stage,
            src=str(entry_c),
            exports=exports,
            objects=objs,
            writable=True,
        )
    finally:
        build.work = saved
    return stage / ("PAIR651TEST.DLL" if net651 else "PAIR649TEST.DLL")


class ArmRunner:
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
        ret = 0
        if name == "memset":
            u.mem_write(a, bytes([b & 255]) * c); ret = a
        elif name == "memcpy" or name == "memmove":
            u.mem_write(a, bytes(u.mem_read(b, c))); ret = a
        elif name == "memcmp":
            x, y = bytes(u.mem_read(a, c)), bytes(u.mem_read(b, c))
            ret = 0 if x == y else (-1 if x < y else 1)
        elif name == "strlen":
            n = 0
            while u.mem_read(a + n, 1)[0] != 0:
                n += 1
            ret = n
        else:
            raise AssertionError(f"Unexpected import: {name}")
        u.reg_write(UC_ARM_REG_R0, ret & 0xffffffff)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    def call(self, fn, *args):
        u = self.u
        sp = self.work + 0x70000
        if len(args) > 4:
            for extra in reversed(args[4:]):
                sp -= 4
                u.mem_write(sp, struct.pack("<I", extra & 0xffffffff))
        for reg, val in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args[:4]):
            u.reg_write(reg, val & 0xffffffff)
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, self.end)
        u.emu_start(self.exports[fn], self.end)
        return u.reg_read(UC_ARM_REG_R0)

    def feed(self, data: bytes, now_ms: int) -> bytes:
        in_addr = self.work + 0x10000
        out_addr = self.work + 0x20000
        self.u.mem_write(in_addr, data)
        n = self.call("pair649_feed", in_addr, len(data), now_ms, out_addr, 4096)
        return bytes(self.u.mem_read(out_addr, n)) if n else b""

    def stats(self, net651: bool = False):
        p = self.call("pair649_stats")
        if net651:
            vals = struct.unpack("<20I", bytes(self.u.mem_read(p, 80)))
            keys = ("reqCount", "m1Flags", "m1Len", "m2Sent", "m3Seen", "m3Ok", "m4Sent",
                    "m5Seen", "m5DecOk", "m6Sent", "pvSeen", "pvM1Len", "lastErr", "stageMs",
                    "m1Method", "m4MfiSent", "m4Len", "m4MfiErr", "postM4Bytes", "postM4First")
        else:
            vals = struct.unpack("<14I", bytes(self.u.mem_read(p, 56)))
            keys = ("reqCount", "m1Flags", "m1Len", "m2Sent", "m3Seen", "m3Ok", "m4Sent",
                    "m5Seen", "m5DecOk", "m6Sent", "pvSeen", "pvM1Len", "lastErr", "stageMs")
        return dict(zip(keys, vals))


def run_handshake(dll_path: Path, base: int):
    N, N_bytes = rfc5054_3072_N()
    g = 5
    mac = bytes([0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    mac_expected = b"02:1a:2b:3c:4d:5e"

    r = ArmRunner(dll_path, base)
    r.u.mem_write(r.work + 0x4000, mac)
    r.call("pair649_init", r.work + 0x4000)

    # --- M1 (split across 2 TCP chunks to test reassembly) ---
    m1_body = tlv_pack([(0x00, b"\x00"), (0x06, b"\x01")])
    m1_req = rtsp_req("POST", "/pair-setup", 0, m1_body)
    assert r.feed(m1_req[:40], 840) == b""
    m2_raw = r.feed(m1_req[40:], 847)
    hdr2, body2 = parse_rtsp_resp(m2_raw)
    assert "CSeq: 0\r\n" in hdr2
    t2 = tlv_unpack(body2)
    assert t2[0x06] == b"\x02"
    salt = t2[0x02]
    B_min = t2[0x03]
    assert len(salt) == 16 and 380 <= len(B_min) <= 384
    B_int = int.from_bytes(B_min, "big")
    B_pad = B_int.to_bytes(384, "big")

    # --- Client computes M3 ---
    a_int = int.from_bytes(hashlib.sha256(b"iphone-ephemeral-a").digest(), "big")
    A_int = pow(g, a_int, N)
    A_pad = A_int.to_bytes(384, "big")
    A_min = A_pad.lstrip(b"\x00")

    k_int = int.from_bytes(hashlib.sha512(N_bytes + b"\x00" * 383 + b"\x05").digest(), "big") % N
    x_int = int.from_bytes(hashlib.sha512(salt + hashlib.sha512(b"Pair-Setup:3939").digest()).digest(), "big")
    u_int = int.from_bytes(hashlib.sha512(A_pad + B_pad).digest(), "big")
    S_int = pow((B_int - k_int * pow(g, x_int, N)) % N, a_int + u_int * x_int, N)
    S_min = S_int.to_bytes(384, "big").lstrip(b"\x00")
    K = hashlib.sha512(S_min).digest()

    hN = hashlib.sha512(N_bytes).digest()
    hg = hashlib.sha512(b"\x05").digest()
    hNx = bytes(x ^ y for x, y in zip(hN, hg))
    hI = hashlib.sha512(b"Pair-Setup").digest()
    M1 = hashlib.sha512(hNx + hI + salt + A_min + B_min + K).digest()
    M2_expected = hashlib.sha512(A_min + M1 + K).digest()

    m3_body = tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1)])
    m4_raw = r.feed(rtsp_req("POST", "/pair-setup", 1, m3_body), 1020)
    hdr4, body4 = parse_rtsp_resp(m4_raw)
    assert "CSeq: 1\r\n" in hdr4
    t4 = tlv_unpack(body4)
    assert t4[0x06] == b"\x04"
    assert t4[0x04] == M2_expected, "M2 server proof mismatch!"

    # --- Client builds M5 ---
    enc_key = hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    sub5 = tlv_pack([
        (0x01, b"IPHONE-TEST-ID"),
        (0x03, bytes(range(32))),
        (0x0a, bytes(range(64))),
    ])
    enc5 = aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5)
    m5_body = tlv_pack([(0x06, b"\x05"), (0x05, enc5)])
    m6_raw = r.feed(rtsp_req("POST", "/pair-setup", 2, m5_body), 1250)
    hdr6, body6 = parse_rtsp_resp(m6_raw)
    assert "CSeq: 2\r\n" in hdr6
    t6 = tlv_unpack(body6)
    assert t6[0x06] == b"\x06"
    sub6_raw = aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg06", t6[0x05])
    sub6 = tlv_unpack(sub6_raw)
    assert sub6[0x01] == mac_expected
    assert sub6[0x03] == bytes.fromhex(AIRPLAY_PUB_HEX)
    acc_x = hkdf_sha512_32(K, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info")
    acc_info = acc_x + sub6[0x01] + sub6[0x03]
    ed_verify(sub6[0x03], acc_info, sub6[0x0a])

    # --- Follow-up POST /pair-verify M1 observation ---
    pv_body = tlv_pack([(0x06, b"\x01"), (0x03, b"\x11" * 32)])
    assert r.feed(rtsp_req("POST", "/pair-verify", 3, pv_body), 1400) == b""

    st = r.stats()
    assert st == {
        "reqCount": 4, "m1Flags": 0, "m1Len": len(m1_body), "m2Sent": 1,
        "m3Seen": 1, "m3Ok": 1, "m4Sent": 1, "m5Seen": 1, "m5DecOk": 1,
        "m6Sent": 1, "pvSeen": 1, "pvM1Len": len(pv_body), "lastErr": 0, "stageMs": 1400,
    }, st
    print(f"base=0x{base:08x}: ALL M1-M6 + Ed25519 + pair-verify checks PASSED!")


def run_handshake_651(dll_path: Path, base: int, method: int):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

    N, N_bytes = rfc5054_3072_N()
    g = 5
    mac = bytes([0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
    mac_expected = b"02:1a:2b:3c:4d:5e"

    priv = ec.generate_private_key(ec.SECP256R1())
    priv_bytes = priv.private_numbers().private_value.to_bytes(32, "big")
    pub = priv.public_key()
    fake_cert = bytes((i * 37 + 13) & 0xff for i in range(558))

    r = ArmRunner(dll_path, base)
    r.u.mem_write(r.work + 0x4000, mac)
    r.call("pair649_init", r.work + 0x4000)
    r.u.mem_write(r.work + 0x5000, fake_cert)
    r.u.mem_write(r.work + 0x5800, priv_bytes)
    r.call("pair651_set_mfi", r.work + 0x5000, len(fake_cert), r.work + 0x5800)

    m1_body = tlv_pack([(0x00, bytes([method])), (0x06, b"\x01")])
    m2_raw = r.feed(rtsp_req("POST", "/pair-setup", 0, m1_body), 847)
    hdr2, body2 = parse_rtsp_resp(m2_raw)
    t2 = tlv_unpack(body2)
    assert t2[0x06] == b"\x02"
    salt = t2[0x02]
    B_min = t2[0x03]
    B_int = int.from_bytes(B_min, "big")
    B_pad = B_int.to_bytes(384, "big")

    a_int = int.from_bytes(hashlib.sha256(b"iphone-ephemeral-651").digest(), "big")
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

    m3_body = tlv_pack([(0x06, b"\x03"), (0x03, A_min), (0x04, M1)])
    m4_raw = r.feed(rtsp_req("POST", "/pair-setup", 1, m3_body), 1020)
    hdr4, body4 = parse_rtsp_resp(m4_raw)
    t4 = tlv_unpack(body4)
    assert t4[0x06] == b"\x04" and t4[0x04] == M2_expected
    enc_key = hkdf_sha512_32(K, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info")
    if method == 1:
        assert 0x05 in t4, "Expected EncryptedData (0x05) in M4 for Method=1"
        sub4_raw = aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg04", t4[0x05])
        sub4 = tlv_unpack(sub4_raw)
        assert sub4[0x09] == fake_cert, "MFi cert mismatch in M4"
        sig_raw = sub4[0x0a]
        assert len(sig_raw) == 64
        mfi_digest = hkdf_sha512_32(K, b"MFi-Pair-Setup-Salt", b"MFi-Pair-Setup-Info")
        r_sig = int.from_bytes(sig_raw[:32], "big")
        s_sig = int.from_bytes(sig_raw[32:], "big")
        pub.verify(encode_dss_signature(r_sig, s_sig), mfi_digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    else:
        assert 0x05 not in t4, "Unexpected EncryptedData (0x05) in M4 for Method=0"

    sub5 = tlv_pack([(0x01, b"IPHONE-TEST-ID"), (0x03, bytes(range(32))), (0x0a, bytes(range(64)))])
    enc5 = aead_enc(enc_key, b"\x00\x00\x00\x00PS-Msg05", sub5)
    m5_req = rtsp_req("POST", "/pair-setup", 2, tlv_pack([(0x06, b"\x05"), (0x05, enc5)]))
    m6_raw = r.feed(m5_req, 1250)
    _, body6 = parse_rtsp_resp(m6_raw)
    t6 = tlv_unpack(body6)
    sub6 = tlv_unpack(aead_dec(enc_key, b"\x00\x00\x00\x00PS-Msg06", t6[0x05]))
    assert sub6[0x01] == mac_expected and sub6[0x03] == bytes.fromhex(AIRPLAY_PUB_HEX)
    acc_x = hkdf_sha512_32(K, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info")
    ed_verify(sub6[0x03], acc_x + sub6[0x01] + sub6[0x03], sub6[0x0a])

    st = r.stats(net651=True)
    assert st["m1Method"] == method, st
    assert st["m4MfiSent"] == (1 if method == 1 else 0), st
    assert st["m4Len"] == len(m4_raw), st
    assert st["m4MfiErr"] == 0, st
    assert st["postM4Bytes"] == len(m5_req), st
    assert st["postM4First"] == ord("P"), st
    r.call("pair651_clear_mfi")
    print(f"651 base=0x{base:08x} method={method}: M4Len={st['m4Len']} M4Mfi={st['m4MfiSent']} ALL PASSED!")


if __name__ == "__main__":
    dll = compile_test_dll(net651=False)
    for base in (0x10000000, 0x32000000):
        run_handshake(dll, base)
    dll651 = compile_test_dll(net651=True)
    for base in (0x10000000, 0x32000000):
        for method in (0, 1):
            run_handshake_651(dll651, base, method)
    print("ALL pair649 + pair651 ARM crypto tests PASSED!")
