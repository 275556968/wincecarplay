"""Offline ARM Unicorn verification of 6.71 automatic DER PKCS#7 SignedData wrapper."""
import datetime
from pathlib import Path
import struct
import subprocess
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR

import build

ROOT = Path(__file__).resolve().parent


def make_test_x509():
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "CEProbe671-Test-MFi"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OfflineTest"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    p7b = pkcs7.serialize_certificates([cert], serialization.Encoding.DER)
    return cert, der, p7b


def load_elf_and_syms(elf_path):
    data = Path(elf_path).read_bytes()
    e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 42)
    segs = []
    for i in range(e_phnum):
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            "<IIIIIIII", data, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            segs.append((p_vaddr, p_memsz, data[p_offset:p_offset + p_filesz]))
    shdrs = [
        struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    syms = {}
    for sh in shdrs:
        if sh[1] == 2:  # SHT_SYMTAB
            strtab = shdrs[sh[6]]
            str_off = strtab[4]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", data, off)
                if st_name:
                    end = data.index(b"\x00", str_off + st_name)
                    name = data[str_off + st_name:end].decode("ascii", errors="ignore")
                    syms[name] = st_value
    return segs, syms


def main():
    cert, bare_der, orig_p7b = make_test_x509()
    print(f"Synthetic bare DER X.509: {len(bare_der)} B, cryptography PKCS#7: {len(orig_p7b)} B")

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        harness = td_path / "arm_wrap.c"
        harness.write_text(r'''
#include <stdint.h>
typedef uint8_t B;
typedef uint32_t U;
typedef uint16_t C;
void *memcpy(void *d, const void *s, unsigned n) {
    B *dp = (B*)d; const B *sp = (const B*)s;
    while (n--) *dp++ = *sp++;
    return d;
}
void *memset(void *d, int v, unsigned n) {
    B *dp = (B*)d;
    while (n--) *dp++ = (B)v;
    return d;
}
typedef struct { int curve; B *x; U xlen; } br_ec_private_key;
typedef struct { int curve; B *q; U qlen; } br_ec_public_key;
typedef struct { int dummy; } br_ec_impl;
const br_ec_impl br_ec_p256_m15 = {0};
const int br_sha256_vtable = 0;
#define BR_EC_secp256r1 23
static U br_ec_compute_pub(const br_ec_impl *impl, br_ec_public_key *pk, void *kbuf, const br_ec_private_key *sk) { (void)impl;(void)pk;(void)kbuf;(void)sk; return 0; }
static U br_ecdsa_i15_sign_raw(const br_ec_impl *impl, const void *hf, const void *hash, const br_ec_private_key *sk, void *sig) { (void)impl;(void)hf;(void)hash;(void)sk;(void)sig; return 0; }
static U CreateFileW(const C *p, U a, U s, void *sa, U d, U f, void *t) { (void)p;(void)a;(void)s;(void)sa;(void)d;(void)f;(void)t; return 0xffffffffu; }
static int ReadFile(U h, void *b, U n, U *r, void *o) { (void)h;(void)b;(void)n;(void)r;(void)o; return 0; }
static int CloseHandle(U h) { (void)h; return 1; }
static void wipe46(void *p, U n) { memset(p, 0, n); }
#define MFI55_LOAD
#define NEXT670
#define NEXT671
#include "driver/iphone/mfi55.h"

int test_is_pkcs7(const B *buf, U n) { return mfi_is_pkcs7_55(buf, n); }
int test_wrap_pkcs7(const B *cert, U certLen, B *out, U *outLen) {
    return mfi_wrap_pkcs7_55(cert, certLen, out, 4096, outLen);
}
int test_parse_cert(const B *file, U n, B *out, U *outLen) {
    B pub[65];
    return mfi_parse_cert_file55(file, n, out, 4096, outLen, pub);
}
''', encoding="utf-8")

        obj = td_path / "arm_wrap.o"
        elf = td_path / "arm_wrap.elf"
        build.compile_arm(harness, obj, "-I", str(ROOT), "-Wno-unused-function")
        subprocess.run([
            str(build.zig), "ld.lld", "-Ttext=0x00100000", "--entry=test_wrap_pkcs7",
            str(obj), "-o", str(elf)
        ], check=True)

        segs, syms = load_elf_and_syms(elf)
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x00010000, 0x00300000)
        for vaddr, memsz, blob in segs:
            mu.mem_write(vaddr, blob)
        STACK_TOP = 0x002F0000
        SCRATCH = 0x00200000
        RET_ADDR = 0x001FFFF0

        def call(fn_name, r0=0, r1=0, r2=0, r3=0):
            mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
            mu.reg_write(UC_ARM_REG_LR, RET_ADDR)
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.emu_start(syms[fn_name], RET_ADDR)
            return mu.reg_read(UC_ARM_REG_R0)

        bare_addr = SCRATCH
        orig_addr = SCRATCH + 0x2000
        wrap_addr = SCRATCH + 0x4000
        outlen_addr = SCRATCH + 0x6000
        parsed_addr = SCRATCH + 0x8000
        parsedlen_addr = SCRATCH + 0xA000

        mu.mem_write(bare_addr, bare_der)
        mu.mem_write(orig_addr, orig_p7b)

        assert call("test_is_pkcs7", bare_addr, len(bare_der)) == 0, "bare DER misclassified as PKCS#7"
        assert call("test_is_pkcs7", orig_addr, len(orig_p7b)) == 1, "cryptography PKCS#7 not recognized"

        ok = call("test_wrap_pkcs7", bare_addr, len(bare_der), wrap_addr, outlen_addr)
        assert ok == 1, "mfi_wrap_pkcs7_55 failed"
        wrap_len = struct.unpack("<I", mu.mem_read(outlen_addr, 4))[0]
        wrapped_bytes = bytes(mu.mem_read(wrap_addr, wrap_len))
        print(f"ARM_WRAP_OK: {len(bare_der)} B bare -> {wrap_len} B PKCS#7")

        assert call("test_is_pkcs7", wrap_addr, wrap_len) == 1, "wrapped output not recognized as PKCS#7"
        ok2 = call("test_parse_cert", wrap_addr, wrap_len, parsed_addr, parsedlen_addr)
        assert ok2 == 1, "mfi_parse_cert_file55 rejected wrapped PKCS#7"
        parsed_len = struct.unpack("<I", mu.mem_read(parsedlen_addr, 4))[0]
        parsed_bytes = bytes(mu.mem_read(parsed_addr, parsed_len))
        assert parsed_bytes == bare_der, "mfi_parse_cert_file55 roundtrip mismatch"

        # Verify wrapped bytes with Python cryptography (OpenSSL PKCS#7 parser!)
        certs = pkcs7.load_der_pkcs7_certificates(wrapped_bytes)
        assert len(certs) == 1, f"Expected 1 cert, got {len(certs)}"
        assert certs[0].public_bytes(serialization.Encoding.DER) == bare_der, "OpenSSL extracted cert mismatch!"
        print(f"OPENSSL_CRYPTOGRAPHY_PKCS7_PASS: 1 cert extracted identically, exact match with bare DER!")


if __name__ == "__main__":
    main()
