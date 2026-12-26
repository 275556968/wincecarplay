"""Offline ARM + Python cryptography + pyOpenSSL verification for CEProbe 4.5."""
import hashlib
from pathlib import Path
import struct
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtensionOID, NameOID
from driver.iphone.tls_memory import SSL, crypto
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

EXE = Path(__file__).resolve().parent / "release/CEProbe/CERT45.EXE"
CORE = [
    "FlushFileBuffers",
    "CryptAcquireContextW",
    "CryptReleaseContext",
    "CryptGenRandom",
    "LoadLibraryW",
    "FreeLibrary",
]
CRYPT32 = ["CertCreateCertificateContext", "CertFreeCertificateContext"]
IMPORTS = set(
    "CloseHandle CreateFileW GetLastError GetModuleFileNameW GetModuleHandleW "
    "GetProcAddressW GetTickCount MessageBoxW ReadFile WriteFile".split()
)
REGS = [
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_CPSR,
]


def run(case, base, exe=EXE, snapshot=None):
    pe = pefile.PE(str(exe))
    assert pe.FILE_HEADER.Machine == 0x1C0 and pe.OPTIONAL_HEADER.Subsystem == 9
    if base != pe.OPTIONAL_HEADER.ImageBase:
        pe.relocate_image(base)
    img_size = pe.OPTIONAL_HEADER.SizeOfImage
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(base, img_size)
    u.mem_write(base, pe.get_memory_mapped_image())
    u.mem_map(0x200000, 0x20000)
    u.mem_map(0x300000, 0x1000)
    end = 0x300FF0
    u.reg_write(UC_ARM_REG_SP, 0x20FFF0)
    u.reg_write(UC_ARM_REG_LR, end)
    calls = {}

    def num(ptr, value):
        u.mem_write(ptr, struct.pack("<I", value))

    def read(ptr):
        raw = bytearray()
        for i in range(512):
            b = u.mem_read(ptr + i * 2, 2)
            if b == b"\0\0":
                return raw.decode("utf-16le")
            raw += b
        raise AssertionError("unterminated")

    def stub(name):
        addr = 0x300000 + 4 * len(calls)
        num(addr, 0xE12FFF1E)
        calls[addr] = name
        return addr

    assert len(pe.DIRECTORY_ENTRY_IMPORT) == 1
    dll = pe.DIRECTORY_ENTRY_IMPORT[0]
    assert dll.dll.lower() == b"coredll.dll" and {
        s.name.decode() for s in dll.imports
    } == IMPORTS
    for item in dll.imports:
        num(item.address, stub(item.name.decode()))
    extra = {s: stub(s) for s in CORE}
    c32 = {s: stub(s) for s in CRYPT32}

    directory = "\\USB Disk\\CEProbe\\"
    boxes = []
    attempts = []
    held = set()
    certs = []
    data = b""
    error = 0
    tick = snapshot["tick"] if snapshot else 0
    captured = None
    in_tls = bool(snapshot)

    def alloc(token):
        assert token not in held
        held.add(token)
        return token

    def api(name, a, b, c, d, e, f, g, h, i, j, k, l):
        nonlocal data, error, tick, captured, in_tls
        if name == "GetModuleFileNameW":
            text = (directory if case != "wrongdir" else "\\Windows\\") + exe.name
            u.mem_write(b, (text + "\0").encode("utf-16le"))
            return len(text)
        if name == "MessageBoxW":
            assert "4.5" in read(c)
            boxes.append(read(b))
            if d == 0x40104:
                assert "不接手机" in boxes[-1] and "数十秒" in boxes[-1]
                return 7 if case == "decline" else 6
            assert d == 0x40000
            return 1
        if name == "GetLastError":
            return error
        if name == "GetTickCount":
            tick += 31000 if (case == "timeout" and in_tls) else 5
            return tick
        if name == "GetModuleHandleW":
            assert read(a) == "coredll.dll"
            return 10
        if name == "GetProcAddressW":
            symbol = read(b)
            if a == 10:
                assert symbol in CORE
                if case == "normal" and symbol == "LoadLibraryW" and captured is None:
                    captured = {
                        "base_mem": bytes(u.mem_read(base, img_size)),
                        "stack_mem": bytes(u.mem_read(0x200000, 0x20000)),
                        "regs": [u.reg_read(r) for r in REGS],
                        "tick": tick,
                        "snap_call": "GetProcAddressW",
                        "snap_args": (a, b, c, d, e, f, g, h, i, j, k, l),
                        "boxes": list(boxes),
                    }
                if case == "missing_" + symbol:
                    return 0
                return extra[symbol]
            assert a == 20 and symbol in CRYPT32
            if case == "c32_api" and symbol == "CertCreateCertificateContext":
                return 0
            return c32[symbol]
        if name == "LoadLibraryW":
            assert read(a) == "\\Windows\\crypt32.dll"
            if case == "c32_load":
                error = 126
                return 0
            return alloc(20)
        if name == "FreeLibrary":
            assert a == 20 and a in held
            held.remove(a)
            in_tls = True
            return int(case != "c32_unload")
        if name == "CertCreateCertificateContext":
            assert a == 1 and 500 <= c <= 1280 and 20 in held
            der = bytes(u.mem_read(b, c))
            certs.append(der)
            if case == "c32_parse" and len(certs) == 2:
                error = 0x80092002
                return 0
            return alloc(100 + len(certs))
        if name == "CertFreeCertificateContext":
            assert a in held
            held.remove(a)
            return int(case != "c32_free")
        if name == "CryptAcquireContextW":
            assert b == c == 0 and d == 24 and e == 0xF0000000
            if case == "acquire":
                error = 5
                return 0
            num(a, alloc(17))
            return 1
        if name == "CryptGenRandom":
            assert a == 17 and a in held and b == 64
            if case == "rng":
                error = 13
                return 0
            if case == "stuck":
                u.mem_write(c, bytes(64))
            else:
                seed = hashlib.shake_256(f"CERT45-{hex(base)}-{case}".encode()).digest(64)
                u.mem_write(c, seed)
            return 1
        if name == "CryptReleaseContext":
            held.remove(a)
            return int(case != "cleanup")
        if name == "CreateFileW":
            assert d == g == 0 and f == 128
            if b == 0x40000000:
                assert not held and (c, e) == (0, 1)
                attempts.append(read(a))
                assert attempts[-1] == directory + f"CT{len(attempts):02}.TXT"
                if case == "denied":
                    error = 5
                    return 0xFFFFFFFF
                if case == "full" or case == "existing" and len(attempts) < 12:
                    error = 80 if len(attempts) % 2 else 183
                    return 0xFFFFFFFF
                return alloc(31)
            assert (b, c, e) == (0x80000000, 1, 3) and read(a) == attempts[-1]
            return alloc(32)
        if name == "WriteFile":
            assert a == 31 and a in held and not data
            data = bytes(u.mem_read(b, c))
            num(d, c - int(case == "short"))
            return 1
        if name == "FlushFileBuffers":
            assert a == 31 and a in held
            return int(case != "flush")
        if name == "CloseHandle":
            held.remove(a)
            return int(case != "close")
        if name == "ReadFile":
            assert a == 32 and a in held and c >= len(data)
            u.mem_write(b, data if case != "corrupt" else bytes(len(data)))
            num(d, len(data))
            return 1
        raise AssertionError(name)

    def hook(cpu, addr, size, user):
        args = [cpu.reg_read(UC_ARM_REG_R0 + j) for j in range(4)]
        args.extend(struct.unpack("<8I", cpu.mem_read(cpu.reg_read(UC_ARM_REG_SP), 32)))
        cpu.reg_write(UC_ARM_REG_R0, api(calls[addr], *args))

    u.hook_add(UC_HOOK_CODE, hook, begin=0x300000, end=max(calls))
    if snapshot:
        boxes.extend(snapshot["boxes"])
        u.mem_write(base, snapshot["base_mem"])
        u.mem_write(0x200000, snapshot["stack_mem"])
        for r, v in zip(REGS, snapshot["regs"]):
            u.reg_write(r, v)
        ret = api(snapshot["snap_call"], *snapshot["snap_args"])
        u.reg_write(UC_ARM_REG_R0, ret)
        lr = snapshot["regs"][REGS.index(UC_ARM_REG_LR)]
        u.reg_write(UC_ARM_REG_PC, lr)
        u.emu_start(lr, end, timeout=30000000)
    else:
        u.emu_start(
            base + pe.OPTIONAL_HEADER.AddressOfEntryPoint, end, timeout=120000000
        )

    assert u.reg_read(UC_ARM_REG_PC) == end and not held, (
        case,
        hex(u.reg_read(UC_ARM_REG_PC)),
        held,
    )
    if case in ("wrongdir", "decline", "missing_FlushFileBuffers"):
        assert not attempts and not data
        return None, certs, captured
    if case in ("full", "denied", "short", "flush", "close", "corrupt"):
        assert "失败" in boxes[-1] and "已保存" not in boxes[-1]
        if case == "full":
            assert len(attempts) == 99
        return None, certs, captured
    assert (
        len(boxes) == 2
        and "已保存并核对" in boxes[-1]
        and attempts[-1][-8:] in boxes[-1]
    )
    report = data.decode("utf-16")
    assert ("自检通过" in boxes[-1]) == (case in ("normal", "existing"))
    return report, certs, captured


def verify_certs_with_python_and_openssl(certs, dev_priv):
    assert len(certs) == 3
    root_c, host_c, dev_c = [x509.load_der_x509_certificate(d) for d in certs]
    for cert, serial, cn in [
        (root_c, 1, "CEProbe Offline Root"),
        (host_c, 2, "CEProbe Host"),
        (dev_c, 3, "CEProbe Device"),
    ]:
        assert cert.version == x509.Version.v3
        assert cert.serial_number == serial
        assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == cn
        assert (
            cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            == "CEProbe Offline Root"
        )
        assert cert.public_key().key_size == 2048

    bc_root = root_c.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
    assert bc_root.critical and bc_root.value.ca is True
    ku_root = root_c.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
    assert ku_root.critical and ku_root.value.key_cert_sign and ku_root.value.crl_sign
    root_pub = root_c.public_key()
    root_pub.verify(root_c.signature, root_c.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())

    for leaf, san_dns in [(host_c, "host.invalid"), (dev_c, "device.invalid")]:
        bc = leaf.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
        assert bc.critical and bc.value.ca is False
        ku = leaf.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE)
        assert ku.critical and ku.value.digital_signature and ku.value.key_encipherment
        san = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        assert not san.critical and san.value.get_values_for_type(x509.DNSName) == [san_dns]
        root_pub.verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())

    assert host_c.public_key().public_numbers() != root_pub.public_numbers()
    assert dev_c.public_key().public_numbers() == dev_priv.public_key().public_numbers()

    # Cross-check with OpenSSL X509Store and live in-memory TLS 1.2 handshake.
    ox_root = crypto.X509.from_cryptography(root_c)
    ox_host = crypto.X509.from_cryptography(host_c)
    ox_dev = crypto.X509.from_cryptography(dev_c)
    store = crypto.X509Store()
    store.add_cert(ox_root)
    crypto.X509StoreContext(store, ox_host).verify_certificate()
    crypto.X509StoreContext(store, ox_dev).verify_certificate()

    tampered = bytearray(certs[2])
    tampered[-1] ^= 1
    bad_dev = crypto.load_certificate(crypto.FILETYPE_ASN1, bytes(tampered))
    try:
        crypto.X509StoreContext(store, bad_dev).verify_certificate()
        raise AssertionError("OpenSSL accepted tampered Device certificate")
    except crypto.X509StoreContextError:
        pass

    ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_2_VERSION)
    ctx.use_certificate(dev_c)
    ctx.use_privatekey(dev_priv)
    ctx.check_privatekey()
    srv = SSL.Connection(ctx, None)
    srv.set_accept_state()

    # Feed a minimal OpenSSL ClientHello and verify ServerHello + Certificate chain leaves OpenSSL happy.
    cctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    cctx.set_min_proto_version(SSL.TLS1_2_VERSION)
    cctx.set_max_proto_version(SSL.TLS1_2_VERSION)
    cctx.get_cert_store().add_cert(ox_root)
    cctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, lambda c, x, e, d, ok: ok)
    cli = SSL.Connection(cctx, None)
    cli.set_tlsext_host_name(b"device.invalid")
    cli.set_connect_state()

    def drive():
        for _ in range(16):
            for a, b in ((cli, srv), (srv, cli)):
                try:
                    a.do_handshake()
                except SSL.WantReadError:
                    pass
                while True:
                    try:
                        chunk = a.bio_read(4096)
                    except SSL.WantReadError:
                        break
                    b.bio_write(chunk)
        cli.do_handshake()
        srv.do_handshake()

    drive()
    assert cli.get_peer_certificate(as_cryptography=True) == dev_c
    return root_pub.public_numbers().n


if __name__ == "__main__":
    from build_cert45 import build_cert45, flags, out, prepare
    from build import build
    from driver.iphone.cert_check import assess
    from make_fixture45 import fixtures

    build_cert45()
    dev_priv, _ = fixtures(out / "fixture45.h")

    pre_cases = [
        "wrongdir",
        "decline",
        *(
            "missing_" + s
            for s in (
                "FlushFileBuffers",
                "CryptAcquireContextW",
                "CryptReleaseContext",
                "CryptGenRandom",
            )
        ),
        "acquire",
        "rng",
        "stuck",
        "cleanup",
    ]
    post_cases = [
        "existing",
        "missing_LoadLibraryW",
        "missing_FreeLibrary",
        "c32_load",
        "c32_api",
        "c32_parse",
        "c32_free",
        "c32_unload",
        "denied",
        "full",
        "short",
        "flush",
        "close",
        "corrupt",
        "timeout",
    ]

    moduli = {}
    for base in (0x10000, 0x50000):
        report, certs, snap = run("normal", base)
        assert assess(report) == "LOCAL_CERT45_ONLY", report
        assert "BEGIN RSA PRIVATE KEY" not in report
        moduli[base] = verify_certs_with_python_and_openssl(certs, dev_priv)

        # Synthetic validator edge checks.
        assert assess(report + report) == "INCOMPLETE"
        assert assess("CEProbe 4.3 / offline BearSSL TLS 1.2\r\n" + report.split("\r\n", 1)[1]) == "WRONG_VERSION"
        assert assess(report.replace("closed=1", "closed=0")) == "INCONSISTENT"
        assert assess(report.replace("s2c=4092", "s2c=1")) == "INCONSISTENT"
        assert assess(report.replace("devBits=2048", "devBits=1024")) == "INCONSISTENT"
        assert assess(report.replace("c32Parsed=3", "c32Parsed=2")) == "INCONSISTENT"
        assert assess(report.replace("cleanup=0", "cleanup=1")) == "CLEANUP"

        for case in pre_cases:
            rep, _, _ = run(case, base)
            if case == "cleanup":
                assert assess(rep) == "CLEANUP"
            elif rep:
                assert assess(rep) == "RANDOM"

        for case in post_cases:
            rep, _, _ = run(case, base, snapshot=snap)
            if case == "existing":
                assert assess(rep) == "LOCAL_CERT45_ONLY", rep
            elif case in ("c32_free", "c32_unload"):
                assert assess(rep) == "CLEANUP", (case, rep)
            elif case in (
                "missing_LoadLibraryW",
                "missing_FreeLibrary",
                "c32_load",
                "c32_api",
                "c32_parse",
            ):
                assert assess(rep) == "CRYPT32", (case, rep)
            elif case == "timeout":
                assert assess(rep) == "TLS_VERIFY", rep
            else:
                assert rep is None

        print("PASS CERT45", hex(base), 1 + len(pre_cases) + len(post_cases), "cases")

    assert moduli[0x10000] != moduli[0x50000], "dynamic keygen must depend on seed"

    objects = prepare()
    for flag, stage in [
        ("BAD_DEVPUB", "CERTS"),
        ("WRONG_SAN", "TLS_VERIFY"),
        ("TAMPER_CERT", "TLS_VERIFY"),
    ]:
        build(
            flag + "45",
            *flags,
            "-DCERT45_" + flag,
            "-Wno-unused-const-variable",
            src="probe/cert45.c",
            folder=out,
            objects=objects,
        )
        rep, _, _ = run(flag, 0x50000, out / (flag + "45.EXE"))
        assert assess(rep) == stage, (flag, rep)
        print("PASS NEGATIVE", flag, stage)

    print("ALL CERT45 OFFLINE VERIFICATION CHECKS PASSED.")
