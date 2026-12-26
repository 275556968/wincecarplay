"""Pinned, freestanding BearSSL 0.6 build for CEProbe 4.6 (Lockdown Pair + TLS 1.2)."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import tarfile
import urllib.request
import sys
from build import build, compile_arm, embed, work

sys.path.append(str(Path(__file__).resolve().parent / "net632"))
from deps import src as lwip_src, units as lwip_units

archive = Path(".tools/bearssl-0.6.tar.gz")
root = Path(".tools/bearssl-0.6")
out = work / "bear46"
inc_flags = [
    "-ffunction-sections",
    "-fdata-sections",
    "-fno-strict-aliasing",
    "-DBR_USE_URANDOM=0",
    "-DBR_USE_UNIX_TIME=0",
    "-DBR_USE_WIN32_RAND=0",
    "-DBR_USE_WIN32_TIME=0",
    "-I" + str(out),
    "-I" + str(out / root.name / "inc"),
    "-I" + str(out / root.name / "src"),
]
base_flags = (
    "-DCFG13",
    "-DROUTE15",
    "-DTYPE18",
    "-DMODE19",
    "-DSWITCH20",
    "-DNTB21",
    "-DRX22",
    "-DWAIT23",
    "-DCOMBO28",
    "-DCONTROL39",
    "-DPAIR46",
)


def prepare():
    if not archive.exists():
        data = urllib.request.urlopen(
            "https://www.bearssl.org/bearssl-0.6.tar.gz", timeout=25
        ).read()
        archive.write_bytes(data)
    if (
        hashlib.sha256(archive.read_bytes()).hexdigest()
        != "6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14"
    ):
        raise ValueError("BearSSL source hash mismatch")
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as tf:
        assert all(n.split("/")[0] == "bearssl-0.6" for n in tf.getnames())
        tf.extractall(out, filter="data")
    (out / "string.h").write_text(
        """#include <stddef.h>
void *memcpy(void *,const void *,size_t);
void *memmove(void *,const void *,size_t);
void *memset(void *,int,size_t);
int memcmp(const void *,const void *,size_t);
size_t strlen(const char *);
""",
        encoding="ascii",
    )
    patterns = """codec/*.c int/i31*.c int/i32_div32.c
        ec/ec_p256_m15.c ec/ec_prime_i31.c ec/ec_secp256r1.c ec/ec_secp384r1.c ec/ec_secp521r1.c
        ec/ecdsa_i15_bits.c ec/ecdsa_i15_sign_raw.c ec/ec_pubkey.c int/i15*.c
        hash/sha1.c hash/sha2small.c hash/sha2big.c hash/ghash_ctmul.c hash/multihash.c hash/dig*.c
        mac/*.c rand/sysrng.c rand/hmac_drbg.c
        rsa/rsa_i31_p*.c rsa/rsa_i31_keygen*.c rsa/rsa_pkcs1_sig*.c rsa/rsa_ssl_decrypt.c
        ssl/prf.c ssl/prf_sha256.c ssl/prf_sha384.c ssl/ssl_engine.c ssl/ssl_client.c
        ssl/ssl_hs_client.c ssl/ssl_hs_common.c ssl/ssl_ccert_single_rsa.c ssl/ssl_hashes.c
        ssl/ssl_rec_gcm.c ssl/ssl_engine_default_aesgcm.c
        symcipher/aes_ct.c symcipher/aes_ct_ctr.c symcipher/aes_ct_enc.c symcipher/aes_common.c
        x509/x509_minimal.c"""
    paths = []
    for pattern in patterns.split():
        paths.extend(sorted((out / root.name / "src").glob(pattern)))

    def one(src):
        obj = out / (src.stem + ".o")
        opt = "-Oz" if src.parent.name in ("ssl", "x509") else "-O2"
        compile_arm(src, obj, opt, *inc_flags, "-Wno-error")
        return obj

    with ThreadPoolExecutor(max_workers=6) as pool:
        objs = list(pool.map(one, paths))
    print("built", len(objs), "objects")
    return sorted(objs)


def build_pair46():
    objs = prepare()
    build(
        "IPUSB46",
        *base_flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB46.DLL", "observer46")
    build(
        "IPRUN46",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN46.EXE", "helper46")
    build("IPPAIR", "-DLIVE12", *base_flags, src="probe/swap.c")


def build_kit47():
    objs = prepare()
    build(
        "IPUSB47",
        *base_flags, "-DKIT47",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB47.DLL", "observer47")
    build(
        "IPRUN47",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN47.EXE", "helper47")
    build("IPKIT", "-DLIVE12", *base_flags, "-DKIT47", src="probe/swap.c")


def build_ktls48():
    objs = prepare()
    build(
        "IPUSB48",
        *base_flags, "-DKIT47", "-DKTLS48",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB48.DLL", "observer48")
    build(
        "IPRUN48",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47", "-DKTLS48",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN48.EXE", "helper48")
    build("IPKTLS", "-DLIVE12", *base_flags, "-DKIT47", "-DKTLS48", src="probe/swap.c")


def build_isyn49():
    objs = prepare()
    build(
        "IPUSB49",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB49.DLL", "observer49")
    build(
        "IPRUN49",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN49.EXE", "helper49")
    build("IPISYN", "-DLIVE12", *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", src="probe/swap.c")


def build_csm50():
    objs = prepare()
    build(
        "IPUSB50",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB50.DLL", "observer50")
    build(
        "IPRUN50",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN50.EXE", "helper50")
    build("IPICSM", "-DLIVE12", *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", src="probe/swap.c")


def build_ident51():
    objs = prepare()
    build(
        "IPUSB51",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB51.DLL", "observer51")
    build(
        "IPRUN51",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN51.EXE", "helper51")
    build("IPIDEN", "-DLIVE12", *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", src="probe/swap.c")


def build_desc52():
    objs = prepare()
    build(
        "IPUSB52",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", "-DDESC52",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB52.DLL", "observer52")
    build(
        "IPRUN52",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", "-DDESC52",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN52.EXE", "helper52")
    build("IPDESC", "-DLIVE12", *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", "-DDESC52", src="probe/swap.c")


def build_init53():
    objs = prepare()
    build(
        "IPUSB53",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", "-DDESC52", "-DINIT53",
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB53.DLL", "observer53")
    build(
        "IPRUN53",
        "-DUSB_CHILD",
        "-DLIVE12",
        *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", "-DDESC52", "-DINIT53",
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN53.EXE", "helper53")
    build("IPINIT", "-DLIVE12", *base_flags, "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51", "-DDESC52", "-DINIT53", src="probe/swap.c")


def build_post54():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
    )
    build(
        "IPUSB54",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB54.DLL", "observer54")
    build(
        "IPRUN54",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN54.EXE", "helper54")
    build("IPPOST", "-DLIVE12", *flags, src="probe/swap.c")


def build_caps56():
    _build_lists(56, "IPCAP")


def build_power57():
    _build_lists(57, "IPBATT")


def build_v158():
    _build_lists(58, "IPVONE")


def _build_lists(version, launcher):
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DCAPS56",
        *(("-DPOWER57",) if version >= 57 else ()),
        *(("-DV158",) if version == 58 else ()),
    )
    build(
        f"IPUSB{version}",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / f"IPUSB{version}.DLL", f"observer{version}")
    build(
        f"IPRUN{version}",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / f"IPRUN{version}.EXE", f"helper{version}")
    build(launcher, "-DLIVE12", *flags, src="probe/swap.c")


def build_mfi55():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
    )
    build(
        "IPUSB55",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB55.DLL", "observer55")
    build(
        "IPRUN55",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN55.EXE", "helper55")
    build("IPMFI", "-DLIVE12", *flags, src="probe/swap.c")


def build_v1auth59():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
    )
    build(
        "IPUSB59",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB59.DLL", "observer59")
    build(
        "IPRUN59",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN59.EXE", "helper59")
    build("IPDAUTH", "-DLIVE12", *flags, src="probe/swap.c")


def build_next60():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
    )
    build(
        "IPUSB60",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB60.DLL", "observer60")
    build(
        "IPRUN60",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN60.EXE", "helper60")
    build("IPNEXT", "-DLIVE12", *flags, src="probe/swap.c")


def build_next61():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
    )
    build(
        "IPUSB61",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB61.DLL", "observer61")
    build(
        "IPRUN61",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN61.EXE", "helper61")
    build("IPNEXT61", "-DLIVE12", *flags, src="probe/swap.c")


def build_next62():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
    )
    build(
        "IPUSB62",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB62.DLL", "observer62")
    build(
        "IPRUN62",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN62.EXE", "helper62")
    build("IPAVAIL", "-DLIVE12", *flags, src="probe/swap.c")


def build_next63():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
    )
    build(
        "IPUSB63",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB63.DLL", "observer63")
    build(
        "IPRUN63",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN63.EXE", "helper63")
    build("IPTRACE", "-DLIVE12", *flags, src="probe/swap.c")


def build_next64():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
    )
    build(
        "IPUSB64",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB64.DLL", "observer64")
    build(
        "IPRUN64",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN64.EXE", "helper64")
    build("IPSTART", "-DLIVE12", *flags, src="probe/swap.c")


def build_next65():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
    )
    build(
        "IPUSB65",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB65.DLL", "observer65")
    build(
        "IPRUN65",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN65.EXE", "helper65")
    build("IPNET65", "-DLIVE12", *flags, src="probe/swap.c")


def build_next66():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
    )
    build(
        "IPUSB66",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB66.DLL", "observer66")
    build(
        "IPRUN66",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN66.EXE", "helper66")
    build("IPMDNS", "-DLIVE12", *flags, src="probe/swap.c")


def build_next67():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
    )
    build(
        "IPUSB67",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB67.DLL", "observer67")
    build(
        "IPRUN67",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN67.EXE", "helper67")
    build("IPBONJ", "-DLIVE12", *flags, src="probe/swap.c")


def build_next68():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
    )
    build(
        "IPUSB68",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB68.DLL", "observer68")
    build(
        "IPRUN68",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN68.EXE", "helper68")
    build("IPSERV", "-DLIVE12", *flags, src="probe/swap.c")


def build_next69():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
    )
    build(
        "IPUSB69",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB69.DLL", "observer69")
    build(
        "IPRUN69",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN69.EXE", "helper69")
    build("IPANNOUN", "-DLIVE12", *flags, src="probe/swap.c")


def build_next610():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
        "-DNEXT610",
    )
    build(
        "IPUSB610",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB610.DLL", "observer610")
    build(
        "IPRUN610",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN610.EXE", "helper610")
    build("IPPING", "-DLIVE12", *flags, src="probe/swap.c")


def build_next611():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
        "-DNEXT610",
        "-DNEXT611",
    )
    build(
        "IPUSB611",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB611.DLL", "observer611")
    build(
        "IPRUN611",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN611.EXE", "helper611")
    build("IPNAFIX", "-DLIVE12", *flags, src="probe/swap.c")


def build_next612():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
        "-DNEXT610",
        "-DNEXT611",
        "-DNEXT612",
    )
    build(
        "IPUSB612",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB612.DLL", "observer612")
    build(
        "IPRUN612",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN612.EXE", "helper612")
    build("IPRESEND", "-DLIVE12", *flags, src="probe/swap.c")


def build_next613():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
        "-DNEXT610",
        "-DNEXT611",
        "-DNEXT612",
        "-DNEXT613",
    )
    build(
        "IPUSB613",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB613.DLL", "observer613")
    build(
        "IPRUN613",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN613.EXE", "helper613")
    build("IPTIMER", "-DLIVE12", *flags, src="probe/swap.c")


def build_next614():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
        "-DNEXT610",
        "-DNEXT611",
        "-DNEXT612",
        "-DNEXT613",
        "-DNEXT614",
    )
    build(
        "IPUSB614",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB614.DLL", "observer614")
    build(
        "IPRUN614",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN614.EXE", "helper614")
    build("IPRTSP", "-DLIVE12", *flags, src="probe/swap.c")


def build_next615():
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47",
        "-DKTLS48",
        "-DISYN49",
        "-DCSM50",
        "-DIDENT51",
        "-DDESC52",
        "-DINIT53",
        "-DPOST54",
        "-DMFI55",
        "-DV1AUTH59",
        "-DNEXT60",
        "-DNEXT61",
        "-DNEXT62",
        "-DNEXT63",
        "-DNEXT64",
        "-DNEXT65",
        "-DNEXT66",
        "-DNEXT67",
        "-DNEXT68",
        "-DNEXT69",
        "-DNEXT610",
        "-DNEXT611",
        "-DNEXT612",
        "-DNEXT613",
        "-DNEXT614",
        "-DNEXT615",
    )
    build(
        "IPUSB615",
        *flags,
        *inc_flags,
        folder=work,
        src="driver/iphone/live.c",
        exports=("USBDeviceAttach",),
        objects=objs,
    )
    embed(work / "IPUSB615.DLL", "observer615")
    build(
        "IPRUN615",
        "-DUSB_CHILD",
        "-DLIVE12",
        *flags,
        *inc_flags,
        folder=work,
        src="probe/swap.c",
        objects=objs,
    )
    embed(work / "IPRUN615.EXE", "helper615")
    build("IPNCM3", "-DLIVE12", *flags, src="probe/swap.c")


def _build_ncm_ab(version, launcher):
    objs = prepare()
    flags = (
        *base_flags,
        "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51",
        "-DDESC52", "-DINIT53", "-DPOST54", "-DMFI55", "-DV1AUTH59",
        "-DNEXT60", "-DNEXT61", "-DNEXT62", "-DNEXT63", "-DNEXT64",
        "-DNEXT65", "-DNEXT66", "-DNEXT67", "-DNEXT68", "-DNEXT69",
        "-DNEXT610", "-DNEXT611", "-DNEXT612", "-DNEXT613", "-DNEXT614",
        "-DNEXT615", "-DNEXT616",
    )
    if version >= 617:
        flags += ("-DNEXT617",)
    if version >= 618:
        flags += ("-DNEXT618",)
    if version >= 619:
        flags += ("-DNEXT619",)
    if version >= 620:
        flags += ("-DNEXT620",)
    if version >= 621:
        flags += ("-DNEXT621",)
    if version == 624:
        flags += ("-DNEXT624",)
    if version == 625:
        flags += ("-DNEXT625",)
    if version == 626:
        flags += ("-DNEXT626",)
    if version == 627:
        flags += ("-DNEXT627", "-DNEXT626")
    if version == 628:
        flags += ("-DNEXT628", "-DNEXT627", "-DNEXT626")
    if version == 629:
        flags += ("-DNEXT629", "-DNEXT628", "-DNEXT627", "-DNEXT626")
    if version >= 623:
        flags += ("-DNEXT623",)
    if version >= 622:
        flags += ("-DNEXT622", "-DMDNS622")
    driver, helper = f"IPUSB{version}", f"IPRUN{version}"
    build(driver, *flags, *inc_flags, folder=work, src="driver/iphone/live.c",
          exports=("USBDeviceAttach",), objects=objs)
    embed(work / f"{driver}.DLL", f"observer{version}")
    build(helper, "-DUSB_CHILD", "-DLIVE12", *flags, *inc_flags, folder=work,
          src="probe/swap.c", objects=objs)
    embed(work / f"{helper}.EXE", f"helper{version}")
    build(launcher, "-DLIVE12", *flags, src="probe/swap.c")


def build_next616():
    _build_ncm_ab(616, "IPNCM16")


def build_next617():
    _build_ncm_ab(617, "IPNCM17")


def build_next618():
    _build_ncm_ab(618, "IPNCM18")


def build_next619():
    _build_ncm_ab(619, "IPNCM19")


def build_next620():
    _build_ncm_ab(620, "IPNCM20")


def build_next621():
    _build_ncm_ab(621, "IPNCM21")


def build_next622():
    _build_ncm_ab(622, "IPNCM22")


def build_next623():
    _build_ncm_ab(623, "IPNCM23")


def build_next624():
    _build_ncm_ab(624, "IPNCM24")


def build_next625():
    _build_ncm_ab(625, "IPNCM25")


def build_next626():
    _build_ncm_ab(626, "IPNCM26")


def build_next627():
    _build_ncm_ab(627, "IPNCM27")


def build_next628():
    _build_ncm_ab(628, "IPNCM28")


def build_next629():
    _build_ncm_ab(629, "IPNCM29")


def flags637():
    return (
        *base_flags,
        "-DKIT47", "-DKTLS48", "-DISYN49", "-DCSM50", "-DIDENT51",
        "-DDESC52", "-DINIT53", "-DPOST54", "-DMFI55", "-DV1AUTH59",
        "-DNEXT60", "-DNEXT61", "-DNEXT62", "-DNEXT63", "-DNEXT64",
        "-DNEXT65", "-DNEXT66", "-DNEXT67", "-DNEXT68", "-DNEXT69",
        "-DNEXT610", "-DNEXT611", "-DNEXT612", "-DNEXT613", "-DNEXT614",
        "-DNEXT615", "-DNEXT616", "-DNEXT617", "-DNEXT618", "-DNEXT619",
        "-DNEXT620", "-DNEXT621", "-DNEXT622", "-DNEXT623", "-DNEXT624",
        "-DNEXT625", "-DNEXT626", "-DNEXT627", "-DNEXT628", "-DNEXT629",
        "-DNEXT637",
    )


def build_next637():
    objs = prepare()
    lwflags = [
        "-ffunction-sections", "-fdata-sections",
        "-I", "net633", "-I", "net632", "-I", str(lwip_src / "include"),
    ]
    lwobjs = []
    for unit in [lwip_src / "netif/ethernet.c", *[lwip_src / "core" / (x + ".c") for x in lwip_units]]:
        obj = work / ("lw637_" + unit.stem + ".o")
        compile_arm(unit, obj, *lwflags)
        lwobjs.append(obj)
    port = work / "lw637_port.o"
    compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    lwobjs.append(port)
    flags = flags637()
    build("IPUSB637", *flags, *inc_flags, folder=work, src="driver/iphone/live.c",
          exports=("USBDeviceAttach",), objects=objs + lwobjs, writable=True)
    embed(work / "IPUSB637.DLL", "observer637")
    build("IPRUN637", "-DUSB_CHILD", "-DLIVE12", *flags, *inc_flags, folder=work,
          src="probe/swap.c", objects=objs)
    embed(work / "IPRUN637.EXE", "helper637")
    build("IPNCM37", "-DLIVE12", *flags, src="probe/swap.c")


if __name__ == "__main__":
    build_pair46()
