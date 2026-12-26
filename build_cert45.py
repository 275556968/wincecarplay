"""Pinned, freestanding BearSSL 0.6 build for CEProbe 4.5 (RSA-2048 keygen + X.509 + TLS 1.2)."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import tarfile
import urllib.request
from build import build, compile_arm, work

archive = Path(".tools/bearssl-0.6.tar.gz")
root = Path(".tools/bearssl-0.6")
out = work / "bear45"
flags = [
    "-O2",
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
    paths = []
    for pattern in """codec/*.c int/i31*.c int/i32_div32.c ec/ec_p256_m15.c
        hash/sha2small.c hash/ghash_ctmul.c hash/multihash.c hash/dig*.c mac/*.c
        rand/sysrng.c rand/hmac_drbg.c rsa/rsa_i31_p*.c rsa/rsa_i31_keygen*.c
        rsa/rsa_pkcs1_sig*.c rsa/rsa_ssl_decrypt.c
        ssl/prf.c ssl/prf_sha256.c ssl/ssl_engine.c ssl/ssl_client.c ssl/ssl_server.c
        ssl/ssl_hs_*.c ssl/ssl_*cert_single_rsa.c ssl/ssl_hashes.c ssl/ssl_rec_gcm.c
        ssl/ssl_engine_default_aesgcm.c symcipher/aes_ct.c symcipher/aes_ct_ctr.c
        symcipher/aes_ct_enc.c symcipher/aes_common.c x509/x509_minimal.c""".split():
        paths.extend(sorted((out / root.name / "src").glob(pattern)))

    def one(src):
        obj = out / (src.stem + ".o")
        compile_arm(src, obj, *flags, "-Wno-error")
        return obj

    with ThreadPoolExecutor(max_workers=6) as pool:
        objs = list(pool.map(one, paths))
    print("built", len(objs), "objects")
    return sorted(objs)


def build_cert45():
    from make_fixture45 import fixtures

    objs = prepare()
    fixtures(out / "fixture45.h")
    build("CERT45", *flags, objects=objs, src="probe/cert45.c")


if __name__ == "__main__":
    build_cert45()
