"""Build only the isolated WinCE public-vector verifier. No device driver or network."""
import hashlib
import tarfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from build import build, compile_arm, out, work

LAB = work / "lab59"
ARCHIVE = Path(".tools/bearssl-0.6.tar.gz")
PIN = "6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14"
SOURCE = LAB / "bearssl-0.6"


def compile_verify():
    if hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != PIN:
        raise ValueError("Local BearSSL archive mismatch")
    LAB.mkdir(parents=True, exist_ok=True)
    with tarfile.open(ARCHIVE) as tf:
        tf.extractall(LAB, filter="data")
    (LAB / "string.h").write_text(
        "#include <stddef.h>\n"
        "void *memcpy(void *,const void *,size_t);\n"
        "void *memmove(void *,const void *,size_t);\n"
        "void *memset(void *,int,size_t);\n"
        "int memcmp(const void *,const void *,size_t);\n"
        "size_t strlen(const char *);\n", encoding="ascii")
    flags = ("-ffunction-sections", "-fdata-sections", "-fno-strict-aliasing",
             "-I" + str(LAB), "-I" + str(SOURCE / "inc"), "-I" + str(SOURCE / "src"))
    patterns = ("codec/*.c", "int/i15*.c", "int/i32_div32.c", "ec/ec_p256_m15.c",
                "ec/ec_secp*.c", "ec/ecdsa_i15_bits.c", "ec/ecdsa_i15_vrfy_raw.c",
                "hash/sha2small.c")
    sources = sorted(p for pattern in patterns for p in (SOURCE / "src").glob(pattern))

    def one(src):
        obj = LAB / (src.stem + ".o")
        compile_arm(src, obj, "-O2", *flags, "-Wno-error")
        return obj

    with ThreadPoolExecutor(max_workers=5) as pool:
        objects = list(pool.map(one, sources))
    return flags, objects


def build_lab59():
    flags, objects = compile_verify()
    name = "V1LAB59"
    for folder in (LAB / "first", LAB / "second"):
        build(name, "-DV1LAB59", *flags, folder=folder, src="probe/lab59.c", objects=objects)
    data = (LAB / "first" / (name + ".EXE")).read_bytes()
    if (LAB / "second" / (name + ".EXE")).read_bytes() != data:
        raise ValueError("Rebuild did not match")
    out.mkdir(exist_ok=True, parents=True)
    (out / (name + ".EXE")).write_bytes(data)
    license_text = (SOURCE / "LICENSE.txt").read_text(encoding="utf8")
    manual = Path("probe/lab59.txt").read_text(encoding="utf8").rstrip()
    text = manual + "\n\nBearSSL 0.6\n" + license_text
    (out / (name + ".TXT")).write_bytes(text.replace("\n", "\r\n").encode("utf-8-sig"))
    print("Two matching links, verified locally", hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    build_lab59()
