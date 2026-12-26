"""Build BT96 one-shot read-only probe in isolation, verify safety & ARMv6 isolation,
run Unicorn tests, and publish release/BTProbe96/BTProbe96.zip."""
from pathlib import Path
import hashlib
import subprocess
import sys
import zipfile

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
import pefile

import build
from build_sd687 import _ARMV6_OR_BAD

ROOT = Path(__file__).resolve().parent
STAGE = ROOT / ".build/BTProbe96"
EXE = STAGE / "BT96.EXE"
OBJ = STAGE / "BT96.o"

ALLOWED_ARMV6_IN_TEST_FN = {"rev", "pkhbt", "uxtb16", "sadd16", "usad8"}
FORBIDDEN_READONLY_TOKENS = (
    "RegSetValueExW",
    "RegCreateKeyExW",
    "RegDeleteKeyW",
    "RegDeleteValueW",
    "DeleteFileW",
    "MoveFileW",
    "LoadLibraryW",
    "DoNotPromptUser",
)
EXPECTED_COREDLL_IMPORTS = {
    "CloseHandle",
    "CreateFileW",
    "FindClose",
    "FindFirstFileW",
    "FindNextFileW",
    "GetFileSize",
    "GetLastError",
    "GetModuleHandleW",
    "GetProcAddressW",
    "MessageBoxW",
    "ReadFile",
    "SetFilePointer",
    "WriteFile",
}


def verify_armv6_isolation(obj_path):
    """Verify ONLY the 5 intended ARMv6 instructions appear inside armv6_test_fn,
    and zero VFP/NEON or unexpected ARMv6 instructions exist anywhere else."""
    data = Path(obj_path).read_bytes()
    with open(obj_path, "rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        syms = symtab.get_symbol_by_name("armv6_test_fn")
        if not syms:
            raise ValueError("armv6_test_fn symbol not found in BT96.o")
        fn_sym = syms[0]
        fn_sec_idx = fn_sym["st_shndx"]
        fn_start = fn_sym["st_value"] & ~1
        fn_end = fn_start + fn_sym["st_size"]

        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        found_in_fn = []
        bad_outside = {}
        bad_in_fn = {}
        for idx, sec in enumerate(elf.iter_sections()):
            if not (sec["sh_flags"] & 4) or sec["sh_size"] == 0:
                continue
            code = sec.data()
            base = sec["sh_addr"]
            for ins in md.disasm(code, base):
                m = ins.mnemonic.split(".")[0]
                in_test = (idx == fn_sec_idx and fn_start <= ins.address < fn_end)
                if in_test:
                    if m in ALLOWED_ARMV6_IN_TEST_FN:
                        found_in_fn.append(f"{m} {ins.op_str}")
                    elif m in _ARMV6_OR_BAD or m.startswith("v"):
                        bad_in_fn[m] = bad_in_fn.get(m, 0) + 1
                else:
                    if m in _ARMV6_OR_BAD or m in ALLOWED_ARMV6_IN_TEST_FN or m.startswith("v"):
                        bad_outside[m] = bad_outside.get(m, 0) + 1

    if bad_outside:
        raise ValueError(f"Unexpected ARMv6/VFP instructions outside armv6_test_fn: {bad_outside}")
    if bad_in_fn:
        raise ValueError(f"Unexpected ARMv6/VFP instructions inside armv6_test_fn: {bad_in_fn}")
    found_mnems = [x.split()[0] for x in found_in_fn]
    if set(found_mnems) != ALLOWED_ARMV6_IN_TEST_FN or len(found_mnems) != 5:
        raise ValueError(f"Expected exact 5 ARMv6 test instructions, got: {found_in_fn}")
    print("ARMv6 isolation verified:", found_in_fn)


def verify_readonly_pe(exe_path):
    data = Path(exe_path).read_bytes()
    pe = pefile.PE(data=data)
    if pe.FILE_HEADER.Machine != 448 or pe.OPTIONAL_HEADER.Subsystem != 9:
        raise ValueError("Unexpected PE machine/subsystem")
    (dll_entry,) = pe.DIRECTORY_ENTRY_IMPORT
    if dll_entry.dll.lower() != b"coredll.dll":
        raise ValueError(f"Unexpected DLL import: {dll_entry.dll}")
    imports = {imp.name.decode() for imp in dll_entry.imports}
    if imports != EXPECTED_COREDLL_IMPORTS:
        raise ValueError(f"BT96 imports drifted: {sorted(imports)}")
    for tok in FORBIDDEN_READONLY_TOKENS:
        if tok.encode("ascii") in data or tok.encode("utf-16le") in data:
            raise ValueError(f"Forbidden write/delete/load token leaked into BT96.EXE: {tok}")
    print(f"PE read-only check verified: {len(data)} bytes, {len(imports)} COREDLL imports")


def make():
    STAGE.mkdir(parents=True, exist_ok=True)
    build.work = STAGE
    build.build("BT96", folder=STAGE, src="probe/bt96.c", writable=True)
    verify_armv6_isolation(OBJ)
    verify_readonly_pe(EXE)


def publish():
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "test_bt96"], check=True)
    rel_dir = ROOT / "release/BTProbe96"
    ce_dir = rel_dir / "CEProbe"
    ce_dir.mkdir(parents=True, exist_ok=True)
    data = EXE.read_bytes()
    target = ce_dir / "BT96.EXE"
    target.write_bytes(data)
    archive = rel_dir / "BTProbe96.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(target, "CEProbe/BT96.EXE")
    with zipfile.ZipFile(archive) as z:
        assert z.namelist() == ["CEProbe/BT96.EXE"]
        assert z.read("CEProbe/BT96.EXE") == data == target.read_bytes()
    for p in (target, archive):
        print(p.relative_to(ROOT), p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Build requires assertions")
    make()
    if "--compile" not in sys.argv:
        publish()
