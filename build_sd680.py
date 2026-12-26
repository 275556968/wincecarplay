"""Build 6.80 SD (WinCE 6 ARM H.264 HW decode + fallback + NCM stream reassembly + M4->M5 recovery + NTP + 120s) in a private staging directory. Pure offline build; no identity material; does not deploy to any drive."""
from pathlib import Path
import shutil
import struct
import tempfile
import zipfile

import build
import subprocess
from build_sd665 import arm_profile, dependencies, digest


ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/CEProbe/CP10.ID"
SD_HELPER = "IPSD680.EXE"
SD_LAUNCHER = "IPNCM680.EXE"
DRIVER = "IPUSB680.DLL"
LABEL = "CEProbe 6.80 / 05AC:12A8 / cfg6 NCM 3/4 hwvid-recover + ncm-reasm + ntp + cmd-viewarea + screen-decrypt + 120s / SD"
NETFLAGS = (*__import__("build_sd679").NETFLAGS, "-DNET680")

EXPECTED_DLL_IMPORTS = {
    "CloseHandle",
    "CreateFileMappingW",
    "GetLastError",
    "GetTickCount",
    "InterlockedCompareExchange",
    "LocalAlloc",
    "LocalFree",
    "MapViewOfFile",
    "Sleep",
    "UnmapViewOfFile",
}


def pe_imports(data):
    """Parse PE32 import table (COREDLL imports) without external dependencies."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off:pe_off + 4] == b"PE\0\0"
    nsect = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    imp_rva = struct.unpack_from("<I", data, pe_off + 24 + 104)[0]
    sect_off = pe_off + 24 + opt_sz
    sections = []
    for i in range(nsect):
        s = sect_off + i * 40
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, s + 8)
        sections.append((vaddr, max(vsize, rsize), rptr))

    def rva_to_off(rva):
        for va, vs, rp in sections:
            if va <= rva < va + vs:
                return rp + (rva - va)
        raise ValueError(f"RVA 0x{rva:x} not mapped")

    def cstr(off):
        end = data.index(b"\0", off)
        return data[off:end].decode("ascii")

    out = {}
    if not imp_rva:
        return out
    off = rva_to_off(imp_rva)
    while True:
        orig_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, off)
        if not name_rva:
            break
        dll = cstr(rva_to_off(name_rva)).upper()
        thunk_rva = orig_thunk or first_thunk
        toff = rva_to_off(thunk_rva)
        funcs = set()
        while True:
            val = struct.unpack_from("<I", data, toff)[0]
            if not val:
                break
            if val & 0x80000000:
                funcs.add(f"#{val & 0xFFFF}")
            else:
                funcs.add(cstr(rva_to_off(val) + 2))
            toff += 4
        out[dll] = funcs
        off += 20
    return out


def network_objects(stage):
    src, units = dependencies()
    lib = BASE / "bear46/bearssl-0.6"
    flags = ["-ffunction-sections", "-fdata-sections", *NETFLAGS,
             "-I", "net633", "-I", "net632", "-I", str(src / "include"),
             "-I", str(lib / "inc"),
             "-DNET649", "-DNET651"]
    out = stage / "lwip_objects"
    out.mkdir()
    objects = []
    for file in (src / "netif/ethernet.c", src / "core/ipv6/ip6_frag.c",
                 *(src / "core" / (x + ".c") for x in units)):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, *flags)
        objects.append(obj)
    return objects, flags


def verify(folder):
    folder = Path(folder)
    card = folder / "CEProbe"
    helper = (folder / SD_HELPER).read_bytes()
    launcher = (card / SD_LAUNCHER).read_bytes()
    driver = (folder / DRIVER).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.80 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    # Strict 10-import check on IPUSB680.DLL (runs in device.exe)
    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB680.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll", "LoadLibraryW", "edge264"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("OEM video DLL or edge264 reference leaked into device.exe driver: " + forbidden)
    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD680.EXE unexpected DLL imports: {set(helper_imps.keys())}")

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.80 SD", r"\Temp\IPSD680.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB680.DLL",
                  "CEProbe_A4L_680_hwvid", "CEProbe_A4L_680_vid",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags=",
                  "lwV680RingOk=", "lwV680FbRenOk=", "lwV680DrainCnt=",
                  "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_680_hwvid", "CEProbe_A4L_680_vid"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.80 marker: " + text)
    for stale in ("CEProbe 6.79 / ", "CEProbe_A4L_679_vidovl", r"\Temp\IPUSB679.DLL",
                  "CEProbe 6.78 / ", "CEProbe_A4L_678_cmdva", r"\Temp\IPUSB678.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD679.EXE", "IPNCM679.EXE", "CEProbe 6.79 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Read-Encryption-Key",
                  b"Events-Salt", b"updateViewArea", b"forceKeyFrame"):
        if token not in driver:
            raise ValueError("Missing 6.80 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


def edge264_objects():
    """Compile and cache single-threaded tvlabs/edge264 (BSD-3-Clause) + WinCE 6 ARM shims for IPSD680.EXE ONLY."""
    out = BASE / "edge264_arm"
    out.mkdir(parents=True, exist_ok=True)
    e_src = ROOT / ".tools/edge264"
    shim = ROOT / "driver/iphone/edge264_wince"
    e_obj = out / "edge264.o"
    rt_obj = out / "edge264_rt_sd680.o"
    if not e_obj.exists():
        subprocess.run([
            str(build.zig), "cc", "-target", "arm-freestanding-eabi",
            "-mcpu=arm7tdmi", "-marm", "-O2", "-ffreestanding", "-fno-stack-protector",
            "-fno-builtin", "-mstrict-align", "-ffunction-sections", "-fdata-sections",
            "-Wframe-larger-than=8192", "-Wno-unused-function", "-Wno-unused-parameter",
            "-Wno-unused-variable", "-Wno-initializer-overrides",
            "-I", str(shim), "-I", str(e_src), "-I", str(e_src / "src"),
            "-c", str(e_src / "src/edge264.c"), "-o", str(e_obj),
        ], check=True)
    subprocess.run([
        str(build.zig), "cc", "-target", "arm-freestanding-eabi",
        "-mcpu=arm7tdmi", "-marm", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-mstrict-align", "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Werror", "-DEDGE264_RT_NO_LIBC", "-I", str(shim),
        "-c", str(shim / "edge264_rt.c"), "-o", str(rt_obj),
    ], check=True)
    return [e_obj, rt_obj]


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card680_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 681))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
                          "-DNET664", "-DNET665", "-DNET667", "-DNET669", "-DNET670", "-DNET671",
                          "-DNET672", "-DNET673", "-DNET674", "-DNET675", "-DNET676", "-DNET677",
                          "-DNET678", "-DNET679", "-DNET680",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB680", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer680")
        e264_objs = edge264_objects()
        media = ("-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658",
                 "-DSD659", "-DSD660", "-DSD661", "-DSD662", "-DSD663", "-DSD664",
                 "-DSD665", "-DSD666", "-DSD667", "-DSD668", "-DSD669", "-DSD670",
                 "-DSD671", "-DSD672", "-DSD673", "-DSD674", "-DSD675", "-DSD676",
                 "-DSD677", "-DSD678", "-DSD679", "-DSD680", *flags, "-I", str(stage),
                 "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD680", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper680")
        (stage / "helper680.h").rename(stage / "sd_helper680.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM680", *media, folder=card, src="probe/swap.c")
        shutil.copyfile(MARKER, card / "CP10.ID")
        sd_hash, helper_hash = verify(stage)
        drv_hash = digest(stage / DRIVER)

        dest = ROOT / "release/SD680"
        dest_card = dest / "CEProbe"
        dest_card.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(card / SD_LAUNCHER, dest_card / SD_LAUNCHER)
        shutil.copyfile(card / "CP10.ID", dest_card / "CP10.ID")
        zip_path = dest / "CEProbe-SD680.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(dest_card / SD_LAUNCHER, f"CEProbe/{SD_LAUNCHER}")
            zf.write(dest_card / "CP10.ID", "CEProbe/CP10.ID")
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            assert names == [f"CEProbe/{SD_LAUNCHER}", "CEProbe/CP10.ID"], names
            assert zf.read(f"CEProbe/{SD_LAUNCHER}") == (dest_card / SD_LAUNCHER).read_bytes()
            assert zf.read("CEProbe/CP10.ID") == (dest_card / "CP10.ID").read_bytes()

        print("EXE_PATH:", dest_card / SD_LAUNCHER)
        print("EXE_SIZE:", (dest_card / SD_LAUNCHER).stat().st_size)
        print("EXE_SHA256:", sd_hash)
        print("ZIP_PATH:", zip_path)
        print("ZIP_SIZE:", zip_path.stat().st_size)
        print("ZIP_SHA256:", digest(zip_path))
        print("HELPER_SHA256:", helper_hash)
        print("DRIVER_SHA256:", drv_hash)
        print("DRIVER_IMPORTS:", sorted(EXPECTED_DLL_IMPORTS))
        print("STAGE_DIR:", stage)
        return stage
    finally:
        build.work = saved


if __name__ == "__main__":
    make()
