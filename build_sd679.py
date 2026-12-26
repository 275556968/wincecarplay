"""Build 6.79 SD (WinCE 6 ARM H.264 HW decode + DirectDraw overlay + 6.78 cmd-viewarea + 90s) in a private staging directory. Pure offline build; no identity material; does not deploy to any drive."""
from pathlib import Path
import shutil
import struct
import tempfile
import zipfile

import build
from build_sd665 import arm_profile, dependencies, digest


ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/CEProbe/CP10.ID"
SD_HELPER = "IPSD679.EXE"
SD_LAUNCHER = "IPNCM679.EXE"
DRIVER = "IPUSB679.DLL"
LABEL = "CEProbe 6.79 / 05AC:12A8 / cfg6 NCM 3/4 h264-overlay + cmd-viewarea + screen-decrypt + timeline + screen-meta + full-duplex + p7b-keep + 90s / SD"
NETFLAGS = (*__import__("build_sd678").NETFLAGS, "-DNET679")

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
        raise ValueError("6.79 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    # Strict 10-import check on IPUSB679.DLL (runs in device.exe)
    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB679.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll", "LoadLibraryW"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("OEM video DLL reference leaked into device.exe driver: " + forbidden)

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.79 SD", r"\Temp\IPSD679.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB679.DLL",
                  "CEProbe_A4L_679_vidovl", "CEProbe_A4L_679_vid",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwV679Flags=", "lwV679RingOk=",
                  "lwV679Width=", "lwV679RenOk=",
                  "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_679_vidovl", "CEProbe_A4L_679_vid"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.79 marker: " + text)
    for stale in ("CEProbe 6.78 / ", "CEProbe_A4L_678_cmdva", r"\Temp\IPUSB678.DLL",
                  "CEProbe 6.77 / ", "CEProbe_A4L_677_90s", r"\Temp\IPUSB677.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD678.EXE", "IPNCM678.EXE", "CEProbe 6.78 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Salt", b"updateViewArea"):
        if token not in driver:
            raise ValueError("Missing 6.79 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card679_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 680))))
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
                          "-DNET678", "-DNET679",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB679", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer679")
        media = ("-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658",
                 "-DSD659", "-DSD660", "-DSD661", "-DSD662", "-DSD663", "-DSD664",
                 "-DSD665", "-DSD666", "-DSD667", "-DSD668", "-DSD669", "-DSD670",
                 "-DSD671", "-DSD672", "-DSD673", "-DSD674", "-DSD675", "-DSD676",
                 "-DSD677", "-DSD678", "-DSD679", *flags, "-I", str(stage))
        build.build("IPSD679", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear)
        build.embed(stage / SD_HELPER, "helper679")
        (stage / "helper679.h").rename(stage / "sd_helper679.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM679", *media, folder=card, src="probe/swap.c")
        shutil.copyfile(MARKER, card / "CP10.ID")
        sd_hash, helper_hash = verify(stage)
        drv_hash = digest(stage / DRIVER)

        dest = ROOT / "release/SD679"
        dest_card = dest / "CEProbe"
        dest_card.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(card / SD_LAUNCHER, dest_card / SD_LAUNCHER)
        shutil.copyfile(card / "CP10.ID", dest_card / "CP10.ID")
        zip_path = dest / "CEProbe-SD679.zip"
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
