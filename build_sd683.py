"""6.83 SD offline build. No drive access. Use --release to test and publish a fresh SD683."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

import build
from build_sd665 import arm_profile, dependencies, digest
from build_sd680 import pe_imports


ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/SD680/CEProbe/CP10.ID"
SD_HELPER = "IPSD683.EXE"
SD_LAUNCHER = "IPNCM683.EXE"
DRIVER = "IPUSB683.DLL"
LABEL = "CEProbe 6.83 / 05AC:12A8 / cfg6 NCM 3/4 full-carplay + fullscreen-touch + async-dec + audio + ui / SD"
NETFLAGS = (*__import__("build_sd682").NETFLAGS, "-DNET683")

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
        raise ValueError("6.83 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    # Strict 10-import check on IPUSB683.DLL (runs in device.exe)
    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB683.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll", "LoadLibraryW", "edge264", "waveOut", "CreateThread"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("Forbidden reference leaked into device.exe driver: " + forbidden)
    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD683.EXE unexpected DLL imports: {set(helper_imps.keys())}")

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.83 SD", r"\Temp\IPSD683.EXE"]),
        (helper, ["lwN683UsbReadSz=", "lwN683AudRxPkts=", "lwA683Menu=",
                  "lwN682ScrSegTotal=", "lwN682NcmDropNoNcmh=", "lwN682NcmMaxTailKind=",
                  "lwI681Ui=", "lwI681State=",
                  "开始连接 CarPlay", "继续 CarPlay", "断开返回主页", "停止并保存报告", "退出程序",
                  sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB683.DLL",
                  "CEProbe_A4L_683_full", "CEProbe_A4L_683_vid", "CEProbe_A4L_683_aud",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "waveOutOpen", "CreateThread",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags="]),
        (driver, ["CEProbe_A4L_683_full", "CEProbe_A4L_683_vid", "CEProbe_A4L_683_aud"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.83 marker: " + text)
    for stale in ("CEProbe 6.82 / ", "CEProbe_A4L_682_diag", "CEProbe_A4L_682_vid", r"\Temp\IPUSB682.DLL",
                  "CEProbe 6.81 / ", "CEProbe_A4L_681_touch", "CEProbe_A4L_681_vid", r"\Temp\IPUSB681.DLL",
                  "CEProbe 6.80 / ", "CEProbe_A4L_680_vid", r"\Temp\IPUSB680.DLL",
                  "CEProbe 6.79 / ", "CEProbe_A4L_679_vidovl", r"\Temp\IPUSB679.DLL",
                  "CEProbe 6.78 / ", "CEProbe_A4L_678_cmdva", r"\Temp\IPUSB678.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD682.EXE", "IPNCM682.EXE", "CEProbe 6.82 SD",
                  r"\Temp\IPSD681.EXE", "IPNCM681.EXE", "CEProbe 6.81 SD",
                  r"\Temp\IPSD680.EXE", "IPNCM680.EXE"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Read-Encryption-Key",
                  b"Events-Salt", b"updateViewArea", b"forceKeyFrame",
                  b"setNightMode", b"hidSendReport", b"hidReport"):
        if token not in driver:
            raise ValueError("Missing 6.83 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


def _compile_edge264_unit(src, obj, extra_flags):
    base = [
        "-mcpu=arm7tdmi", "-marm", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-mstrict-align", "-ffunction-sections", "-fdata-sections",
        *extra_flags, "-c", str(src), "-o", str(obj),
    ]
    res = subprocess.run([str(build.zig), "cc", "-target", "arm-freestanding-eabi", *base],
                         stderr=subprocess.PIPE, text=True)
    if res.returncode == 0:
        return
    if "error: Unexpected" not in res.stderr:
        raise subprocess.CalledProcessError(res.returncode, res.args, stderr=res.stderr)
    inc = build.zig.parent / "lib/include"
    subprocess.run([
        str(build.zig), "clang", "-target", "armv4t-unknown-unknown-eabi", "-mfloat-abi=soft",
        "-DNDEBUG", "-isystem", str(inc), "-fno-signed-char",
        "-Wno-unused-command-line-argument", *base,
    ], check=True)


def edge264_objects(stage):
    """Compile and cache single-threaded tvlabs/edge264 (BSD-3-Clause) + WinCE 6 ARM shims for IPSD683.EXE ONLY."""
    out = stage / "edge264_arm"
    out.mkdir(parents=True, exist_ok=True)
    e_src = ROOT / ".tools/edge264"
    shim = ROOT / "driver/iphone/edge264_wince"
    e_obj = out / "edge264.o"
    rt_obj = out / "edge264_rt_sd683.o"
    if not e_obj.exists():
        _compile_edge264_unit(e_src / "src/edge264.c", e_obj, [
            "-Wframe-larger-than=8192", "-Wno-unused-function", "-Wno-unused-parameter",
            "-Wno-unused-variable", "-Wno-initializer-overrides",
            "-I", str(shim), "-I", str(e_src), "-I", str(e_src / "src"),
        ])
    _compile_edge264_unit(shim / "edge264_rt.c", rt_obj, [
        "-Wall", "-Werror", "-DEDGE264_RT_NO_LIBC", "-I", str(shim),
    ])
    return [e_obj, rt_obj]


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card683_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 684))))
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
                          "-DNET678", "-DNET679", "-DNET680", "-DNET681", "-DNET682", "-DNET683",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB683", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer683")
        e264_objs = edge264_objects(stage)
        media = ("-DLIVE12", "-DSD652", *(f"-DSD{n}" for n in range(655, 684)),
                 *flags, "-I", str(stage), "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD683", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper683")
        (stage / "helper683.h").rename(stage / "sd_helper683.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM683", *media, folder=card, src="probe/swap.c")
        shutil.copyfile(MARKER, card / "CP10.ID")
        sd_hash, helper_hash = verify(stage)
        drv_hash = digest(stage / DRIVER)

        print("STAGE_DIR:", stage, flush=True)
        print("EXE_SHA256:", sd_hash)
        print("HELPER_SHA256:", helper_hash)
        print("DRIVER_SHA256:", drv_hash)
        return stage
    finally:
        build.work = saved


def publish(stage):
    """Release only after a clean, staged QA run; never overwrite field logs."""
    stage = Path(stage).resolve()
    if stage.parent != BASE.resolve() or not stage.name.startswith("card683_"):
        raise ValueError("Expected private SD683 staging path")
    exe, helper = verify(stage)
    dest = ROOT / "release/SD683"
    if dest.exists():
        raise FileExistsError("SD683 already exists; back it up instead of overwriting")
    env = dict(os.environ, SD683_QA_STAGE=str(stage), PYTHONDONTWRITEBYTECODE="1")
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "-v", "test_sd683"],
                   check=True, cwd=ROOT, env=env)
    if verify(stage) != (exe, helper):
        raise ValueError("Stage changed during verification")
    tmp = Path(tempfile.mkdtemp(dir=stage, prefix="verified_"))
    card = tmp / "CEProbe"
    card.mkdir()
    names = [SD_LAUNCHER, "CP10.ID"]
    for name in names:
        shutil.copyfile(stage / "CEProbe" / name, card / name)
    package = tmp / "CEProbe-SD683.zip"
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name in names:
            zf.write(card / name, "CEProbe/" + name)
    with zipfile.ZipFile(package) as zf:
        assert zf.namelist() == ["CEProbe/" + n for n in names]
        assert all(zf.read("CEProbe/" + n) == (card / n).read_bytes() for n in names)
    assert digest(card / SD_LAUNCHER) == exe and digest(card / "CP10.ID") == digest(MARKER)
    tmp.rename(dest)
    print("Published", dest, "ZIP_SHA256", digest(dest / package.name))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--release", action="store_true", help="run tests and publish locally")
    args = ap.parse_args()
    result = make()
    if args.release:
        publish(result)
