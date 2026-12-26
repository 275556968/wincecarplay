"""6.87 SD offline build. No drive access. Use --release to test and publish a fresh SD687."""
from pathlib import Path
import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

import build
from build_sd665 import arm_profile, dependencies, digest
from build_sd680 import pe_imports


ROOT = build.root
BASE = ROOT / ".build"
MARKER_SHA256 = "b481e20ee78bcd231ba2295c8c0a0044a137a006e2b02f276a4edaa8c8730b19"
SD_HELPER = "IPSD687.EXE"
SD_LAUNCHER = "IPNCM687.EXE"
DRIVER = "IPUSB687.DLL"
LABEL = "CEProbe 6.87 / 05AC:12A8 / res-select + tcp-bp + audio-diag + usb-accept / SD"
NETFLAGS = (*__import__("build_sd683").NETFLAGS, "-DNET684", "-DNET685", "-DNET686", "-DNET687")

EXPECTED_DLL_IMPORTS = {
    "CloseHandle",
    "CreateFileMappingW",
    "GetLastError",
    "FreeLibrary",
    "GetProcAddressW",
    "LoadLibraryW",
    "GetTickCount",
    "InterlockedCompareExchange",
    "LocalAlloc",
    "LocalFree",
    "MapViewOfFile",
    "Sleep",
    "UnmapViewOfFile",
}

_ARMV6_OR_BAD = {
    "rev", "rev16", "revsh", "pkhbt", "pkhtb", "ssat", "usat",
    "sxtb", "sxth", "uxtb", "uxth", "uadd8", "sadd8",
    "sel", "movw", "movt", "bfi", "ubfx", "sbfx",
}


def check_armv5te_only(obj_path):
    """Fail build if edge264.o contains any ARMv6-only or VFP instruction."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    data = Path(obj_path).read_bytes()
    e_shoff = struct.unpack_from("<I", data, 32)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 46)
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    bad = {}
    for i in range(e_shnum):
        sh_flags, sh_addr, sh_off, sh_sz = struct.unpack_from("<IIII", data, e_shoff + i * e_shentsize + 8)
        if not (sh_flags & 4) or sh_sz == 0:
            continue
        for ins in md.disasm(data[sh_off:sh_off + sh_sz], sh_addr):
            m = ins.mnemonic.split(".")[0]
            if m in _ARMV6_OR_BAD or m.startswith("v"):
                bad[m] = bad.get(m, 0) + 1
    if bad:
        raise ValueError(f"Unsupported ARMv6/VFP instructions in {obj_path}: {bad}")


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


def marker_bytes():
    """Use the same marker as swap.c, not a possibly changed field directory."""
    header = (BASE / "drive_marker.h").read_text(encoding="ascii")
    m = re.fullmatch(r"static const unsigned char drive_marker\[\]=\{\s*([0-9,\s]+)\};\s*", header)
    if not m:
        raise ValueError("Unexpected drive_marker.h format")
    marker = bytes(int(b) for b in m[1].strip().rstrip(",").split(","))
    if hashlib.sha256(marker).hexdigest() != MARKER_SHA256:
        raise ValueError("Unexpected SD marker digest")
    return marker


def verify(folder):
    folder = Path(folder)
    card = folder / "CEProbe"
    helper = (folder / SD_HELPER).read_bytes()
    launcher = (card / SD_LAUNCHER).read_bytes()
    driver = (folder / DRIVER).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.87 embedded driver/helper mismatch")
    marker = marker_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB687.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll",
                      "edge264", "waveOut", "CreateThread", "PAIR684", "MoveFileW", "DoNotPromptUser"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("Forbidden reference leaked into device.exe driver: " + forbidden)
    if "DoNotPromptUser".encode("utf-16le") in helper or "DoNotPromptUser".encode("ascii") in helper:
        raise ValueError("DoNotPromptUser must not be compiled into IPSD687.EXE")
    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD687.EXE unexpected DLL imports: {set(helper_imps.keys())}")
    launcher_imps = pe_imports(launcher)
    if set(launcher_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPNCM687.EXE unexpected DLL imports: {set(launcher_imps.keys())}")

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.87 SD", r"\Temp\IPSD687.EXE"]),
        (helper, ["lwN687InfoResMode=", "lwA687Cfg=", "lwN684GopDrops=", "lwA684Cfg=",
                  "lwN683UsbReadSz=", "lwN683AudRxPkts=", "lwA683Menu=",
                  "lwN682ScrSegTotal=", "lwN682NcmDropNoNcmh=", "lwN682NcmMaxTailKind=",
                  "lwI681Ui=", "lwI681State=",
                  "画面分辨率：800×480（清晰）", "画面分辨率：640×384（均衡）", "画面分辨率：480×288（极速）",
                  "3 秒后自动等待插线", "开始连接 CarPlay", "继续 CarPlay", "断开返回主页", "停止并保存报告", "退出程序",
                  "高级调试设置", "已记住手机（点此忘记）", "连点右上角 3 次",
                  sd + "CP10.ID", sd + "QH00.TXT", sd + "PAIR684.DAT", LABEL, r"\Temp\IPUSB687.DLL",
                  "USBInstallDriver", "USBUnInstallDriver", "usbd.dll",
                  "CEProbe_A4L_687_full", "CEProbe_A4L_687_vid", "CEProbe_A4L_687_aud",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "waveOutOpen", "CreateThread", "CeSetThreadPriority", "MoveFileW",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags="]),
        (driver, ["CEProbe_A4L_687_full", "CEProbe_A4L_687_vid", "CEProbe_A4L_687_aud"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data and text.encode("ascii") not in data:
                raise ValueError("Missing 6.87 marker: " + text)
    for stale in ("CEProbe 6.86 / ", "CEProbe_A4L_686_full", "CEProbe_A4L_686_vid", "CEProbe_A4L_686_aud",
                  "CEProbe 6.85 / ", "CEProbe_A4L_685_full", "CEProbe_A4L_685_vid", "CEProbe_A4L_685_aud",
                  "CEProbe 6.84 / ", "CEProbe_A4L_684_full", "CEProbe_A4L_684_vid", "CEProbe_A4L_684_aud",
                  "CEProbe 6.83 / ", "CEProbe_A4L_683_full", "CEProbe_A4L_683_vid", "CEProbe_A4L_683_aud",
                  r"\Temp\IPUSB683.DLL", r"\Temp\IPUSB686.DLL",
                  "CEProbe 6.82 / ", "CEProbe_A4L_682_diag", "CEProbe_A4L_682_vid", r"\Temp\IPUSB682.DLL",
                  "CEProbe 6.81 / ", "CEProbe_A4L_681_touch", "CEProbe_A4L_681_vid", r"\Temp\IPUSB681.DLL",
                  "CEProbe 6.80 / ", "CEProbe_A4L_680_vid", r"\Temp\IPUSB680.DLL",
                  "CEProbe 6.79 / ", "CEProbe_A4L_679_vidovl", r"\Temp\IPUSB679.DLL",
                  "CEProbe 6.78 / ", "CEProbe_A4L_678_cmdva", r"\Temp\IPUSB678.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in ("允许临时配对和有线", "不播放媒体", "单轮网络测试",
                  r"\Temp\IPSD686.EXE", "IPNCM686.EXE", "CEProbe 6.86 SD",
                  r"\Temp\IPSD685.EXE", "IPNCM685.EXE", "CEProbe 6.85 SD",
                  r"\Temp\IPSD684.EXE", "IPNCM684.EXE", "CEProbe 6.84 SD",
                  r"\Temp\IPSD683.EXE", "IPNCM683.EXE", "CEProbe 6.83 SD",
                  r"\Temp\IPSD682.EXE", "IPNCM682.EXE", "CEProbe 6.82 SD",
                  r"\Temp\IPSD681.EXE", "IPNCM681.EXE", "CEProbe 6.81 SD",
                  r"\Temp\IPSD680.EXE", "IPNCM680.EXE"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Read-Encryption-Key",
                  b"Events-Salt", b"updateViewArea", b"forceKeyFrame",
                  b"audioBufferSize", b"setNightMode",
                  b"hidSendReport", b"hidReport"):
        if token not in driver:
            raise ValueError("Missing 6.87 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


def _compile_edge264_unit_v5(src, obj, extra_flags):
    inc = build.zig.parent / "lib/include"
    cmd = [
        str(build.zig), "clang", "-target", "armv5te-unknown-unknown-eabi", "-mfloat-abi=soft",
        "-DNDEBUG", "-isystem", str(inc), "-fno-signed-char",
        "-mcpu=arm926ej-s", "-marm", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-mstrict-align", "-ffunction-sections", "-fdata-sections",
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        "-Wno-unused-command-line-argument",
        *extra_flags, "-c", str(src), "-o", str(obj),
    ]
    subprocess.run(cmd, check=True)


def edge264_objects(stage):
    """Compile ARMv5TE tvlabs/edge264 (hardware-proven clz/ldrd/smulbb, zero ARMv6/VFP) for IPSD687.EXE ONLY."""
    out = Path(stage) / "edge264_arm687"
    out.mkdir(parents=True, exist_ok=True)
    e_src = ROOT / ".tools/edge264"
    shim = ROOT / "driver/iphone/edge264_wince"
    e_obj = out / "edge264.o"
    rt_obj = out / "edge264_rt_sd687.o"
    _compile_edge264_unit_v5(e_src / "src/edge264.c", e_obj, [
        "-Wframe-larger-than=8192", "-Wno-unused-function", "-Wno-unused-parameter",
        "-Wno-unused-variable", "-Wno-initializer-overrides",
        "-I", str(shim), "-I", str(e_src), "-I", str(e_src / "src"),
    ])
    check_armv5te_only(e_obj)
    _compile_edge264_unit_v5(shim / "edge264_rt.c", rt_obj, [
        "-Wall", "-Werror", "-DEDGE264_RT_NO_LIBC", "-I", str(shim),
    ])
    check_armv5te_only(rt_obj)
    return [e_obj, rt_obj]


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card687_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 688))))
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
                          "-DNET684", "-DNET685", "-DNET686", "-DNET687",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB687", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach", "USBInstallDriver", "USBUnInstallDriver"),
                    objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer687")
        e264_objs = edge264_objects(stage)
        media = ("-DLIVE12", "-DSD652", *(f"-DSD{n}" for n in range(655, 688)),
                 *flags, "-I", str(stage), "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD687", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper687")
        (stage / "helper687.h").rename(stage / "sd_helper687.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM687", *media, folder=card, src="probe/swap.c")
        (card / "CP10.ID").write_bytes(marker_bytes())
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
    if stage.parent != BASE.resolve() or not stage.name.startswith("card687_"):
        raise ValueError("Expected private SD687 staging path")
    exe, helper = verify(stage)
    dest = ROOT / "release/SD687"
    if dest.exists():
        raise FileExistsError("SD687 already exists; back it up instead of overwriting")
    env = dict(os.environ, SD687_QA_STAGE=str(stage), PYTHONDONTWRITEBYTECODE="1",
               SD684_ARCHIVE_REGRESSION="0")
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "-v", "test_sd687"],
                   check=True, cwd=ROOT, env=env)
    if verify(stage) != (exe, helper):
        raise ValueError("Stage changed during verification")
    tmp = Path(tempfile.mkdtemp(dir=stage, prefix="verified_"))
    card = tmp / "CEProbe"
    card.mkdir()
    names = [SD_LAUNCHER, "CP10.ID"]
    for name in names:
        shutil.copyfile(stage / "CEProbe" / name, card / name)
    package = tmp / "CEProbe-SD687.zip"
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name in names:
            zf.write(card / name, "CEProbe/" + name)
    with zipfile.ZipFile(package) as zf:
        assert zf.namelist() == ["CEProbe/" + n for n in names]
        assert all(zf.read("CEProbe/" + n) == (card / n).read_bytes() for n in names)
    assert digest(card / SD_LAUNCHER) == exe and digest(card / "CP10.ID") == MARKER_SHA256
    tmp.rename(dest)
    print("Published", dest, "ZIP_SHA256", digest(dest / package.name))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--release", action="store_true", help="run tests and publish locally")
    args = ap.parse_args()
    result = make()
    if args.release:
        publish(result)
