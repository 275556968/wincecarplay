"""6.88 SD offline build. No drive access. Use --release to test and publish a fresh SD688."""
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
from build_sd687 import check_armv5te_only, EXPECTED_DLL_IMPORTS, MARKER_SHA256, marker_bytes


ROOT = build.root
BASE = ROOT / ".build"
SD_HELPER = "IPSD688.EXE"
SD_LAUNCHER = "IPNCM688.EXE"
DRIVER = "IPUSB688.DLL"
LABEL = "CEProbe 6.88 / 05AC:12A8 / scalar-v5 + audio-fix + usb-replug + cfg-store / SD"
NETFLAGS = (*__import__("build_sd687").NETFLAGS, "-DNET688")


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
        raise ValueError("6.88 embedded driver/helper mismatch")
    marker = marker_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB688.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll",
                      "edge264", "waveOut", "CreateThread", "PAIR684", "CFG688", "MoveFileW", "DoNotPromptUser"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("Forbidden reference leaked into device.exe driver: " + forbidden)
    if "DoNotPromptUser".encode("utf-16le") in helper or "DoNotPromptUser".encode("ascii") in helper:
        raise ValueError("DoNotPromptUser must not be compiled into IPSD688.EXE")
    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD688.EXE unexpected DLL imports: {set(helper_imps.keys())}")
    launcher_imps = pe_imports(launcher)
    if set(launcher_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPNCM688.EXE unexpected DLL imports: {set(launcher_imps.keys())}")

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.88 SD", r"\Temp\IPSD688.EXE"]),
        (helper, ["lwN688InfoAudioProfile=", "lwA688Cfg=", "lwN687InfoResMode=", "lwA687Cfg=",
                  "lwN684GopDrops=", "lwA684Cfg=",
                  "lwN683UsbReadSz=", "lwN683AudRxPkts=", "lwA683Menu=",
                  "画面分辨率：800×480（清晰）", "画面分辨率：640×384（均衡）", "画面分辨率：480×288（极速）",
                  "音频方案：A 有线PCM（推荐）", "音频方案：B 兼容48kHz",
                  "测试车机喇叭（播放提示音）", "保持主机端数据线不动，仅插拔手机端",
                  "1.5 秒后自动等待插线", "开始连接 CarPlay", "继续 CarPlay", "断开返回主页", "停止并保存报告", "退出程序",
                  "高级调试设置", "已记住手机（点此忘记）", "连点右上角 3 次",
                  sd + "CP10.ID", sd + "QH00.TXT", sd + "PAIR684.DAT", sd + "CFG688.DAT", LABEL, r"\Temp\IPUSB688.DLL",
                  "USBInstallDriver", "USBUnInstallDriver", "usbd.dll",
                  "CEProbe_A4L_688_full", "CEProbe_A4L_688_vid", "CEProbe_A4L_688_aud",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "waveOutOpen", "CreateThread", "CeSetThreadPriority", "MoveFileW",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags="]),
        (driver, ["CEProbe_A4L_688_full", "CEProbe_A4L_688_vid", "CEProbe_A4L_688_aud"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data and text.encode("ascii") not in data:
                raise ValueError("Missing 6.88 marker: " + text)
    for stale in ("CEProbe 6.87 / ", "CEProbe_A4L_687_full", "CEProbe_A4L_687_vid", "CEProbe_A4L_687_aud",
                  "CEProbe 6.86 / ", "CEProbe_A4L_686_full", "CEProbe_A4L_686_vid", "CEProbe_A4L_686_aud",
                  "CEProbe 6.85 / ", "CEProbe_A4L_685_full", "CEProbe_A4L_685_vid", "CEProbe_A4L_685_aud",
                  r"\Temp\IPUSB687.DLL", r"\Temp\IPUSB686.DLL", r"\Temp\IPUSB683.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD687.EXE", "IPNCM687.EXE", "CEProbe 6.87 SD",
                  r"\Temp\IPSD686.EXE", "IPNCM686.EXE", "CEProbe 6.86 SD",
                  r"\Temp\IPSD685.EXE", "IPNCM685.EXE", "CEProbe 6.85 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Read-Encryption-Key",
                  b"Events-Salt", b"updateViewArea", b"forceKeyFrame",
                  b"audioBufferSize", b"setNightMode", b"keepAlivePort",
                  b"requestUI", b"reasonStr",
                  b"hidSendReport", b"hidReport"):
        if token not in driver:
            raise ValueError("Missing 6.88 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


def _compile_edge264_unit_v5(src, obj, opt_level, extra_flags):
    inc = build.zig.parent / "lib/include"
    cmd = [
        str(build.zig), "clang", "-target", "armv5te-unknown-unknown-eabi", "-mfloat-abi=soft",
        "-DNDEBUG", "-isystem", str(inc), "-fno-signed-char",
        "-mcpu=arm926ej-s", "-marm", opt_level, "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-mstrict-align", "-ffunction-sections", "-fdata-sections",
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        "-Wno-unused-command-line-argument",
        *extra_flags, "-c", str(src), "-o", str(obj),
    ]
    subprocess.run(cmd, check=True)


def edge264_objects(stage):
    """Compile ARMv5TE scalar-optimized tvlabs/edge264 + -O3 fast memcpy/memset for IPSD688.EXE ONLY."""
    out = Path(stage) / "edge264_arm688"
    out.mkdir(parents=True, exist_ok=True)
    e_src = ROOT / ".tools/edge264"
    shim = ROOT / "driver/iphone/edge264_wince"
    e_obj = out / "edge264.o"
    rt_obj = out / "edge264_rt_sd688.o"
    _compile_edge264_unit_v5(e_src / "src/edge264.c", e_obj, "-O2", [
        "-DEDGE264_SCALAR_ARMV5",
        "-Wframe-larger-than=8192", "-Wno-unused-function", "-Wno-unused-parameter",
        "-Wno-unused-variable", "-Wno-initializer-overrides",
        "-I", str(shim), "-I", str(e_src), "-I", str(e_src / "src"),
    ])
    check_armv5te_only(e_obj)
    _compile_edge264_unit_v5(shim / "edge264_rt.c", rt_obj, "-O3", [
        "-Wall", "-Werror", "-DEDGE264_RT_FAST_MEM", "-DEDGE264_RT_NO_IDIV", "-I", str(shim),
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
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card688_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 689))))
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
                          "-DNET684", "-DNET685", "-DNET686", "-DNET687", "-DNET688",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB688", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach", "USBInstallDriver", "USBUnInstallDriver"),
                    objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer688")
        e264_objs = edge264_objects(stage)
        media = ("-DLIVE12", "-DSD652", *(f"-DSD{n}" for n in range(655, 689)),
                 *flags, "-I", str(stage), "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD688", "-DUSB_CHILD", "-DFREESTANDING43_EXT_MEM", *media, *inc_flags,
                    folder=stage, src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper688")
        (stage / "helper688.h").rename(stage / "sd_helper688.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM688", *media, folder=card, src="probe/swap.c")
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
    if stage.parent != BASE.resolve() or not stage.name.startswith("card688_"):
        raise ValueError("Expected private SD688 staging path")
    exe, helper = verify(stage)
    dest = ROOT / "release/SD688"
    if dest.exists():
        raise FileExistsError("SD688 already exists; back it up instead of overwriting")
    env = dict(os.environ, SD688_QA_STAGE=str(stage), PYTHONDONTWRITEBYTECODE="1",
               SD684_ARCHIVE_REGRESSION="0")
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "-v", "test_sd688"],
                   check=True, cwd=ROOT, env=env)
    if verify(stage) != (exe, helper):
        raise ValueError("Stage changed during verification")
    tmp = Path(tempfile.mkdtemp(dir=stage, prefix="verified_"))
    card = tmp / "CEProbe"
    card.mkdir()
    names = [SD_LAUNCHER, "CP10.ID"]
    for name in names:
        shutil.copyfile(stage / "CEProbe" / name, card / name)
    package = tmp / "CEProbe-SD688.zip"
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
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--release", action="store_true")
    args = cli.parse_args()
    out = make()
    if args.release:
        publish(out)
