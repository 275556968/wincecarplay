"""6.93 SD offline build. No drive access. Use --release to test and publish a fresh SD693."""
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
from build_sd687 import check_armv5te_only, EXPECTED_DLL_IMPORTS, MARKER_SHA256, marker_bytes
from build_sd688 import _compile_edge264_unit_v5


ROOT = build.root
BASE = ROOT / ".build"
SD_HELPER = "IPSD693.EXE"
SD_LAUNCHER = "IPNCM693.EXE"
DRIVER = "IPUSB693.DLL"
I9_PROBE = "I9PROBE.EXE"
LABEL = "CEProbe 6.93 / 05AC:12A8 / cvrwait-fix + periodic-idr + aud-pool + 400x240 + autostart0 / SD"
NETFLAGS = (*__import__("build_sd692").NETFLAGS, "-DNET693")


def edge264_objects(stage):
    """Compile ARMv5TE Stage-2 SWAR-optimized tvlabs/edge264 (-O3 + OPT690 + OPT692) for IPSD693.EXE ONLY."""
    out = Path(stage) / "edge264_arm693"
    out.mkdir(parents=True, exist_ok=True)
    e_src = ROOT / ".tools/edge264"
    shim = ROOT / "driver/iphone/edge264_wince"
    e_obj = out / "edge264.o"
    rt_obj = out / "edge264_rt_sd693.o"
    _compile_edge264_unit_v5(e_src / "src/edge264.c", e_obj, "-O3", [
        "-DEDGE264_SCALAR_ARMV5", "-DEDGE264_OPT690", "-DEDGE264_OPT692",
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
    i9probe = (card / I9_PROBE).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.93 embedded driver/helper mismatch")
    marker = marker_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB693.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll",
                      "edge264", "waveOut", "CreateThread", "PAIR684", "PAIR692", "CFG688", "MoveFileW", "DoNotPromptUser"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("Forbidden reference leaked into device.exe driver: " + forbidden)
    if "DoNotPromptUser".encode("utf-16le") in helper or "DoNotPromptUser".encode("ascii") in helper:
        raise ValueError("DoNotPromptUser must not be compiled into IPSD693.EXE")
    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD693.EXE unexpected DLL imports: {set(helper_imps.keys())}")
    launcher_imps = pe_imports(launcher)
    if set(launcher_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPNCM693.EXE unexpected DLL imports: {set(launcher_imps.keys())}")
    probe_imps = pe_imports(i9probe)
    if set(probe_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"I9PROBE.EXE unexpected DLL imports: {set(probe_imps.keys())}")
    for forbidden_probe in ("DeleteFileW", "MoveFileW", "RemoveDirectoryW", "RegSetValueExW", "RegDeleteKeyW"):
        if forbidden_probe in probe_imps["COREDLL.DLL"]:
            raise ValueError("I9PROBE.EXE must be strictly read-only on StaticStore: " + forbidden_probe)

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.93 SD", r"\Temp\IPSD693.EXE"]),
        (i9probe, ["CEProbe 6.93 Read-Only Probe (I9PROBE)", "cpuArmV6Simd=",
                   r"\StaticStore\I9", sd + "I9PROBE.TXT", "toolhelp.dll",
                   "IsProcessorFeaturePresent", "FOREGROUND_WINDOWS_1HZ"]),
        (helper, ["lwN688InfoAudioProfile=", "lwA688Cfg=", "lwN687InfoResMode=", "lwA687Cfg=",
                  "lwN684GopDrops=", "lwA684Cfg=",
                  "lwN683UsbReadSz=", "lwN683AudRxPkts=", "lwA683Menu=",
                  "画面分辨率：800×480（清晰）", "画面分辨率：640×384（均衡）",
                  "画面分辨率：480×288（流畅）", "画面分辨率：400×240（极速）",
                  "画面加速：标准画质（db=0）",
                  "自动开始 CarPlay：0 秒立即开始", "自动开始 CarPlay：3 秒倒计时（默认）",
                  "音频方案：A 有线PCM（推荐）", "音频方案：B 蓝牙音频（高帧率）",
                  "解码线程：主线程兼容（推荐）", "USB 传输块：16 KB（推荐）",
                  "测试车机喇叭（播放提示音）", "保持主机端数据线不动，仅插拔手机端",
                  "3 秒后自动等待插线", "开始连接 CarPlay", "继续 CarPlay", "断开返回主页", "停止并保存报告", "退出程序",
                  sd + "CP10.ID", sd + "QH00.TXT", sd + "PAIR692.DAT", sd + "PAIR684.DAT", sd + "CFG688.DAT", LABEL, r"\Temp\IPUSB693.DLL",
                  "USBInstallDriver", "USBUnInstallDriver", "usbd.dll",
                  "CEProbe_A4L_693_full", "CEProbe_A4L_693_vid", "CEProbe_A4L_693_aud",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "waveOutOpen", "CreateThread", "CeSetThreadPriority", "MoveFileW",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags="]),
        (driver, ["CEProbe_A4L_693_full", "CEProbe_A4L_693_vid", "CEProbe_A4L_693_aud"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data and text.encode("ascii") not in data:
                raise ValueError("Missing 6.93 marker: " + text)
    for stale in ("CEProbe 6.92 / ", "CEProbe_A4L_692_full", "CEProbe_A4L_692_vid", "CEProbe_A4L_692_aud",
                  "CEProbe 6.91 / ", "CEProbe_A4L_691_full", "CEProbe_A4L_691_vid", "CEProbe_A4L_691_aud",
                  "CEProbe 6.90 / ", "CEProbe_A4L_690_full", "CEProbe_A4L_690_vid", "CEProbe_A4L_690_aud",
                  "CEProbe 6.89 / ", "CEProbe_A4L_689_full", "CEProbe_A4L_689_vid", "CEProbe_A4L_689_aud",
                  "CEProbe 6.88 / ", "CEProbe_A4L_688_full", "CEProbe_A4L_688_vid", "CEProbe_A4L_688_aud",
                  "音频方案：B 兼容48kHz",
                  "解码线程：后台异步（推荐）", "USB 传输块：8 KB（推荐）",
                  "USB 传输块：32 KB（推荐）", "USB 传输块：32 KB",
                  r"\Temp\IPUSB692.DLL", r"\Temp\IPUSB691.DLL", r"\Temp\IPUSB690.DLL", r"\Temp\IPUSB689.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD692.EXE", "IPNCM692.EXE", "CEProbe 6.92 SD",
                  r"\Temp\IPSD691.EXE", "IPNCM691.EXE", "CEProbe 6.91 SD",
                  r"\Temp\IPSD690.EXE", "IPNCM690.EXE", "CEProbe 6.90 SD",
                  r"\Temp\IPSD689.EXE", "IPNCM689.EXE", "CEProbe 6.89 SD",
                  r"\Temp\IPSD688.EXE", "IPNCM688.EXE", "CEProbe 6.88 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Read-Encryption-Key",
                  b"Events-Salt", b"updateViewArea", b"forceKeyFrame",
                  b"audioBufferSize", b"setNightMode", b"keepAlivePort",
                  b"requestUI", b"reasonStr", b"hidSendReport", b"hidReport"):
        if token not in driver:
            raise ValueError("Missing 6.93 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER), digest(card / I9_PROBE)


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card693_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 694))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          *(f"-DNET{n}" for n in (650, 651, 655, 656, 657, 658, 664, 665, 667, *range(669, 694))),
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB693", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach", "USBInstallDriver", "USBUnInstallDriver"),
                    objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer693")
        e264_objs = edge264_objects(stage)
        media = ("-DLIVE12", "-DSD652", *(f"-DSD{n}" for n in range(655, 694)),
                 *flags, "-I", str(stage), "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD693", "-DUSB_CHILD", "-DFREESTANDING43_EXT_MEM", *media, *inc_flags,
                    folder=stage, src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper693")
        (stage / "helper693.h").rename(stage / "sd_helper693.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM693", *media, folder=card, src="probe/swap.c")
        build.build("I9PROBE", folder=card, src="probe/i9probe.c", writable=True)
        check_armv5te_only(stage / "I9PROBE.o")
        (card / "CP10.ID").write_bytes(marker_bytes())
        sd_hash, helper_hash, probe_hash = verify(stage)
        drv_hash = digest(stage / DRIVER)

        print("STAGE_DIR:", stage, flush=True)
        print("EXE_SHA256:", sd_hash)
        print("HELPER_SHA256:", helper_hash)
        print("DRIVER_SHA256:", drv_hash)
        print("I9PROBE_SHA256:", probe_hash)
        return stage
    finally:
        build.work = saved


def publish(stage):
    """Release only after a clean, staged QA run; never overwrite field logs."""
    stage = Path(stage).resolve()
    if stage.parent != BASE.resolve() or not stage.name.startswith("card693_"):
        raise ValueError("Expected private SD693 staging path")
    exe, helper, probe_h = verify(stage)
    dest = ROOT / "release/SD693"
    if dest.exists():
        raise FileExistsError("SD693 already exists; back it up instead of overwriting")
    env = dict(os.environ, SD693_QA_STAGE=str(stage), PYTHONDONTWRITEBYTECODE="1",
               SD684_ARCHIVE_REGRESSION="0")
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "-v", "test_sd693"],
                   check=True, cwd=ROOT, env=env)
    if verify(stage) != (exe, helper, probe_h):
        raise ValueError("Stage changed during verification")
    tmp = Path(tempfile.mkdtemp(dir=stage, prefix="verified_"))
    card = tmp / "CEProbe"
    card.mkdir()
    names = [SD_LAUNCHER, I9_PROBE, "CP10.ID"]
    for name in names:
        shutil.copyfile(stage / "CEProbe" / name, card / name)
    package = tmp / "CEProbe-SD693.zip"
    with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name in names:
            zf.write(card / name, "CEProbe/" + name)
    with zipfile.ZipFile(package) as zf:
        assert zf.namelist() == ["CEProbe/" + n for n in names]
        assert all(zf.read("CEProbe/" + n) == (card / n).read_bytes() for n in names)
    assert (digest(card / SD_LAUNCHER) == exe and
            digest(card / I9_PROBE) == probe_h and
            digest(card / "CP10.ID") == MARKER_SHA256)
    tmp.rename(dest)
    print("Published", dest, "ZIP_SHA256", digest(dest / package.name))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--release", action="store_true")
    args = cli.parse_args()
    out = make()
    if args.release:
        publish(out)
