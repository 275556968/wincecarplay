"""6.89 SD offline build. No drive access. Use --release to test and publish a fresh SD689."""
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
from build_sd687 import EXPECTED_DLL_IMPORTS, MARKER_SHA256, marker_bytes
from build_sd688 import edge264_objects


ROOT = build.root
BASE = ROOT / ".build"
SD_HELPER = "IPSD689.EXE"
SD_LAUNCHER = "IPNCM689.EXE"
DRIVER = "IPUSB689.DLL"
LABEL = "CEProbe 6.89 / 05AC:12A8 / zero-drop-ring + smooth-audio + bt-mode / SD"
NETFLAGS = (*__import__("build_sd688").NETFLAGS, "-DNET689")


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
        raise ValueError("6.89 embedded driver/helper mismatch")
    marker = marker_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB689.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll",
                      "edge264", "waveOut", "CreateThread", "PAIR684", "CFG688", "MoveFileW", "DoNotPromptUser"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("Forbidden reference leaked into device.exe driver: " + forbidden)
    if "DoNotPromptUser".encode("utf-16le") in helper or "DoNotPromptUser".encode("ascii") in helper:
        raise ValueError("DoNotPromptUser must not be compiled into IPSD689.EXE")
    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD689.EXE unexpected DLL imports: {set(helper_imps.keys())}")
    launcher_imps = pe_imports(launcher)
    if set(launcher_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPNCM689.EXE unexpected DLL imports: {set(launcher_imps.keys())}")

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.89 SD", r"\Temp\IPSD689.EXE"]),
        (helper, ["lwN688InfoAudioProfile=", "lwA688Cfg=", "lwN687InfoResMode=", "lwA687Cfg=",
                  "lwN684GopDrops=", "lwA684Cfg=",
                  "lwN683UsbReadSz=", "lwN683AudRxPkts=", "lwA683Menu=",
                  "画面分辨率：800×480（清晰）", "画面分辨率：640×384（均衡）", "画面分辨率：480×288（极速）",
                  "音频方案：A 有线PCM（推荐）", "音频方案：B 蓝牙音频（高帧率）",
                  "测试车机喇叭（播放提示音）", "保持主机端数据线不动，仅插拔手机端",
                  "1.5 秒后自动等待插线", "开始连接 CarPlay", "继续 CarPlay", "断开返回主页", "停止并保存报告", "退出程序",
                  sd + "CP10.ID", sd + "QH00.TXT", sd + "PAIR684.DAT", sd + "CFG688.DAT", LABEL, r"\Temp\IPUSB689.DLL",
                  "USBInstallDriver", "USBUnInstallDriver", "usbd.dll",
                  "CEProbe_A4L_689_full", "CEProbe_A4L_689_vid", "CEProbe_A4L_689_aud",
                  r"\StaticStore\I9\BHVidRenderer.dll",
                  r"\StaticStore\I9\BHSurfMgr.dll",
                  r"\StaticStore\I9\Filters\h264decdll.dll",
                  "waveOutOpen", "CreateThread", "CeSetThreadPriority", "MoveFileW",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags="]),
        (driver, ["CEProbe_A4L_689_full", "CEProbe_A4L_689_vid", "CEProbe_A4L_689_aud"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data and text.encode("ascii") not in data:
                raise ValueError("Missing 6.89 marker: " + text)
    for stale in ("CEProbe 6.88 / ", "CEProbe_A4L_688_full", "CEProbe_A4L_688_vid", "CEProbe_A4L_688_aud",
                  "音频方案：B 兼容48kHz",
                  "CEProbe 6.87 / ", "CEProbe_A4L_687_full", "CEProbe_A4L_687_vid", "CEProbe_A4L_687_aud",
                  r"\Temp\IPUSB688.DLL", r"\Temp\IPUSB687.DLL", r"\Temp\IPUSB686.DLL", r"\Temp\IPUSB683.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD688.EXE", "IPNCM688.EXE", "CEProbe 6.88 SD",
                  r"\Temp\IPSD687.EXE", "IPNCM687.EXE", "CEProbe 6.87 SD",
                  r"\Temp\IPSD686.EXE", "IPNCM686.EXE", "CEProbe 6.86 SD",
                  r"\Temp\IPSD685.EXE", "IPNCM685.EXE", "CEProbe 6.85 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    for token in (b"DataStream-Output-Encryption-Key", b"DataStream-Salt",
                  b"Events-Write-Encryption-Key", b"Events-Read-Encryption-Key",
                  b"Events-Salt", b"updateViewArea", b"forceKeyFrame",
                  b"audioBufferSize", b"setNightMode", b"keepAlivePort",
                  b"requestUI", b"reasonStr", b"hidSendReport", b"hidReport"):
        if token not in driver:
            raise ValueError("Missing 6.89 protocol string in driver: " + token.decode())
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card689_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 690))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          *(f"-DNET{n}" for n in (650, 651, 655, 656, 657, 658, 664, 665, 667, *range(669, 690))),
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB689", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach", "USBInstallDriver", "USBUnInstallDriver"),
                    objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer689")
        e264_objs = edge264_objects(stage)
        media = ("-DLIVE12", "-DSD652", *(f"-DSD{n}" for n in range(655, 690)),
                 *flags, "-I", str(stage), "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD689", "-DUSB_CHILD", "-DFREESTANDING43_EXT_MEM", *media, *inc_flags,
                    folder=stage, src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper689")
        (stage / "helper689.h").rename(stage / "sd_helper689.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM689", *media, folder=card, src="probe/swap.c")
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
    if stage.parent != BASE.resolve() or not stage.name.startswith("card689_"):
        raise ValueError("Expected private SD689 staging path")
    exe, helper = verify(stage)
    dest = ROOT / "release/SD689"
    if dest.exists():
        raise FileExistsError("SD689 already exists; back it up instead of overwriting")
    env = dict(os.environ, SD689_QA_STAGE=str(stage), PYTHONDONTWRITEBYTECODE="1",
               SD684_ARCHIVE_REGRESSION="0")
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "-v", "test_sd689"],
                   check=True, cwd=ROOT, env=env)
    if verify(stage) != (exe, helper):
        raise ValueError("Stage changed during verification")
    tmp = Path(tempfile.mkdtemp(dir=stage, prefix="verified_"))
    card = tmp / "CEProbe"
    card.mkdir()
    names = [SD_LAUNCHER, "CP10.ID"]
    for name in names:
        shutil.copyfile(stage / "CEProbe" / name, card / name)
    package = tmp / "CEProbe-SD689.zip"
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
