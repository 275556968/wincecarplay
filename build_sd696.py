"""6.96 SD offline build. No drive access. Use --release to test and publish a fresh SD696."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from elftools.elf.elffile import ELFFile

import build
from build_sd665 import arm_profile, dependencies, digest
from build_sd680 import pe_imports
from build_sd687 import check_armv5te_only, EXPECTED_DLL_IMPORTS, MARKER_SHA256, marker_bytes


ROOT = build.root
BASE = ROOT / ".build"
SD_HELPER = "IPSD696.EXE"
SD_LAUNCHER = "IPNCM696.EXE"
DRIVER = "IPUSB696.DLL"
BOOT_EXE = "CEBOOT696.EXE"
LABEL = "CEProbe 6.96 / 05AC:12A8 / armv6-simd + boot-autostart + bt-default + pad-touch + cvr-2buf / SD"
NETFLAGS = (*__import__("build_sd695").NETFLAGS, "-DNET696")

_V6_BAD_PREFIXES = ("mcr", "mrc", "cdp", "ldc", "stc", "ldrex", "strex", "v", "fld", "fst")
_V6_BAD_EXACT = {
    "clrex", "movw", "movt", "ubfx", "sbfx", "bfi", "bfc", "rbit",
    "mls", "sdiv", "udiv", "dmb", "dsb", "isb",
}


def check_armv6_int_only(obj_path, legacy=False):
    """Fail build if ARMv6 edge264 object emits coprocessor/barrier/VFP/NEON/exclusive/ARMv7 instructions.

    Uses ELF mapping symbols ($a/$d/$t) so literal-pool data words inside .text* are skipped cleanly
    while 100% of executable ARM instruction ranges are checked.
    """
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    bad = {}
    v6_counts = {}
    with open(obj_path, "rb") as f:
        elf = ELFFile(f)
        symtab = elf.get_section_by_name(".symtab")
        by_sec = {}
        if symtab is not None:
            for s in symtab.iter_symbols():
                if s.name.startswith(("$a", "$d", "$t")):
                    idx = s["st_shndx"]
                    if isinstance(idx, int):
                        by_sec.setdefault(idx, []).append((s["st_value"], s.name[:2]))
        for i, sec in enumerate(elf.iter_sections()):
            if not (sec["sh_flags"] & 4) or sec["sh_size"] == 0:
                continue
            data = sec.data()
            sz = len(data)
            marks = sorted(by_sec.get(i, []))
            if not marks or marks[0][0] or any(k == '$t' for _,k in marks):
                raise ValueError('Unmapped ARM code '+sec.name)
            if not marks:
                ranges = [(0, sz)]
            else:
                ranges = []
                for k, (off, kind) in enumerate(marks):
                    end = marks[k + 1][0] if k + 1 < len(marks) else sz
                    if kind == "$a" and end > off:
                        ranges.append((off, end))
            for a, b in ranges:
                consumed = 0
                for ins in md.disasm(data[a:b], sec["sh_addr"] + a):
                    consumed += ins.size
                    m = ins.mnemonic.split(".")[0]
                    if m in ("usat", "uxtb16", "uxtab16", "sadd16", "ssub16", "clz", "pkhbt", "pkhtb", "rev", "usad8"):
                        v6_counts[m] = v6_counts.get(m, 0) + 1
                    if legacy and m.startswith(('rev','pkh','usat','ssat','sxt','uxt','uadd','sadd','ssub','sel','usad','smlad','umaal')):
                        raise ValueError((sec.name,ins.address,m))
                    if m.startswith(_V6_BAD_PREFIXES) or m in _V6_BAD_EXACT:
                        bad[m] = bad.get(m, 0) + 1
                if consumed != b-a:
                    raise ValueError((sec.name,a,b,consumed))
    if bad:
        raise ValueError(f"Forbidden coprocessor/VFP/exclusive/ARMv7 instructions in {obj_path}: {bad}")
    return v6_counts


def _compile_edge264_unit_v6(src, obj, opt_level, extra_flags):
    inc = build.zig.parent / "lib/include"
    cmd = [
        str(build.zig), "clang", "-target", "armv6-unknown-unknown-eabi", "-mfloat-abi=soft",
        "-DNDEBUG", "-isystem", str(inc), "-fno-signed-char",
        "-mcpu=arm1136j-s", "-marm", "-mno-unaligned-access", opt_level,
        "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-ffunction-sections", "-fdata-sections",
        "-DEDGE264_SKIP_DEBLOCK_VAR",
        "-Wno-unused-command-line-argument",
        *extra_flags, "-c", str(src), "-o", str(obj),
    ]
    subprocess.run(cmd, check=True)


def edge264_objects(stage):
    """Compile ARMv6 user-mode integer SIMD edge264 (EDGE264_OPT696) for IPSD696.EXE ONLY."""
    out = Path(stage) / "edge264_arm696"
    out.mkdir(parents=True, exist_ok=True)
    e_src = ROOT / ".tools/edge264"
    shim = ROOT / "driver/iphone/edge264_wince"
    e_obj = out / "edge264.o"
    rt_obj = out / "edge264_rt_sd696.o"
    _compile_edge264_unit_v6(e_src / "src/edge264.c", e_obj, "-O3", [
        "-DEDGE264_SCALAR_ARMV5", "-DEDGE264_OPT690", "-DEDGE264_OPT692", "-DEDGE264_OPT696",
        "-Wframe-larger-than=8192", "-Wno-unused-function", "-Wno-unused-parameter",
        "-Wno-unused-variable", "-Wno-initializer-overrides",
        "-I", str(shim), "-I", str(e_src), "-I", str(e_src / "src"),
    ])
    c_main = check_armv6_int_only(e_obj)
    if not c_main.get("usat") or not (c_main.get("uxtb16") or c_main.get("uxtab16")):
        raise ValueError(f"Expected ARMv6 SIMD instructions missing in edge264.o: {c_main}")
    _compile_edge264_unit_v6(shim / "edge264_rt.c", rt_obj, "-O3", [
        "-Wall", "-Werror", "-DEDGE264_RT_FAST_MEM", "-DEDGE264_RT_NO_IDIV", "-DEDGE264_OPT696", "-I", str(shim),
    ])
    c_rt = check_armv6_int_only(rt_obj)
    if not c_rt.get("clz"):
        raise ValueError(f"Expected hardware clz missing in edge264_rt_sd696.o: {c_rt}")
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
    boot = (folder / BOOT_EXE).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.96 embedded driver/helper mismatch")
    if not boot or helper.count(boot) != 1:
        raise ValueError("6.96 embedded CEBOOT696.EXE mismatch")
    if len(launcher) >= 2_000_000:
        raise ValueError(f"IPNCM696.EXE unexpectedly bloated: {len(launcher)} bytes")
    if len(boot) >= 65_536:
        raise ValueError(f"CEBOOT696.EXE unexpectedly bloated: {len(boot)} bytes")
    marker = marker_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")

    imps = pe_imports(driver)
    if set(imps.keys()) != {"COREDLL.DLL"} or imps["COREDLL.DLL"] != EXPECTED_DLL_IMPORTS:
        raise ValueError(f"IPUSB696.DLL imports drifted: {imps}")
    for forbidden in ("BHVidRenderer", "BHSurfMgr", "h264decdll",
                      "edge264", "waveOut", "CreateThread", "PAIR684", "PAIR692", "CFG688",
                      "MoveFileW", "DoNotPromptUser", "CEBOOT696", "iNAND", "Launch110"):
        if forbidden.encode("utf-16le") in driver or forbidden.encode("ascii") in driver:
            raise ValueError("Forbidden reference leaked into device.exe driver: " + forbidden)
    if "DoNotPromptUser".encode("utf-16le") in helper or "DoNotPromptUser".encode("ascii") in helper:
        raise ValueError("DoNotPromptUser must not be compiled into IPSD696.EXE")
    for tok in ("StaticStore\\I9\\CONFIG.INI", "StaticStore\\I9\\Navigator.ini"):
        if tok.encode("utf-16le") in helper or tok.encode("ascii") in helper:
            raise ValueError("IPSD696.EXE must never touch OEM config path: " + tok)
        if tok.encode("utf-16le") in boot or tok.encode("ascii") in boot:
            raise ValueError("CEBOOT696.EXE must never touch OEM config path: " + tok)

    helper_imps = pe_imports(helper)
    if set(helper_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPSD696.EXE unexpected DLL imports: {set(helper_imps.keys())}")
    launcher_imps = pe_imports(launcher)
    if set(launcher_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"IPNCM696.EXE unexpected DLL imports: {set(launcher_imps.keys())}")
    boot_imps = pe_imports(boot)
    if set(boot_imps.keys()) != {"COREDLL.DLL"}:
        raise ValueError(f"CEBOOT696.EXE unexpected DLL imports: {set(boot_imps.keys())}")
    for required in ("SignalStarted", "Roadrover Manager", "MAGR",
                     r"\Storage Card\CEProbe\IPNCM696.EXE", r"\Storage Card\CEProbe\CP10.ID"):
        if required.encode("utf-16le") not in boot:
            raise ValueError("Missing CEBOOT696 marker: " + required)
    for forbidden in ("StaticStore", "RegSetValue", "RegDeleteValue", "WriteFile", "MessageBoxW"):
        if forbidden.encode("utf-16le") in boot or forbidden.encode("ascii") in boot:
            raise ValueError("Forbidden marker in CEBOOT696.EXE: " + forbidden)

    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.96 SD", r"\Temp\IPSD696.EXE"]),
        (helper, ["lwN688InfoAudioProfile=", "lwA688Cfg=", "lwN687InfoResMode=", "lwA687Cfg=",
                  "lwN684GopDrops=", "lwA684Cfg=",
                  "lwN683UsbReadSz=", "lwN683AudRxPkts=", "lwA683Menu=",
                  "lwA696Boot=", "lwI696Pad=",
                  "6.96  ·  400×240  ·  SD",
                  "画面分辨率：800×480（清晰）", "画面分辨率：640×384（均衡）",
                  "画面分辨率：480×288（流畅）", "画面分辨率：400×240（极速）",
                  "点火自启：已登记（点此移除）",
                  "后台待命（插线/蓝牙键）：开启",
                  "点火自启：未登记（点此安装）",
                  "音频方案：B 蓝牙音频（默认高帧率）", "音频方案：A 有线PCM",
                  r"\iNAND\CEBOOT696.EXE", "Launch110", "Depend110",
                  "RegSetValueExW", "RegDeleteValueW", "RegFlushKey",
                  "CISWnd", "CIS Bluetooth", "Roadrover Manager", "MAGR",
                  "USB 传输块：16 KB（推荐）",
                  sd + "CP10.ID", sd + "QH00.TXT", sd + "PAIR692.DAT", sd + "PAIR684.DAT", sd + "CFG688.DAT",
                  LABEL, r"\Temp\IPUSB696.DLL",
                  "CEProbe_A4L_696_full", "CEProbe_A4L_696_vid", "CEProbe_A4L_696_aud",
                  "lwS674Accepts=", "lwT675Flags=", "lwD676Flags=",
                  "lwC678Flags=", "lwN680Flags=", "lwV680Flags="]),
        (driver, ["CEProbe_A4L_696_full", "CEProbe_A4L_696_vid", "CEProbe_A4L_696_aud"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data and text.encode("ascii") not in data:
                raise ValueError("Missing 6.96 marker: " + text)
    for stale in ("CEProbe 6.95 / ", "CEProbe_A4L_695_full", "CEProbe_A4L_695_vid", "CEProbe_A4L_695_aud",
                  "CEProbe 6.94 / ", "CEProbe_A4L_694_full", "CEProbe_A4L_694_vid", "CEProbe_A4L_694_aud",
                  "CEProbe 6.93 / ", "CEProbe_A4L_693_full", "CEProbe_A4L_693_vid", "CEProbe_A4L_693_aud",
                  "6.95  ·  400×240  ·  SD",
                  "6.94  ·  400×240  ·  SD",
                  "6.93  ·  400×240  ·  SD",
                  "音频方案：A 有线PCM（推荐）",
                  "解码线程：后台异步",
                  r"\Temp\IPUSB695.DLL", r"\Temp\IPUSB694.DLL", r"\Temp\IPUSB693.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD695.EXE", "IPNCM695.EXE", "CEProbe 6.95 SD",
                  r"\Temp\IPSD694.EXE", "IPNCM694.EXE", "CEProbe 6.94 SD",
                  r"\Temp\IPSD693.EXE", "IPNCM693.EXE", "CEProbe 6.93 SD",
                  "请先停车并退出音乐和电影", "发现同版临时程序"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker/dialog: " + stale)
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card696_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 697))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          *(f"-DNET{n}" for n in (650, 651, 655, 656, 657, 658, 664, 665, 667, *range(669, 697))),
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB696", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach", "USBInstallDriver", "USBUnInstallDriver"),
                    objects=bear + objects, writable=True)
        check_armv6_int_only(stage / "IPUSB696.o", True)
        build.embed(stage / DRIVER, "observer696")

        build.build("CEBOOT696", folder=stage, src="probe/ceboot696.c")
        check_armv5te_only(stage / "CEBOOT696.o")
        build.embed(stage / BOOT_EXE, "ceboot696")

        e264_objs = edge264_objects(stage)
        media = ("-DLIVE12", "-DSD652", *(f"-DSD{n}" for n in range(655, 697)),
                 *flags, "-I", str(stage), "-I", str(ROOT / ".tools/edge264"))
        build.build("IPSD696", "-DUSB_CHILD", "-DFREESTANDING43_EXT_MEM", *media, *inc_flags,
                    folder=stage, src="probe/swap.c", objects=bear + e264_objs, writable=True)
        build.embed(stage / SD_HELPER, "helper696")
        (stage / "helper696.h").rename(stage / "sd_helper696.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM696", *media, folder=card, src="probe/swap.c")
        check_armv6_int_only(stage / "IPNCM696.o", True)
        (card / "CP10.ID").write_bytes(marker_bytes())
        sd_hash, helper_hash = verify(stage)
        drv_hash = digest(stage / DRIVER)
        boot_hash = digest(stage / BOOT_EXE)

        print("STAGE_DIR:", stage, flush=True)
        print("EXE_SHA256:", sd_hash)
        print("HELPER_SHA256:", helper_hash)
        print("DRIVER_SHA256:", drv_hash)
        print("BOOT_SHA256:", boot_hash)
        return stage
    finally:
        build.work = saved


def publish(stage):
    """Release only after a clean, staged QA run; never overwrite field logs."""
    stage = Path(stage).resolve()
    if stage.parent != BASE.resolve() or not stage.name.startswith("card696_"):
        raise ValueError("Expected private SD696 staging path")
    exe, helper = verify(stage)
    dest = ROOT / "release/SD696"
    if dest.exists():
        raise FileExistsError("SD696 already exists; back it up instead of overwriting")
    env = dict(os.environ, SD696_QA_STAGE=str(stage), PYTHONDONTWRITEBYTECODE="1",
               SD684_ARCHIVE_REGRESSION="0")
    subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "unittest", "-v", "test_sd696"],
                   check=True, cwd=ROOT, env=env)
    if verify(stage) != (exe, helper):
        raise ValueError("Stage changed during verification")
    tmp = Path(tempfile.mkdtemp(dir=stage, prefix="verified_"))
    card = tmp / "CEProbe"
    card.mkdir()
    names = [SD_LAUNCHER, "CP10.ID"]
    for name in names:
        shutil.copyfile(stage / "CEProbe" / name, card / name)
    package = tmp / "CEProbe-SD696.zip"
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

