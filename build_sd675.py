"""Build 6.75 R2 SD in a private staging directory. Pure offline build; no identity material; does not deploy to any drive."""
from pathlib import Path
import shutil
import tempfile
import zipfile

import build
from build_sd665 import arm_profile, dependencies, digest


ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/CEProbe/CP10.ID"
SD_HELPER = "IPSD675.EXE"
SD_LAUNCHER = "IPNCM675.EXE"
DRIVER = "IPUSB675.DLL"
LABEL = "CEProbe 6.75 / 05AC:12A8 / cfg6 NCM 3/4 timeline + screen-meta + full-duplex + p7b-keep + 60s / SD"
NETFLAGS = (*__import__("build_sd674").NETFLAGS, "-DNET675")


def network_objects(stage):
    src, units = dependencies()
    flags = ["-ffunction-sections", "-fdata-sections", *NETFLAGS,
             "-I", "net633", "-I", "net632", "-I", str(src / "include"),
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
        raise ValueError("6.75 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")
    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.75 SD", r"\Temp\IPSD675.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB675.DLL",
                  "CEProbe_A4L_675_timeline",
                  "lwS674Accepts=", "lwS674StopRelMs=",
                  "lwT675Flags=", "lwT675Setup1Ms=", "lwT675RecordMs=", "lwT675Setup2Ms=",
                  "lwT675CtrlEndKind=", "lwT675CtrlEndMs=", "lwT675ScrPostCtrlEndBytes=",
                  "lwT675ScrMaxRxGapMs=", "lwT675PartialOp=", "lwT675PartialStartMs=",
                  "lwT675UsbInPending673=", "lwT675UsbInDoneCount=", "lwT675UsbInDataCount=",
                  "lwT675UsbLastInDoneMs=", "lwT675UsbLastInDataMs=",
                  "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_675_timeline"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.75 marker: " + text)
    for stale in ("CEProbe 6.74 / ", "CEProbe_A4L_674_scrmeta", r"\Temp\IPUSB674.DLL",
                  "CEProbe 6.73 / ", "CEProbe_A4L_673_fulldup", r"\Temp\IPUSB673.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD674.EXE", "IPNCM674.EXE", "CEProbe 6.74 SD",
                  r"\Temp\IPSD673.EXE", "IPNCM673.EXE", "CEProbe 6.73 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    if b"application/pairing+tlv8" not in driver or b"320.17" not in driver:
        raise ValueError("Missing expected protocol strings in 6.75 driver")
    if b"eventPort" not in driver or b"timingPort" not in driver:
        raise ValueError("Missing SETUP Phase 1 bplist in 6.75 driver")
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card675_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 676))))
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
                          "-DNET672", "-DNET673", "-DNET674", "-DNET675",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB675", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer675")
        media = ("-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658",
                 "-DSD659", "-DSD660", "-DSD661", "-DSD662", "-DSD663", "-DSD664",
                 "-DSD665", "-DSD666", "-DSD667", "-DSD668", "-DSD669", "-DSD670",
                 "-DSD671", "-DSD672", "-DSD673", "-DSD674", "-DSD675",
                 *flags, "-I", str(stage))
        build.build("IPSD675", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear)
        build.embed(stage / SD_HELPER, "helper675")
        (stage / "helper675.h").rename(stage / "sd_helper675.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM675", *media, folder=card, src="probe/swap.c")
        shutil.copyfile(MARKER, card / "CP10.ID")
        sd_hash, helper_hash = verify(stage)
        drv_hash = digest(stage / DRIVER)

        # Stage independent R2 candidate to release/SD675_R2/ (never touching R1, old release dirs, or SD card)
        dest = ROOT / "release/SD675_R2"
        dest_card = dest / "CEProbe"
        dest_card.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(card / SD_LAUNCHER, dest_card / SD_LAUNCHER)
        shutil.copyfile(card / "CP10.ID", dest_card / "CP10.ID")
        zip_path = dest / "CEProbe-SD675-R2.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            zf.write(dest_card / SD_LAUNCHER, f"CEProbe/{SD_LAUNCHER}")
            zf.write(dest_card / "CP10.ID", "CEProbe/CP10.ID")
        # Verify ZIP contents match staged files byte-for-byte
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
        print("STAGE_DIR:", stage)
        return stage
    finally:
        build.work = saved


if __name__ == "__main__":
    make()
