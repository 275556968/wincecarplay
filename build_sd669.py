"""Build 6.69 SD in a private staging directory. Does not deploy to any drive."""
from pathlib import Path
import shutil
import tempfile

import build
from build_sd665 import arm_profile, dependencies, digest


ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/CEProbe/CP10.ID"
SD_HELPER = "IPSD669.EXE"
SD_LAUNCHER = "IPNCM669.EXE"
DRIVER = "IPUSB669.DLL"
LABEL = "CEProbe 6.69 / 05AC:12A8 / cfg6 NCM 3/4 proto-align + auth-sap + info + 60s / SD"
NETFLAGS = (*__import__("build_sd667").NETFLAGS, "-DNET669")


def network_objects(stage):
    src, units = dependencies()
    flags = ["-ffunction-sections", "-fdata-sections", *NETFLAGS,
             "-I", "net633", "-I", "net632", "-I", str(src / "include"),
             "-DNET649", "-DNET651"]
    out = stage / "lwip_objects"
    out.mkdir()
    objects = []
    for file in (src / "netif/ethernet.c", *(src / "core" / (x + ".c") for x in units)):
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
        raise ValueError("6.69 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")
    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.69 SD", r"\Temp\IPSD669.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB669.DLL",
                  "CEProbe_A4L_669_protoalign",
                  "trace668Starts=", " trace668Lost=", "A68 at=", "N68 at=",
                  "trace668LastCtrlAt=", "trace668Nd=", "trace668NdLost=",
                  "trace666Polls=", "trace666Sends=", "trace666Lost=", "P66 ", "S66 ",
                  "lwN667GenMs=", "lwN667WriteMs=", "lwN667AckDoneMs=",
                  "lwS645Armed=", "lwN648TcpMaxPay=", "lwN651PostM4Bytes=",
                  "lwN652Short=", "lwN653GenLen=", "lwN654PostNo=",
                  "lwN655PvM1Seen=", "lwN656M1Cseq=", "lwN657M6SeqEnd=",
                  "lwN658WindowMs=", "lwN660Mode=", "lw61Ns0Ms=",
                  "lw62Sa0F=", "lw63P6=", "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_669_protoalign"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.69 marker: " + text)
    for stale in ("CEProbe 6.68 / ", "CEProbe_A4L_668_startupstate", r"\Temp\IPUSB668.DLL",
                  "CEProbe 6.67 / ", "CEProbe_A4L_667_m4trace", r"\Temp\IPUSB667.DLL",
                  "CEProbe 6.66 / ", "CEProbe_A4L_666_starttrace", r"\Temp\IPUSB666.DLL",
                  "CEProbe 6.65 / ", "CEProbe_A4L_665_asyncm3", r"\Temp\IPUSB665.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    for stale in (r"\Temp\IPSD668.EXE", "IPNCM668.EXE", "CEProbe 6.68 SD",
                  r"\Temp\IPSD667.EXE", "IPNCM667.EXE", "CEProbe 6.67 SD"):
        if stale.encode("utf-16le") in launcher:
            raise ValueError("Unexpected previous launcher marker: " + stale)
    if b"AppleTV14,1" in driver:
        raise ValueError("Legacy companion response present")
    if b"application/pairing+tlv8" not in driver:
        raise ValueError("Missing application/pairing+tlv8 in 6.69 driver")
    if b"AirPlay/950.7.1" in driver:
        raise ValueError("Legacy Server: AirPlay/950.7.1 still in 6.69 driver")
    if b"320.17" not in driver:
        raise ValueError("Missing 320.17 sourceVersion in 6.69 driver")
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card669_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 670))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
                          "-DNET664", "-DNET665", "-DNET667", "-DNET669",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB669", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer669")
        media = ("-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658",
                 "-DSD659", "-DSD660", "-DSD661", "-DSD662", "-DSD663", "-DSD664",
                 "-DSD665", "-DSD666", "-DSD667", "-DSD668", "-DSD669", *flags, "-I", str(stage))
        build.build("IPSD669", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear)
        build.embed(stage / SD_HELPER, "helper669")
        (stage / "helper669.h").rename(stage / "sd_helper669.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM669", *media, folder=card, src="probe/swap.c")
        shutil.copyfile(MARKER, card / "CP10.ID")
        sd_hash, helper_hash = verify(stage)
        print("SD SHA256:", sd_hash)
        print("HELPER SHA256:", helper_hash)
        print("DRIVER SHA256:", digest(stage / DRIVER))
        print("SD_STAGE:", stage)
        return stage
    finally:
        build.work = saved


if __name__ == "__main__":
    make()
