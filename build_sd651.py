"""Build isolated 6.51 Config 6 + fe80::2 + immediate ND6 + M4 MFi PS-Msg04 pair-setup for SD.

Reuse the verified 6.39 BearSSL objects and lwIP cache; compile BearSSL ChaCha20/Poly1305,
net633/pair649.c and net633/port.c with NET650 and NET651.
All 6.51 changes are guarded by NET651/NEXT651/SD651, so 6.39 through 6.50 stay unchanged.
"""
from pathlib import Path
import hashlib
import shutil
import tempfile

import build
from build_pair46 import flags637, inc_flags
from net632.deps import src as lwip_src, units as lwip_units

ROOT = build.root
BASE = ROOT / ".build"
BEAR_SRC = BASE / "bear46/bearssl-0.6"
MARKER = ROOT / "release/CEProbe/CP10.ID"
DRIVER = BASE / "IPUSB651.DLL"
SD_HELPER = "IPSD651.EXE"
SD_LAUNCHER = "IPNCM651.EXE"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def verify(folder):
    folder = Path(folder)
    helper = (folder / SD_HELPER).read_bytes()
    card = folder / "CEProbe"
    launcher = (card / SD_LAUNCHER).read_bytes()
    driver = DRIVER.read_bytes()
    if helper.count(driver) != 1:
        raise ValueError("SD helper must embed the exact NEXT651 driver")
    if launcher.count(helper) != 1:
        raise ValueError("SD launcher/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong media marker")
    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.51 SD"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", "cfg6 NCM 3/4 m4-mfi+pair-setup / SD",
                  "lwS645Armed=", "lwN646InTry=", "lwN646Restate=",
                  "lwN647FirstEth=", "lwN647V4Mdns=",
                  "lwN648LastRxMs=", "lwN648PostAccBlocks=", "lwN648FirstPath=",
                  "lwN649ReqCount=", "lwN649M2Sent=", "lwN649M4Sent=", "lwN649M6Sent=", "lwN649PvSeen=",
                  "lwN651M1Method=", "lwN651M4MfiSent=", "lwN651M4Len=", "lwN651PostM4Bytes=",
                  "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing SD media string: " + text)
    for stale in ("\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("USB-only helper path or instruction: " + stale)
    if "CEProbe 6.39 SD".encode("utf-16le") in launcher:
        raise ValueError("Old launcher caption embedded")
    if b"AppleTV14,1" in driver:
        raise ValueError("AppleTV14,1 companion-link spoof must not be embedded in 6.51 driver")
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


def make():
    if not (BASE / "lwip632.tar.gz").is_file():
        raise FileNotFoundError("The existing verified lwIP cache is required")
    bear_objects = sorted((BASE / "bear46").glob("*.o"))
    if len(bear_objects) < 90:
        raise FileNotFoundError("Missing BearSSL objects; prepare the 6.39 baseline")
    if not (ROOT / "net633/port.c").is_file() or not (ROOT / "net633/pair649.c").is_file():
        raise FileNotFoundError("Missing network transport or pair649 source")

    flags = flags637() + (
        "-DNEXT640", "-DNEXT642", "-DNEXT643", "-DNEXT644", "-DNEXT645",
        "-DNEXT646", "-DNEXT647", "-DNEXT648", "-DNEXT649", "-DNEXT650", "-DNEXT651",
    )
    lwflags = [
        "-ffunction-sections", "-fdata-sections",
        "-DNET640", "-DNET642", "-DNET644", "-DNET645", "-DNET647", "-DNET648", "-DNET649", "-DNET650", "-DNET651",
        "-I", "net633", "-I", "net632", "-I", str(lwip_src / "include"),
    ]
    pairflags = [
        "-ffunction-sections", "-fdata-sections",
        "-DNET650", "-DNET651",
        "-I", "net633",
        "-I", str(BEAR_SRC / "inc"),
        "-I", str(BEAR_SRC / "src"),
    ]
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card651_"))
    lwdir = stage / "lwip_objects"
    lwdir.mkdir()
    saved = build.work
    try:
        lwobjs = []
        for unit in [lwip_src / "netif/ethernet.c",
                     *[lwip_src / "core" / (x + ".c") for x in lwip_units]]:
            obj = lwdir / (unit.stem + ".o")
            build.compile_arm(unit, obj, *lwflags)
            lwobjs.append(obj)
        for src_path in (
            BEAR_SRC / "src/symcipher/chacha20_ct.c",
            BEAR_SRC / "src/symcipher/poly1305_ctmul32.c",
            ROOT / "net633/pair649.c",
        ):
            obj = lwdir / (src_path.stem + ".o")
            build.compile_arm(src_path, obj, *pairflags)
            lwobjs.append(obj)
        port = lwdir / "port.o"
        build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
        lwobjs.append(port)

        build.work = BASE
        build.build("IPUSB651", *flags, *inc_flags, folder=BASE,
                    src="driver/iphone/live.c", exports=("USBDeviceAttach",),
                    objects=bear_objects + lwobjs, writable=True)
        build.embed(BASE / "IPUSB651.DLL", "observer651")
        build.build("IPRUN651", "-DUSB_CHILD", "-DLIVE12", *flags, *inc_flags,
                    folder=BASE, src="probe/swap.c", objects=bear_objects)
        build.embed(BASE / "IPRUN651.EXE", "helper651")

        build.work = stage
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPSD651", "-DUSB_CHILD", "-DLIVE12", "-DSD651", *flags,
                    *inc_flags, folder=stage, src="probe/swap.c", objects=bear_objects)
        build.embed(stage / SD_HELPER, "helper651")
        (stage / "helper651.h").rename(stage / "sd_helper651.h")
        build.build("IPNCM651", "-DLIVE12", "-DSD651", *flags, "-I", str(stage),
                    folder=card, src="probe/swap.c")
        shutil.copyfile(MARKER, card / "CP10.ID")
        (card / "mfi-identity").mkdir()
        sd_hash, helper_hash = verify(stage)
        print("SD SHA256:", sd_hash)
        print("HELPER SHA256:", helper_hash)
        print("DRIVER SHA256:", digest(DRIVER))
        print("SD_STAGE:", stage)
        return stage
    finally:
        build.work = saved


if __name__ == "__main__":
    make()
