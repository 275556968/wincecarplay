"""Build 6.60 SD in a private staging directory. Does not deploy to any drive."""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import shutil
import subprocess
import tempfile

import build

ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/CEProbe/CP10.ID"
SD_HELPER = "IPSD660.EXE"
SD_LAUNCHER = "IPNCM660.EXE"
DRIVER = "IPUSB660.DLL"
LABEL = "CEProbe 6.60 / 05AC:12A8 / cfg6 NCM 3/4 peer-first ND + TCP timeline + 60s / SD"
NETFLAGS = ("-DNET640", "-DNET642", "-DNET644", "-DNET645",
            "-DNET647", "-DNET648", "-DNET650", "-DNET652",
            "-DNET653", "-DNET654", "-DNET655", "-DNET656", "-DNET657", "-DNET658", "-DNET660")


def digest(file):
    return hashlib.sha256(Path(file).read_bytes()).hexdigest()


def verify(folder):
    folder = Path(folder)
    card = folder / "CEProbe"
    helper = (folder / SD_HELPER).read_bytes()
    launcher = (card / SD_LAUNCHER).read_bytes()
    driver = (folder / DRIVER).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.60 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")
    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.60 SD", r"\Temp\IPSD660.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB660.DLL",
                  "CEProbe_A4L_660_peerfirst", "lwS645Armed=", "lwN648TcpMaxPay=",
                  "lwN651PostM4Bytes=", "lwN652Short=", "lwN653GenLen=",
                  "lwN654PostNo=", "lwN655PvM1Seen=", "lwN655HapActive=",
                  "lwN656M1Cseq=", "lwN656PvM4Acked=", "lwN656AuthSetupSeen=",
                  "lwN657M6SeqEnd=", "lwN657LiveWndStop=", "lwN657M1Ct=",
                  "lwN658M1Proto=", "lwN658PvM1Proto=", "lwN658M1HdrMask2=",
                  "lwN658PvM1HdrMask2=", "lwN658PvM3HdrMask2=", "lwN658M1UnkHdrs=",
                  "lwN658AuthSetupMode=", "lwN658AuthSetupResp=", "lwN658PostM4First2=",
                  "lwN658PostM4Plain=", "lwN658PostM4BytesRaw=", "lwN658WindowMs=",
                  "lwN660Mode=", "lwN660Skip=", "lwN660First6=", "lwN660NaFullMs=",
                  "lwN660PreSyn6=", "lwN660SaQ=", "lwN660Sa2Ms=", "lwN660AckMs=",
                  "lwN660SynAtAccept=", "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_660_peerfirst"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.60 marker: " + text)
    for stale in ("CEProbe 6.59 / ", "CEProbe_A4L_659_single0x4301", r"\Temp\IPUSB659.DLL",
                  "CEProbe 6.58 / ", "CEProbe_A4L_658_auth60", r"\Temp\IPUSB658.DLL",
                  "CEProbe 6.57 / ", "CEProbe_A4L_657_livewnd", r"\Temp\IPUSB657.DLL",
                  "CEProbe 6.56 / ", "CEProbe_A4L_656_postm4", r"\Temp\IPUSB656.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper: " + stale)
    if b"AppleTV14,1" in driver:
        raise ValueError("Legacy companion response present")
    return digest(card / SD_LAUNCHER), digest(folder / SD_HELPER)


def dependencies():
    if not (BASE / "lwip632.tar.gz").is_file():
        raise FileNotFoundError("An existing verified lwIP cache is required")
    from net632.deps import src, units
    return src, units


def network_objects(stage, *, diagnostic_only=False):
    src, units = dependencies()
    flags = ["-ffunction-sections", "-fdata-sections", *NETFLAGS,
             "-I", "net633", "-I", "net632", "-I", str(src / "include")]
    if diagnostic_only:
        # Standalone transport tests have no RTSP callbacks.
        flags = [f for f in flags if f not in ("-DNET655", "-DNET656", "-DNET657", "-DNET658")]
    else:
        flags.extend(["-DNET649", "-DNET651"])
    out = stage / "lwip_objects"
    out.mkdir()
    objects = []
    for file in (src / "netif/ethernet.c", *(src / "core" / (x + ".c") for x in units)):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, *flags)
        objects.append(obj)
    return objects, flags


@contextmanager
def arm_profile():
    """Match the compiler path that reproduces the actual 6.52-6.59 SD releases."""
    old = build._use_clang_fallback
    try:
        build._use_clang_fallback = True
        yield
    finally:
        build._use_clang_fallback = old


@arm_profile()
def make():
    if not __debug__:
        raise RuntimeError("Assertions required")
    bear = sorted((BASE / "bear46").glob("*.o"))
    if len(bear) < 90:
        raise FileNotFoundError("Existing 6.51 build cache required")
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card660_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 661))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB660", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer660")
        media = ("-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658", "-DSD659", "-DSD660", *flags, "-I", str(stage))
        build.build("IPSD660", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear)
        build.embed(stage / SD_HELPER, "helper660")
        (stage / "helper660.h").rename(stage / "sd_helper660.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM660", *media, folder=card, src="probe/swap.c")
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
    try:
        make()
    except subprocess.CalledProcessError as error:
        if error.stderr:
            print(error.stderr)
        raise
