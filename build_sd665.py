"""Build 6.65 SD in a private staging directory. Does not deploy to any drive."""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import shutil
import tempfile

import build

ROOT = build.root
BASE = ROOT / ".build"
MARKER = ROOT / "release/CEProbe/CP10.ID"
SD_HELPER = "IPSD665.EXE"
SD_LAUNCHER = "IPNCM665.EXE"
DRIVER = "IPUSB665.DLL"
LABEL = "CEProbe 6.65 / 05AC:12A8 / cfg6 NCM 3/4 async-m3 + pre-srp + 60s / SD"
NETFLAGS = ("-DNET640", "-DNET642", "-DNET644", "-DNET645",
            "-DNET647", "-DNET648", "-DNET650", "-DNET652",
            "-DNET653", "-DNET654", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
            "-DNET660", "-DNET661", "-DNET662", "-DNET663", "-DNET664", "-DNET665")


def digest(file):
    return hashlib.sha256(Path(file).read_bytes()).hexdigest()


def verify(folder):
    folder = Path(folder)
    card = folder / "CEProbe"
    helper = (folder / SD_HELPER).read_bytes()
    launcher = (card / SD_LAUNCHER).read_bytes()
    driver = (folder / DRIVER).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.65 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")
    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.65 SD", r"\Temp\IPSD665.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB665.DLL",
                  "CEProbe_A4L_665_asyncm3", "lwS645Armed=", "lwN648TcpMaxPay=",
                  "lwN651PostM4Bytes=", "lwN652Short=", "lwN653GenLen=",
                  "lwN654PostNo=", "lwN655PvM1Seen=", "lwN655HapActive=",
                  "lwN656M1Cseq=", "lwN656PvM4Acked=", "lwN656AuthSetupSeen=",
                  "lwN657M6SeqEnd=", "lwN657LiveWndStop=", "lwN657M1Ct=",
                  "lwN658M1Proto=", "lwN658PvM1Proto=", "lwN658WindowMs=",
                  "lwN660Mode=", "lwN660Skip=", "lwN660First6=", "lwN660NaFullMs=",
                  "lw61Ns0Ms=", "lw61Ns0F=", "lw61Ns0Opt=", "lw61Ns0NaMs=",
                  "lw61PostAppRx=", "lw61PostF=",
                  "lw62Sa0F=", "lw62Sa1F=", "lw62Sa2F=", "lw62Sa2Ms=",
                  "lw62InGapMax=", "lw62InCnt=", "lw62RxCat=", "lw62WinMs=",
                  "lw62TcpAny=", "lw62TcpMatch=", "lw62AckCand=", "lw62AckIn=",
                  "lw62AckMs=", "lw62TcpFlg=", "lw62AckF=", "lw62OutCnt=",
                  "lw63P6=", "lw63Tcp7k=", "lw63TcpO=", "lw63Mdns=",
                  "lw63UdpO=", "lw63Ns=", "lw63Mld=", "lw63IcmpO=",
                  "lw63Rs=", "lw63Ra=", "lw63Frag=", "lw63Hop=",
                  "lw63Other=", "lw63FirstK=", "lw63LastMs=", "lw63KindMask=",
                  "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_665_asyncm3"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.65 marker: " + text)
    for stale in ("CEProbe 6.64 / ", "CEProbe_A4L_664_presrp", r"\Temp\IPUSB664.DLL",
                  "CEProbe 6.63 / ", "CEProbe_A4L_663_postcls", r"\Temp\IPUSB663.DLL",
                  "CEProbe 6.62 / ", "CEProbe_A4L_662_synwin", r"\Temp\IPUSB662.DLL",
                  "CEProbe 6.61 / ", "CEProbe_A4L_661_nsdiag", r"\Temp\IPUSB661.DLL",
                  "CEProbe 6.60 / ", "CEProbe_A4L_660_peerfirst", r"\Temp\IPUSB660.DLL",
                  "CEProbe 6.59 / ", "CEProbe_A4L_659_single0x4301", r"\Temp\IPUSB659.DLL",
                  "CEProbe 6.58 / ", "CEProbe_A4L_658_auth60", r"\Temp\IPUSB658.DLL",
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
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card665_"))
    objects, lwflags = network_objects(stage)
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 666))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/ec/ec_c25519_m31.c",
                 lib / "src/symcipher/chacha20_ct.c",
                 lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          "-DNET650", "-DNET651", "-DNET655", "-DNET656", "-DNET657", "-DNET658",
                          "-DNET664", "-DNET665",
                          "-I", "net633", "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB665", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear + objects, writable=True)
        build.embed(stage / DRIVER, "observer665")
        media = ("-DLIVE12", "-DSD652", "-DSD655", "-DSD656", "-DSD657", "-DSD658",
                 "-DSD659", "-DSD660", "-DSD661", "-DSD662", "-DSD663", "-DSD664", "-DSD665",
                 *flags, "-I", str(stage))
        build.build("IPSD665", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear)
        build.embed(stage / SD_HELPER, "helper665")
        (stage / "helper665.h").rename(stage / "sd_helper665.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM665", *media, folder=card, src="probe/swap.c")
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
