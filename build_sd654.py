"""Build 6.54 SD in a private staging directory. Does not deploy to any drive."""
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
SD_HELPER = "IPSD654.EXE"
SD_LAUNCHER = "IPNCM654.EXE"
DRIVER = "IPUSB654.DLL"
LABEL = "CEProbe 6.54 / 05AC:12A8 / cfg6 NCM 3/4 TCP first data and RST / SD"
NETFLAGS = ("-DNET640", "-DNET642", "-DNET644", "-DNET645",
            "-DNET647", "-DNET648", "-DNET650", "-DNET652", "-DNET653", "-DNET654")


def digest(file):
    return hashlib.sha256(Path(file).read_bytes()).hexdigest()


def verify(folder):
    folder = Path(folder)
    card = folder / "CEProbe"
    helper = (folder / SD_HELPER).read_bytes()
    launcher = (card / SD_LAUNCHER).read_bytes()
    driver = (folder / DRIVER).read_bytes()
    if not driver or helper.count(driver) != 1 or launcher.count(helper) != 1:
        raise ValueError("6.54 embedded driver/helper mismatch")
    marker = MARKER.read_bytes()
    if not marker or helper.count(marker) != 1 or (card / "CP10.ID").read_bytes() != marker:
        raise ValueError("Wrong SD marker")
    sd = "\\Storage Card\\CEProbe\\"
    for data, required in (
        (launcher, [sd + SD_LAUNCHER, sd + "CP10.ID", "CEProbe 6.54 SD", r"\Temp\IPSD654.EXE"]),
        (helper, [sd + "CP10.ID", sd + "QH00.TXT", LABEL, r"\Temp\IPUSB654.DLL",
                  "CEProbe_A4L_654_events", "lwS645Armed=", "lwN648TcpMaxPay=",
                  "lwN651PostM4Bytes=", "lwN652Short=", "lwN652OtherAddr=",
                  "lwN652FirstPayMs=", "lwN652PostTarget=", "lwN652PayMatch=",
                  "lwN652AcceptMs=", "lwN652FirstRecvMs=", "lwN652LastStateMask=",
                  "lwN653GenLen=", "lwN653IsM2=", "lwN653WriteOK=", "lwN653OutputOK=",
                  "lwN653Submitted=", "lwN653UniqueBytes=", "lwN653AckBytes=", "lwN653RxOld=",
                  "lwN653TailSkip=", "lwN654PostNo=", "lwN654PayCheck=",
                  "lwN654RstBefore=", "lwN654RstAfter=", "lwN654RstClose=",
                  "保留 SD 卡，USB 口留空", "保存报告到 SD 卡"]),
        (driver, ["CEProbe_A4L_654_events"]),
    ):
        for text in required:
            if text.encode("utf-16le") not in data:
                raise ValueError("Missing 6.54 marker: " + text)
    for stale in ("CEProbe 6.53 / ", "CEProbe_A4L_653_delivery", r"\Temp\IPUSB653.DLL",
                  "CEProbe 6.52 / ", "CEProbe_A4L_652_firstdata", r"\Temp\IPUSB652.DLL",
                  "\\USB Disk\\", "拔 U 盘", "插回", "换盘提示", "CEProbe 6.51 / ",
                  "CEProbe_A4L_651_m4mfi", r"\Temp\IPUSB651.DLL"):
        if stale.encode("utf-16le") in helper:
            raise ValueError("Unexpected old medium/version in helper")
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
    if not diagnostic_only:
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
    """Match the compiler path that reproduces the actual 6.52 SD release."""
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
    stage = Path(tempfile.mkdtemp(dir=BASE, prefix="card654_"))
    objects, lwflags = network_objects(stage)
    # Use the unchanged 6.51 application and library options. All new logic
    # lives at the network boundary and in numeric reporting.
    from build_pair46 import flags637, inc_flags
    flags = (*flags637(), *(f"-DNEXT{n}" for n in (640, *range(642, 655))))
    lib = BASE / "bear46/bearssl-0.6"
    out = stage / "lwip_objects"
    for file in (lib / "src/symcipher/chacha20_ct.c", lib / "src/symcipher/poly1305_ctmul32.c",
                 ROOT / "net633/pair649.c"):
        obj = out / (file.stem + ".o")
        build.compile_arm(file, obj, "-ffunction-sections", "-fdata-sections",
                          "-DNET650", "-DNET651", "-I", "net633",
                          "-I", str(lib / "inc"), "-I", str(lib / "src"))
        objects.append(obj)
    port = out / "port.o"
    build.compile_arm("net633/port.c", port, *lwflags, "-Dentry=unused633")
    objects.append(port)
    saved = build.work
    try:
        build.work = stage
        build.build("IPUSB654", *flags, *inc_flags, folder=stage, src="driver/iphone/live.c",
                    exports=("USBDeviceAttach",), objects=bear+objects, writable=True)
        build.embed(stage / DRIVER, "observer654")
        # SD652 keeps the existing media rules. SD654 selects a distinct
        # executable, helper, map and driver, never the 6.52 binary.
        media = ("-DLIVE12", "-DSD652", "-DSD654", *flags, "-I", str(stage))
        build.build("IPSD654", "-DUSB_CHILD", *media, *inc_flags, folder=stage,
                    src="probe/swap.c", objects=bear)
        build.embed(stage / SD_HELPER, "helper654")
        (stage / "helper654.h").rename(stage / "sd_helper654.h")
        card = stage / "CEProbe"
        card.mkdir()
        build.build("IPNCM654", *media, folder=card, src="probe/swap.c")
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
