"""Build only the 6.44 in-memory network fixture (Config 6 IF 4, short OUT NAK tolerance, no AppleTV companion-link spoof)."""
from pathlib import Path
import re
import shutil
import tempfile

import build


def endpoint_source():
    # Only the pure IPv6 formatter and the numeric port are copied. No control
    # implementation, credentials, protocol headers or driver code are linked.
    src = (build.root / "driver/iphone/post60.h").read_text(encoding="utf-8")
    formats = re.findall(r"^static U post637_ipv6str\([^\n]+\{\n.*?^\}", src, re.M | re.S)
    ports = re.findall(r"^    static const B port\[4\]=\{([0-9a-fA-Fx, ]+)\};", src, re.M)
    if len(formats) != 1 or len(ports) != 1:
        raise ValueError("Review endpoint formatter/port in post60.h before using this fixture")
    wire = bytes(int(b.strip(), 0) for b in ports[0].split(","))
    if len(wire) != 4:
        raise ValueError("Expected a four-byte network order port")
    return formats[0] + "\n#define PORT640 %du\n" % int.from_bytes(wire, "big")


def build_fixture():
    if not (build.root / ".build/lwip632.tar.gz").is_file():
        raise FileNotFoundError("Offline build requires the existing verified lwIP 6.32 cache")
    from net632.deps import src, units
    stage = Path(tempfile.mkdtemp(dir=build.root / ".build", prefix="net644_"))
    (stage / "formatter640.inc").write_text(endpoint_source(), encoding="ascii")
    shutil.copyfile(src.parent / "COPYING", stage / "lwIP-COPYING.txt")
    flags = ["-ffunction-sections", "-fdata-sections", "-DOFFLINE640", "-DOFFLINE642", "-DNET640", "-DNET642", "-DNET644",
             "-I", str(stage), "-I", "net633", "-I", "net632", "-I", str(src / "include")]
    objects = []
    for unit in [src / "netif/ethernet.c", *(src / "core" / (u + ".c") for u in units)]:
        obj = stage / (unit.stem + ".o")
        build.compile_arm(unit, obj, *flags)
        objects.append(obj)
    previous = build.work
    try:
        build.work = stage
        build.build("NET644SIM", *flags, folder=stage, src="net640/fixture.c",
                    exports=("boot640", "begin640", "pump640", "stats633", "read640",
                             "peer640", "copy640"), objects=objects, writable=True)
    finally:
        build.work = previous
    return stage / "NET644SIM.DLL"


if __name__ == "__main__":
    print(build_fixture())
