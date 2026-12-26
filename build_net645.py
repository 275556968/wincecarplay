"""Build the isolated ARM schedule experiment. No drivers, phone I/O or network fetch."""
from pathlib import Path
import hashlib
import json
import re
import shutil
import tempfile

import build

ROOT = build.root


def region(source, left, right):
    text = (ROOT / "driver/iphone" / source).read_text(encoding="utf-8")
    if text.count(left) != 1:
        raise ValueError(f"Review {source}: start of fixture fragment changed")
    fragment = text[text.index(left):]
    if right not in fragment:
        raise ValueError(f"Review {source}: end of fixture fragment changed")
    return fragment.split(right, 1)[0].rstrip() + "\n"


def fragments():
    # Compile the actual quiet USB wait and its result mapping, not an assumed
    # sleep of 1200 ms. Only numeric scheduling is used from the host loop.
    wait = region("rx22.h", "static U wait22(", "static U alt22(")
    transfer = region("control39.h", "static U transfer17(", "#ifdef NEXT65")
    loop = region("host637.h", "    U flowStart=GetTickCount();\n    U begin=flowStart,lastPoll=begin;\n    U readyAt",
                  "    if(p->ncmStartCount==0 && firstStartAt)")
    if ("poll627?15u:1200u" not in wait or "cleanup,5,&count)" not in transfer
            or "post60_read_msg(v,now,20," not in loop or "now-lastPoll>=250" not in loop
            or "lastPoll=now;" not in loop or "45000" not in loop):
        raise ValueError("Recheck the USB timing assumptions before using this fixture")
    if any("#include" in s for s in (wait, transfer, loop)):
        raise ValueError("Only standalone control-flow fragments are permitted")
    # Session actions become clock markers. No implementation of those actions
    # is included. The 6.44 baseline retains its original immediate guard.
    loop = loop.replace("post64_start_session(", "marker645(")
    loop = loop.replace("post60_read_msg(", "idle_poll645(")
    guard = "U peerWait=1,fallback=1;"
    if loop.count(guard) != 1 or loop.count("lastPoll=now;") != 1 or not re.search(r"marker645\(v,&csmLen\)", loop):
        raise ValueError("Unexpected startup branch, review the offline comparison")
    loop = loop.replace(guard, "#include \"gate645.h\"")
    # Counterfactual: advance the same 250 ms poll timer at return, rather
    # than using the timestamp from before the possibly blocking operation.
    loop = loop.replace("lastPoll=now;", "lastPoll=cfg.fromEnd ? GetTickCount() : now;")
    # The only seam in the offline copy of pump633 is the initial OUT limit.
    # The real source stays untouched. A fixed build is used as a parity oracle.
    port = (ROOT / "net633/port.c").read_text(encoding="utf-8")
    guard = "U outLimit=(full || rxBlocks)?300u:25u;"
    if port.count(guard) != 1:
        raise ValueError("Review initial OUT limit in port.c")
    port = port.replace(guard, "#ifdef FIXED645\n" + guard +
                        "\n#else\nU outLimit=(full || rxBlocks)?300u:offlineLimit645;\n#endif")
    return {"wait645.inc": wait + transfer, "loop645.inc": loop, "port645.inc": port}


def build_fixture(*, fixed=False):
    if not (ROOT / ".build/lwip632.tar.gz").is_file():
        raise FileNotFoundError("Existing verified lwIP 6.32 source cache required")
    from net632.deps import src, units
    stage = Path(tempfile.mkdtemp(dir=ROOT / ".build", prefix="net645_"))
    snippets = fragments()
    for name, code in snippets.items():
        (stage / name).write_bytes(code.encode("utf-8"))
    shutil.copyfile(src.parent / "COPYING", stage / "lwIP-COPYING.txt")
    flags = ["-ffunction-sections", "-fdata-sections", "-DOFFLINE645",
             "-DNET640", "-DNET642", "-DNET644",
             "-I", str(stage), "-I", "net645", "-I", "net633", "-I", "net632",
             "-I", str(src / "include")]
    if fixed:
        flags.append("-DFIXED645")
    objects = []
    for unit in [src / "netif/ethernet.c", *(src / "core" / (n + ".c") for n in units)]:
        obj = stage / (unit.stem + ".o")
        build.compile_arm(unit, obj, *flags)
        objects.append(obj)
    previous = build.work
    try:
        build.work = stage
        build.build("NET645SIM", *flags, folder=stage, src="net645/fixture.c",
                    exports=("boot", "stats633", "run645"),
                    objects=objects, writable=True)
    finally:
        build.work = previous
    image = stage / "NET645SIM.DLL"
    files = {"build_net645.py": Path(__file__), "fixture.c": ROOT / "net645/fixture.c",
             "gate645.h": ROOT / "net645/gate645.h", "port.c": ROOT / "net633/port.c",
             "lwipopts.h": ROOT / "net632/lwipopts.h", image.name: image,
             **{n: stage / n for n in snippets}}
    manifest = {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in files.items()}
    (stage / "sources.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="ascii")
    return image


if __name__ == "__main__":
    print(build_fixture())
