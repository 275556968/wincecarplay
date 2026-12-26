"""6.42 network fixture: long NDP cache keeps late NA useful for the 45 s run."""
import argparse
from pathlib import Path

from test_net640 import Trial, na
from test_net633 import tcp, packet, ip, local, remote


def long_lived_cache(base, image):
    # Cold SYN -> INCOMPLETE; a NA after 20 s must still free the SYN-ACK.
    m = Trial(base, image, budget=1500)
    m.arm(0)
    m.idle(10)
    first = m.send(tcp(100, 0, 2))
    assert any(proto == 58 and body[0] == 135 for proto, body in first), first
    for _ in range(20):
        m.idle(m.ms + 1000)
    after = m.send(na())
    assert any(proto == 6 and (body[13] & 0x12) == 0x12 for proto, body in after), after
    assert m.stat(83) == 2 and (m.stat(84) & (1 << 2))
    trace = m.finish()
    assert trace.get("synack") is not None and trace.get("synack") >= 20000

    # Incoming NS creates DELAY, then PROBE. A matching NA 19 s later must
    # convert that still-present entry to REACHABLE (the 6.41 8-probe cap would
    # have collected it first).
    m = Trial(base, image, budget=1500)
    m.arm(0)
    m.idle(10)
    ns = packet(58, bytes([135]) + bytes(7) + local + bytes([1, 1]) + remote,
                to=ip("ff02::1:ff00:2"), link=bytes.fromhex("3333ff000002"))
    replay = m.send(ns)
    assert any(proto == 58 and body[0] == 136 for proto, body in replay), replay
    for _ in range(19):
        m.idle(m.ms + 1000)
    after = m.send(na())
    assert m.stat(83) == 2 and (m.stat(84) & (1 << 2)), (m.stat(83), m.stat(84))
    m.finish()
    print(hex(base), "PASS: 20 s INCOMPLETE NA + 19 s DELAY/PROBE NA -> REACHABLE", trace.get("synack"))


def run(image):
    for base in (0x10000000, 0x32000000):
        long_lived_cache(base, image)
    print("6.42 OFFLINE ONLY: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    args = parser.parse_args()
    run(args.image)
