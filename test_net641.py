"""6.41 network fixture: delayed peer NA must survive longer link-local NDP."""
import argparse
from pathlib import Path

from test_net640 import Trial, na
from test_net633 import tcp


def delayed_na(base, image):
    m = Trial(base, image, budget=1500)
    assert m.checks == 15
    m.arm(0)
    m.idle(10)
    first = m.send(tcp(100, 0, 2))
    assert any(proto == 58 and body[0] == 135 for proto, body in first), first
    # No NA for 7 seconds. The 6.40 default (three solicitations) would have
    # retired the INCOMPLETE entry and discarded the queued SYN-ACK.
    for _ in range(7):
        m.idle(m.ms + 1000)
    after = m.send(na())
    assert any(proto == 6 and (body[13] & 0x12) == 0x12 for proto, body in after), after
    trace = m.finish()
    assert trace.get("syn") is not None and trace.get("synack") is not None
    print(hex(base), "PASS: 7 s delayed NA, INCOMPLETE kept, SYN-ACK emitted", trace.get("syn"), trace.get("synack"))


def run(image):
    for base in (0x10000000, 0x32000000):
        delayed_na(base, image)
    print("6.41 OFFLINE ONLY: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    args = parser.parse_args()
    run(args.image)
