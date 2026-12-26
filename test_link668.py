"""Synthetic 6.68 startup snapshot/NDP report validation."""
import unittest

from driver.iphone import pair_check
from test_link667 import load, with_rows, ROWS, PREFIX

A_KEYS = (
    "at", "reason", "rc", "ready", "netState", "ndState", "ndSeen", "ndQueued",
    "phone", "rxBlocks", "frIPv6", "frTCP", "syn", "accepted", "bytes",
    "queued", "submitted", "full", "nsFull", "naFull", "failures", "inPending",
    "pollMsg", "pollTimeout", "pollError", "lastCtrlMs",
)


def report():
    text = with_rows(load("QM66.TXT"), ROWS, "6.68")
    lines = text.splitlines()
    s66, = [line for line in lines if line.startswith("S66 ")]
    _, at, reason, rc = s66.split()
    ctrl = max(int(l.split()[1]) for l in lines
               if l.startswith("P66 ") and int(l.split()[3]) > 0)
    vals = {
        "at": at, "reason": reason, "rc": rc, "ready": 15, "netState": 1,
        "ndState": 0, "ndSeen": 0, "ndQueued": 0, "phone": 0, "rxBlocks": 0,
        "frIPv6": 0, "frTCP": 0, "syn": 0, "accepted": 0, "bytes": 0,
        "queued": 1, "submitted": 1, "full": 1, "nsFull": 0, "naFull": 0,
        "failures": 0, "inPending": 1, "pollMsg": 0, "pollTimeout": 0,
        "pollError": 0, "lastCtrlMs": 0,
    }
    rows = [
        f"trace668Starts=1 trace668Lost=0 trace668LastCtrlAt={ctrl} trace668Nd=2 trace668NdLost=0",
        "A68 " + " ".join(f"{k}={vals[k]}" for k in A_KEYS),
        "N68 at=1950 state=2 queued=0",
        "N68 at=31156 state=3 queued=0",
    ]
    idx = next(i for i, line in enumerate(lines) if line.startswith("trace666Polls="))
    return "\n".join(lines[:idx] + rows + lines[idx:])


class Startup668(unittest.TestCase):
    def setUp(self):
        self.good = report()

    def test_valid_snapshot_and_ndp(self):
        self.assertEqual(pair_check.assess(self.good), "HOST637_TCP_DATA")
        detail = pair_check.summary(self.good, details=True)
        self.assertIn("startup668 attempts=1 lost=0 nd=2", detail)
        self.assertIn("A68[+0] IN_ARMED rc=0 ready=15 net=1 nd=0/seen=0x0/q0", detail)
        self.assertIn("N68", detail)
        self.assertIn("=REACHABLE(q0)", detail)
        self.assertIn("=STALE(q0)", detail)
        self.assertIn("m4trace667", detail)

    def test_counts_header_and_coverage_must_match(self):
        for old, new in (
            ("trace668Starts=1", "trace668Starts=2"),
            ("trace668Lost=0", "trace668Lost=1"),
            ("trace668Nd=2", "trace668Nd=1"),
            ("trace668NdLost=0", "trace668NdLost=1"),
            ("N68 at=31156 state=3 queued=0", ""),
        ):
            with self.subTest(old=old):
                self.assertEqual(pair_check.assess(self.good.replace(old, new, 1)),
                                 "POST_AUTH_NCM_INCOMPLETE")

    def test_snapshot_must_match_s66_and_values(self):
        for old, new in (
            ("A68 at=", "A68 at=999"),
            ("reason=1", "reason=2"),
            (" rc=0 ", " rc=4 "),
            ("ready=15", "ready=16"),
            ("netState=1", "netState=3"),
            ("ndState=0", "ndState=7"),
            ("inPending=1", "inPending=2"),
            ("trace668LastCtrlAt=", "trace668LastCtrlAt=1"),
        ):
            text = self.good
            if old == "A68 at=":
                line = next(x for x in text.splitlines() if x.startswith("A68 "))
                text = text.replace(line, line.replace("at=973", "at=999", 1))
            else:
                text = text.replace(old, new, 1)
            with self.subTest(old=old):
                self.assertEqual(pair_check.assess(text), "POST_AUTH_NCM_INCOMPLETE")

    def test_ndp_order_and_state_bounds(self):
        lines = self.good.splitlines()
        a = next(i for i, x in enumerate(lines) if x.startswith("N68 "))
        for repl in ("N68 at=31156 state=7 queued=0",
                     "N68 at=100 state=3 queued=1"):
            bad = lines[:]
            bad[a + 1] = repl
            with self.subTest(repl=repl):
                self.assertEqual(pair_check.assess("\n".join(bad)),
                                 "POST_AUTH_NCM_INCOMPLETE")

    def test_missing_trace_or_wrong_header(self):
        lines = self.good.splitlines()
        header = next(i for i, l in enumerate(lines) if l.startswith("trace668Starts="))
        self.assertEqual(pair_check.assess("\n".join(lines[:header] + lines[header + 4:])),
                         "POST_AUTH_NCM_INCOMPLETE")
        old = self.good.replace("CEProbe 6.68 / ", "CEProbe 6.67 / ", 1)
        self.assertEqual(pair_check.assess(old), "MIXED_REPORT")
        self.assertEqual(pair_check.assess(self.good.replace("CEProbe 6.68 / ", "CEProbe 6.66 / ", 1)),
                         "MIXED_REPORT")

    def test_duplicate_rows_rejected(self):
        line = next(x for x in self.good.splitlines() if x.startswith("A68 "))
        bad = self.good.replace(line, line + "\n" + line, 1)
        self.assertEqual(pair_check.assess(bad), "POST_AUTH_NCM_INCOMPLETE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
