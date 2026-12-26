"""Synthetic and real-baseline checks for the 6.67 M4 metadata report layer."""
from pathlib import Path
import unittest

from driver.iphone import pair_check, postm4_667

ROOT = Path(__file__).resolve().parent
PREFIX = "lwN667"
ROWS = (
    {"GenMs": 4430, "GenLen": 182, "GenBodyLen": 69, "GenCseq": 1,
     "GenTlvMask": 3, "GenTlvCnt": 2, "GenState": 4, "GenProofLen": 64,
     "GenEncLen": 0, "GenCertLen": 0, "GenSigLen": 0, "GenMfiLen": 0},
    {"WriteMs": 4432, "WriteLen": 182, "WriteOk": 1, "WriteErr": 0,
     "OutputMs": 4432, "OutputOk": 1, "OutputErr": 0, "PreUnacked": 0,
     "PcbSndBuf": 2000, "WriteTracked": 1},
    {"SubmitMs": 4433, "EmitFirstMs": 4432, "EmitCount": 1, "EmitBytes": 182,
     "UsbFirstMs": 4434, "UsbDoneMs": 4434, "UsbBytes": 182, "UsbFrames": 1,
     "OutCancel": 0, "OutError": 0, "OutShort": 0},
    {"AckCalls": 1, "AckBytes": 182, "AckFirstMs": 4436, "AckDoneMs": 4436},
)
ZERO = tuple(tuple(0 for _ in row) for row in ROWS)


def load(name):
    return (ROOT / "reports/A4L" / name).read_bytes().decode("utf-16").lstrip("\ufeff")


def with_rows(text, values, header="6.67"):
    lines = text.strip().splitlines()
    assert lines[0].startswith("CEProbe 6.66 / ")
    lines[0] = lines[0].replace("CEProbe 6.66 / ", f"CEProbe {header} / ", 1)
    assert lines[-1] == "[END]"
    rows = []
    for row, values in zip(ROWS, values):
        vals = tuple(values.values()) if isinstance(values, dict) else tuple(values)
        rows.append(" ".join(f"{PREFIX}{k}={v}" for k, v in zip(row, vals)))
    return "\n".join(lines[:-1] + rows + ["[END]"])


def mutate(values, key, value):
    return tuple(
        tuple(value if k == key else v for k, v in row.items()) for row in values
    )


class Report667(unittest.TestCase):
    def setUp(self):
        self.base = load("QM66.TXT")
        self.good = with_rows(self.base, ROWS)

    def test_valid_m4_report_and_details(self):
        self.assertEqual(pair_check.assess(self.good), "HOST637_TCP_DATA")
        detail = pair_check.summary(self.good, details=True)
        self.assertIn("m4trace667 gen=4430ms(+4406)/182B", detail)
        self.assertIn("write=4432ms(+4408)/182B", detail)
        self.assertIn("usb=submit:+4409,emitFirst:+4408,emitN:1,emitB:182,"
                      "first:+4410,done:+4410,bytes:182/182,frames:1", detail)
        self.assertIn("ack=calls:1,bytes:182/182,first:+4412,done:+4412", detail)
        self.assertIn("start666 stage=SETUP_M4_NO_M5", detail)

    def test_no_m4_remains_all_zero(self):
        text = load("QM67.TXT")
        zeroed = with_rows(text, ZERO)
        self.assertEqual(pair_check.assess(zeroed), "HOST637_TCP_ESTABLISHED")
        detail = pair_check.summary(zeroed, details=True)
        self.assertIn("m4trace667 gen=0ms(-)/0B", detail)
        self.assertIn("ack=calls:0,bytes:0/0,first:-,done:-", detail)

    def test_contradictions_rejected(self):
        bad = [
            mutate(ROWS, "GenTlvMask", 0),
            mutate(ROWS, "GenState", 3),
            mutate(ROWS, "GenProofLen", 63),
            mutate(ROWS, "GenMs", 4415),
            mutate(ROWS, "WriteMs", 4429),
            mutate(ROWS, "WriteOk", 0),
            mutate(ROWS, "WriteTracked", 0),
            mutate(ROWS, "WriteLen", 181),
            mutate(ROWS, "OutputMs", 4431),
            mutate(ROWS, "EmitCount", 0),
            mutate(ROWS, "UsbDoneMs", 0),
            mutate(ROWS, "UsbBytes", 181),
            mutate(ROWS, "AckBytes", 181),
            mutate(ROWS, "AckDoneMs", 0),
            mutate(ROWS, "AckFirstMs", 4431),
        ]
        for i, values in enumerate(bad):
            text = with_rows(self.base, values)
            with self.subTest(i=i):
                self.assertEqual(pair_check.assess(text), "POST_AUTH_NCM_INCOMPLETE")

    def test_missing_or_reordered_metadata_rejected(self):
        lines = self.good.splitlines()
        idx = next(i for i, l in enumerate(lines) if l.startswith(PREFIX + "WriteMs="))
        missing = "\n".join(lines[:idx] + lines[idx + 1:])
        self.assertEqual(pair_check.assess(missing), "POST_AUTH_NCM_INCOMPLETE")
        dup = lines[:idx + 1] + [lines[idx]] + lines[idx + 1:]
        self.assertEqual(pair_check.assess("\n".join(dup)), "POST_AUTH_NCM_INCOMPLETE")

    def test_mixed_header_and_trace(self):
        old = with_rows(self.base, ROWS, "6.66")
        self.assertEqual(pair_check.assess(old), "MIXED_REPORT")
        trace = self.base  # original 6.66 trace is valid under 6.66 header
        self.assertEqual(pair_check.assess(trace), "HOST637_TCP_DATA")
        changed = self.good.replace("trace666Lost=0", "trace666Lost=1")
        self.assertEqual(pair_check.assess(changed), "POST_AUTH_NCM_INCOMPLETE")

    def test_details_reject_truncated_fields(self):
        d = {k: 0 for k in postm4_667.FIELDS}
        d.pop(next(iter(d)))
        text = "x\n" + " ".join(f"{k}={v}" for k, v in d.items())
        self.assertEqual(postm4_667.details(text), "m4trace667=INCOMPLETE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
