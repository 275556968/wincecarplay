"""6.61 report parsing, consistency, details and worst-case capacity tests."""
from pathlib import Path
import re
import unittest

from driver.iphone import link661
from driver.iphone.pair_check import assess, summary
from driver.iphone.test_pair_reports import report


def simulated_from_qm48(**overrides):
    # Base on real 6.60 report QM48 (15,078 UTF-16 code units) for realistic capacity & fields.
    text = report("QM48").replace("CEProbe 6.60 / ", "CEProbe 6.61 / ", 1)
    # QM48: lwN657NsForUs=2, lwN648PostAccV6=0, lwN648PostAccNonIP=37, lwBytes=0, lwAccepted=1
    values = dict(
        Ns0Ms=312,
        Ns0F=(link661.N661_SEEN | (2 << link661.N661_DST_SHIFT) | link661.N661_HOP_OK
              | link661.N661_CODE_OK | link661.N661_CSUM_OK | link661.N661_OPTLEN_OK
              | link661.N661_PBUF_OK | link661.N661_INPUT_OK),
        Ns0Opt=24,
        Ns0NaMs=0,
        Ns1Ms=9270,
        Ns1F=(link661.N661_SEEN | (2 << link661.N661_DST_SHIFT) | link661.N661_HOP_OK
              | link661.N661_CODE_OK | link661.N661_CSUM_OK | link661.N661_OPTLEN_OK
              | link661.N661_HAS_SLLA | link661.N661_SLLA_LEN_OK | link661.N661_SLLA_EQ_ETH
              | link661.N661_PBUF_OK | link661.N661_INPUT_OK | link661.N661_NA_QUEUED
              | link661.N661_NA_USB_OK),
        Ns1Opt=(1 << 24) | (1 << 16) | 32,
        Ns1NaMs=9276,
        NsMore=0,
        PreV6Ms=9366,
        PreN6Ms=9100,
        PostV6Ms=0,
        PostN6Ms=9500,
        PostN6LMs=59790,
        PostNcmErr=0,
        PostInDrop=0,
        PostV6In=0,
        PostTcpRx=0,
        PostAppRx=0,
        PostF=(link661.P661_PRE_V6 | link661.P661_PRE_N6 | link661.P661_POST_N6),
    )
    values.update(overrides)
    assert set(values) <= {k[len(link661.PREFIX):] for k in link661.FIELDS}
    rows = [
        " ".join(f"{k}={values.get(k[len(link661.PREFIX):], 0)}" for k in row) + " "
        for row in link661.ROWS
    ]
    return text.replace("[END]", "\r\n".join(rows) + "\r\n[END]", 1)


class Report661(unittest.TestCase):
    def test_shared_layout(self):
        fields = Path(__file__).parent / "net633/link661_fields.h"
        names = re.findall(r"\bX\((\w+)\)", fields.read_text(encoding="utf8"))
        self.assertEqual(20, len(set(names)))
        self.assertEqual(tuple(link661.PREFIX + k for k in names), link661.FIELDS)

    def test_old_reports_unchanged(self):
        old60 = report("QM48")
        self.assertEqual(assess(old60), "HOST637_TCP_ESTABLISHED")
        self.assertNotIn("ns661", summary(old60, details=True))
        self.assertEqual(assess(old60.replace("6.60 / ", "6.61 / ", 1)), "POST_AUTH_NCM_INCOMPLETE")

    def test_valid_qm48_style_661_and_details(self):
        text = simulated_from_qm48()
        self.assertEqual(assess(text), "HOST637_TCP_ESTABLISHED")
        detail = summary(text, details=True)
        for token in (
            "ns661 ns0@", "no-slla", "noNa",
            "ns1@", "slla-ok(eq)", "usbOk@",
            "post661 stage=NONIP_ONLY_NO_V6",
            "v6In=0 tcpRx=0 appRx=0",
            "link660=peer-first phase=ACCEPTED_NO_DATA",
        ):
            self.assertIn(token, detail)

    def test_all_fields_required_exactly_once(self):
        text = simulated_from_qm48()
        for field in link661.FIELDS:
            token = next(t for t in text.split() if t.startswith(field + "="))
            for repl in ("", token + " " + token, token + " lw61Unknown=1"):
                with self.subTest(field=field, repl=repl):
                    self.assertEqual(assess(text.replace(token, repl, 1)), "POST_AUTH_NCM_INCOMPLETE")

    def test_inconsistent_661_rejected(self):
        for overrides in (
            dict(NsMore=1),  # breaks s0+s1+more == lwN657NsForUs (2)
            dict(Ns0F=0, Ns0Ms=0, Ns0Opt=0),  # Ns1 seen without Ns0
            dict(Ns0NaMs=500),  # NaMs non-zero without NA_USB_OK
            dict(Ns1F=link661.N661_SEEN | link661.N661_NA_USB_OK | link661.N661_NA_USB_FAIL),
            dict(PostV6In=1),  # PostV6In > lwN648PostAccV6 (0)
            dict(PostAppRx=1, PostF=link661.P661_PRE_V6 | link661.P661_PRE_N6 | link661.P661_POST_N6 | link661.P661_POST_APP),
            dict(PostN6LMs=9000),  # PostN6LMs < PostN6Ms
            dict(PostF=link661.P661_PRE_V6 | link661.P661_PRE_N6),  # missing POST_N6 when lwN648PostAccNonIP=37
        ):
            with self.subTest(**overrides):
                self.assertEqual(assess(simulated_from_qm48(**overrides)), "POST_AUTH_NCM_INCOMPLETE")

    def test_worst_case_utf16_capacity_under_16384(self):
        # Fill all 20 lw61 fields with max 10-digit uint32 values on top of real QM48 report.
        max_vals = {k[len(link661.PREFIX):]: 4294967295 for k in link661.FIELDS}
        text = simulated_from_qm48(**max_vals)
        utf16_units = len(text.encode("utf-16le")) // 2 + 1  # +1 for BOM written by probe
        self.assertLess(utf16_units, 16383, f"Worst-case 6.61 report too large: {utf16_units}")
        self.assertTrue(text.rstrip().endswith("[END]"))

    def test_qm49_time_base_aligned_with_link660(self):
        qm49_path = Path(__file__).parent / "reports/A4L/QM49.TXT"
        if not qm49_path.is_file():
            self.skipTest("QM49.TXT not present")
        text = qm49_path.read_text(encoding="utf-16")
        self.assertEqual(assess(text), "HOST637_SYN_SEEN")
        detail = summary(text, details=True)
        # QM49 has lwTPumpMs=235, lwTStartAtMs=259 -> delta=-24ms.
        # link660 reports us=4170 naUsb=4176; link661 must match exactly in sinceStartMs.
        self.assertIn("ns661 ns0@4170ms(", detail)
        self.assertIn("usbOk@4176)", detail)
        self.assertIn("base=sinceStartMs", detail)
        self.assertIn("us=4170 ", detail)
        self.assertIn("naUsb=4176 ", detail)


if __name__ == "__main__":
    unittest.main()
