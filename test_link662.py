"""6.62 report parsing, consistency, 4-way ACK attribution and worst-case capacity tests."""
from pathlib import Path
import re
import unittest

from driver.iphone import link662
from driver.iphone.pair_check import assess, summary


def qm49_text():
    return (Path(__file__).parent / "reports/A4L/QM49.TXT").read_text(encoding="utf-16")


def simulated_from_qm49(**overrides):
    # Base on real 6.61 report QM49 (15,378 UTF-16 code units, lwSyn7000=1, lwAccepted=0, lwSaFull=3)
    text = qm49_text().replace("CEProbe 6.61 / ", "CEProbe 6.62 / ", 1)
    sa_ok = (
        link662.S662_QUEUED | link662.S662_SUB_OK | link662.S662_USB_OK
        | link662.S662_ETH_OK | link662.S662_IP_OK | link662.S662_PORT_OK
        | link662.S662_ACK_OK | link662.S662_CSUM_OK | link662.S662_NCM_OK
        | link662.S662_RETX_SAME | link662.S662_IN_REARM_OK
    )
    values = dict(
        Sa0F=sa_ok | (1 << link662.S662_Q2S_SHIFT) | (2 << link662.S662_GAP_SHIFT),
        Sa1F=sa_ok | (0 << link662.S662_Q2S_SHIFT) | (1 << link662.S662_GAP_SHIFT),
        Sa2F=sa_ok | (0 << link662.S662_Q2S_SHIFT) | (1 << link662.S662_GAP_SHIFT),
        Sa2Ms=28026,
        InGapMax=4,
        InCnt=120 | (2 << 12) | (15 << 22),
        RxCat=3 | (20 << 8) | (1 << 16) | (2 << 24),
        WinMs=39528,
        TcpAny=0,
        TcpMatch=0,
        AckCand=0,
        AckIn=0,
        AckMs=0,
        TcpFlg=0,
        AckF=(link662.A662_SYN_SEEN | link662.A662_WIN_GONE
              | link662.A662_GAP_SA0 | link662.A662_GAP_SA1 | link662.A662_GAP_SA2),
        OutCnt=3 | (3 << 8) | (3 << 16),
    )
    values.update(overrides)
    assert set(values) <= {k[len(link662.PREFIX):] for k in link662.FIELDS}
    rows = [
        " ".join(f"{k}={values.get(k[len(link662.PREFIX):], 0)}" for k in row) + " "
        for row in link662.ROWS
    ]
    return text.replace("[END]", "\r\n".join(rows) + "\r\n[END]", 1)


class Report662(unittest.TestCase):
    def test_shared_layout(self):
        fields = Path(__file__).parent / "net633/link662_fields.h"
        names = re.findall(r"\bX\((\w+)\)", fields.read_text(encoding="utf8"))
        self.assertEqual(16, len(set(names)))
        self.assertEqual(tuple(link662.PREFIX + k for k in names), link662.FIELDS)

    def test_old_661_report_unchanged(self):
        old61 = qm49_text()
        self.assertEqual(assess(old61), "HOST637_SYN_SEEN")
        self.assertNotIn("sa662", summary(old61, details=True))
        self.assertEqual(assess(old61.replace("6.61 / ", "6.62 / ", 1)), "POST_AUTH_NCM_INCOMPLETE")

    def test_valid_qm49_style_662_and_details(self):
        text = simulated_from_qm49()
        self.assertEqual(assess(text), "HOST637_SYN_SEEN")
        detail = summary(text, details=True)
        for token in (
            "sa662 sa0(usbOk,e=1,i=1,p=1,a=1,c=1,n=1,r=1,pad=norm,q2s=1ms,inGap=2ms)",
            "sa2(usbOk@28002,e=1,i=1,p=1,a=1,c=1,n=1,r=1,pad=norm,q2s=0ms,inGap=1ms)",
            "inGapMax=4ms base=sinceStartMs",
            "ack662 stage=NO_ACK_SEEN win=gone@39504",
            "ns661 ns0@4170ms(",
            "link660=peer-first phase=SA_WRITTEN_NO_ACK",
        ):
            self.assertIn(token, detail)

    def test_four_way_ack_stages(self):
        # 1. NO_ACK_SEEN
        self.assertEqual(link662.ack_stage({"lw62AckF": link662.A662_SYN_SEEN}), "NO_ACK_SEEN")
        # 2. ACK_UNMATCHED
        self.assertEqual(
            link662.ack_stage({"lw62AckF": link662.A662_SYN_SEEN | link662.A662_CAND_SEEN, "lw62AckCand": 1, "lw62AckIn": 0}),
            "ACK_UNMATCHED",
        )
        # 3. ACK_MATCHED_NO_ACCEPT
        self.assertEqual(
            link662.ack_stage({"lw62AckF": link662.A662_SYN_SEEN | link662.A662_CAND_SEEN | link662.A662_CAND_INPUT_OK, "lw62AckCand": 1, "lw62AckIn": 1}),
            "ACK_MATCHED_NO_ACCEPT",
        )
        # 4a. ACCEPTED_NO_DATA
        self.assertEqual(
            link662.ack_stage({"lw62AckF": link662.A662_SYN_SEEN | link662.A662_WIN_ACC, "lwAccepted": 1, "lwBytes": 0}),
            "ACCEPTED_NO_DATA",
        )
        # 4b. APP_DATA
        self.assertEqual(
            link662.ack_stage({"lw62AckF": link662.A662_SYN_SEEN | link662.A662_WIN_ACC, "lwAccepted": 1, "lwBytes": 40}),
            "APP_DATA",
        )

    def test_all_fields_required_exactly_once(self):
        text = simulated_from_qm49()
        for field in link662.FIELDS:
            token = next(t for t in text.split() if t.startswith(field + "="))
            for repl in ("", token + " " + token, token + " lw62Unknown=1"):
                with self.subTest(field=field, repl=repl):
                    self.assertEqual(assess(text.replace(token, repl, 1)), "POST_AUTH_NCM_INCOMPLETE")

    def test_inconsistent_662_rejected(self):
        for overrides in (
            dict(AckF=link662.A662_SYN_SEEN | link662.A662_WIN_ACC | link662.A662_WIN_GONE),
            dict(AckF=link662.A662_SYN_SEEN | link662.A662_WIN_ACC),  # lwAccepted=0 in QM49
            dict(Sa0F=0),  # Sa1 queued without Sa0
            dict(Sa2Ms=0),  # ok; check Sa2Ms non-zero without USB_OK below
            dict(Sa2F=0, Sa2Ms=28000, OutCnt=2 | (2 << 8) | (2 << 16)),
            dict(TcpAny=0, TcpMatch=1),
            dict(TcpAny=1, AckCand=2),
            dict(TcpAny=1, AckCand=1, AckIn=2, AckF=link662.A662_SYN_SEEN | link662.A662_WIN_GONE | link662.A662_CAND_SEEN | link662.A662_CAND_INPUT_OK),
            dict(OutCnt=3 | (4 << 8) | (3 << 16)),
        ):
            if overrides == dict(Sa2Ms=0):
                continue
            with self.subTest(**overrides):
                self.assertEqual(assess(simulated_from_qm49(**overrides)), "POST_AUTH_NCM_INCOMPLETE")

    def test_worst_case_utf16_capacity_under_16384(self):
        max_vals = {k[len(link662.PREFIX):]: 4294967295 for k in link662.FIELDS}
        text = simulated_from_qm49(**max_vals)
        utf16_units = len(text.encode("utf-16le")) // 2 + 1  # +1 for BOM
        self.assertLess(utf16_units, 16383, f"Worst-case 6.62 report too large: {utf16_units}")
        self.assertTrue(text.rstrip().endswith("[END]"))


if __name__ == "__main__":
    unittest.main()
