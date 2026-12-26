"""Read-only 6.52 regression; attach synthetic 6.53 counters in memory only."""
import unittest

from driver.iphone.delivery653 import ROWS, PREFIX
from driver.iphone.pair_check import assess, summary
from driver.iphone.test_pair_reports import report


def simulated(name="QM35", **changes):
    src = report(name).replace("CEProbe 6.52 / ", "CEProbe 6.53 / ", 1)
    values = {key[len(PREFIX):]: 0 for row in ROWS for key in row}
    if name == "QM35":
        values.update(GenLen=128, GenMs=822, IsM2=1, WriteOK=1, OutputOK=1,
                      GenWorkMs=61, Queued=1, Submitted=1, SubmitMs=822, SubmitWorkMs=62,
                      Full=1, FullMs=902, FullBytes=128, UniqueBytes=128, CoverMs=902,
                      RxNext=1, RxOld=1)
    assert changes.keys() <= values.keys()
    values.update(changes)
    rows = [" ".join(f"{key}={values[key[len(PREFIX):]]}" for key in row) for row in ROWS]
    return src.replace("[END]", "\n".join(rows)+"\n[END]", 1)


class Delivery(unittest.TestCase):
    def test_actual_652_not_upgraded(self):
        for name, expected in (("QM34","HOST637_TCP_ESTABLISHED"),("QM35","HOST637_TCP_DATA")):
            self.assertEqual(assess(report(name)), expected)
            self.assertNotIn("delivery=", summary(report(name), details=True))

    def test_no_first_request(self):
        s = simulated("QM34")
        self.assertEqual(assess(s), "HOST637_TCP_ESTABLISHED")
        self.assertIn("firstReply=none delivery=NO_REPLY", summary(s, details=True))
        self.assertIn("firstAck=- completeAck=-", summary(s, details=True))

    def test_only_generated(self):
        s = simulated(WriteOK=0, WriteErr=1, OutputOK=0, Queued=0, Submitted=0, SubmitMs=0,
                      SubmitWorkMs=0, Full=0, FullMs=0, FullBytes=0, UniqueBytes=0, CoverMs=0)
        self.assertIn("delivery=TCP_WRITE_FAILED", summary(s, details=True))

    def test_real_output_error_then_retry(self):
        s = simulated(OutputOK=0, OutputErr=2, Full=2, Queued=2, Submitted=2, FullBytes=256,
                      AckBytes=128, AckCalls=1, AckMs=978, AckDoneMs=978)
        self.assertEqual(assess(s), "HOST637_TCP_DATA")
        detail = summary(s, details=True)
        self.assertIn("firstReply=M2 delivery=TCP_ACK_COMPLETE", detail)
        self.assertIn("usbRepeatedBytes=128", detail)
        self.assertIn("outputErr=2", detail)

    def test_coverage_is_not_an_ack(self):
        self.assertIn("USB_COMPLETE_NO_TCP_ACK", summary(simulated(), details=True))
        s = simulated(AckCalls=1, AckBytes=32, AckMs=927)
        self.assertIn("TCP_ACK_PARTIAL", summary(s, details=True))
        self.assertIn("completeAck=-", summary(s, details=True))

    def test_ack_independent_of_full_usb_count(self):
        s = simulated(Full=0, FullBytes=0, FullMs=0, UniqueBytes=0, CoverMs=0,
                      AckBytes=128, AckCalls=1, AckMs=978, AckDoneMs=978)
        detail = summary(s, details=True)
        self.assertIn("delivery=TCP_ACK_COMPLETE", detail)
        self.assertIn("usbUniqueBytes=0", detail)

    def test_not_every_first_reply_is_m2(self):
        s = simulated(IsM2=0).replace("lwN649M2Sent=1","lwN649M2Sent=0")
        self.assertIn("firstReply=other", summary(s, details=True))

    def test_before_input_not_assumed_loss(self):
        s = simulated(RxOld=0, RxAhead=1)
        self.assertIn("next=1 old=0 ahead=1 overlap=0",summary(s, details=True))

    def test_inconsistent_is_not_evidence(self):
        for change in (dict(IsM2=2),dict(GenLen=2049),dict(GenMs=820),dict(WriteErr=1),
                       dict(WriteOK=0),dict(OutputOK=0),dict(Untracked=1),dict(Queued=0),
                       dict(Submitted=0),dict(Full=0),dict(FullBytes=129),dict(UniqueBytes=129),
                       dict(FullMs=810),dict(CoverMs=901),dict(Short=1),dict(AckCalls=1),
                       dict(AckBytes=5),dict(AckBytes=129,AckCalls=1,AckMs=900),
                       dict(AckDoneMs=999),dict(RxNext=2),dict(RxOld=0),dict(GenWorkMs=999999)):
            with self.subTest(change=change):
                self.assertEqual(assess(simulated(**change)), "POST_AUTH_NCM_INCOMPLETE")

    def test_bad_schema(self):
        s = simulated()
        for token in ("", "lwN653Full=1 lwN653Full=1", "lwN653Full=-2", "lwN653Full=4294967296",
                      "lwN653Full=1 extra=0", "lwN653Full=1 note"):
            with self.subTest(token=token):
                self.assertEqual(assess(s.replace("lwN653Full=1",token)), "POST_AUTH_NCM_INCOMPLETE")
        self.assertEqual(assess(s.replace("CEProbe 6.53","CEProbe 6.52")), "POST_AUTH_NCM_INCOMPLETE")
        self.assertEqual(assess(report("QM35").replace("CEProbe 6.52","CEProbe 6.53")),
                         "POST_AUTH_NCM_INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
