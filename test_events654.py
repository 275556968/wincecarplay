"""6.54 report validation. All extra event values are synthetic and RAM-only."""
import unittest
from driver.iphone import events654 as schema
from driver.iphone.pair_check import assess, summary
from driver.iphone.test_pair_reports import report
from test_delivery653 import simulated as previous


def synthetic(base=None, **groups):
    old = base or report("QM37")
    rows = []
    for name in schema.NAMES:
        v = groups.get(name, {})
        assert v.keys() <= set(schema.COLS)
        rows.append(" ".join(f"{schema.PREFIX}{name}{k}={v.get(k,0)}" for k in schema.COLS))
    return old.replace("CEProbe 6.53 / ", "CEProbe 6.54 / ", 1).replace(
        "[END]", "\n".join(rows)+"\n[END]", 1)


def reset(**changes):
    event = dict(No=3, Ms=17082, Flags=20, Check=1, Before=4, Pos=1, Input=1, After=4)
    event.update(changes)
    return synthetic(Post=event,Rst=event)


class Report654(unittest.TestCase):
    def test_old_reports_do_not_infer_new_events(self):
        for name,verdict in (("QM36","HOST637_NO_SYN"),("QM37","HOST637_TCP_ESTABLISHED")):
            self.assertEqual(assess(report(name)),verdict)
            self.assertNotIn("Rst=",summary(report(name),details=True).splitlines()[1])

    def test_no_target(self):
        txt = synthetic(report("QM36"))
        self.assertEqual(assess(txt),"HOST637_NO_SYN")
        self.assertIn("Rst=NOT_SEEN",summary(txt,details=True))

    def test_observation_not_acceptance(self):
        txt = reset(Pos=3)
        detail = summary(txt,details=True)
        self.assertIn("Rst=RST_NO_RESET_CALLBACK",detail)
        self.assertIn("Pay=NOT_SEEN",detail)
        self.assertIn("firstReply=none",detail)
        self.assertNotIn("STACK_RESET_CALLBACK",detail)

    def test_corrupted(self):
        self.assertIn("Rst=CHECKSUM_MISMATCH",summary(reset(Check=2),details=True))

    def test_reset_callback(self):
        txt = reset(Error=1,After=0)
        for key,value in (("lwErrors=0","lwErrors=1"),("lwN652Lost=0","lwN652Lost=1"),
                          ("lwN648TcpState=4","lwN648TcpState=0"),
                          ("lwN652LastStateMask=16","lwN652LastStateMask=0"),
                          ("lwN652LastStateMs=1122","lwN652LastStateMs=17082"),
                          ("lwN652StateChanges=2","lwN652StateChanges=3")):
            txt = txt.replace(key,value)
        self.assertEqual(assess(txt),"POST_AUTH_NCM_ERROR")
        self.assertIn("Rst=STACK_RESET_CALLBACK",summary(txt,details=True))

    def test_unknown_connection(self):
        txt=reset(Before=0,Pos=0,After=0).replace("lwN652PostUnmatched=0","lwN652PostUnmatched=1")
        self.assertIn("Rst=NO_ACTIVE_MATCH_BEFORE",summary(txt,details=True))

    def test_first_payload(self):
        v=dict(No=3, Ms=822, Flags=24, Len=274, Check=1, Before=4, Pos=1,
               Input=1, After=4, Delivered=274)
        txt=synthetic(previous(),Post=v,Pay=v)
        detail=summary(txt,details=True)
        self.assertIn("Pay=APP_BYTES_DELIVERED",detail)
        self.assertIn("delivery=USB_COMPLETE_NO_TCP_ACK",detail)

    def test_all_fields_required(self):
        txt=reset()
        for field in schema.FIELDS:
            token=next(t for t in txt.split() if t.startswith(field+"="))
            for replacement in ("", token+" "+token,field+"=-1",field+"=4294967296"):
                with self.subTest(field=field, replacement=replacement):
                    self.assertEqual(assess(txt.replace(token,replacement)), "POST_AUTH_NCM_INCOMPLETE")

    def test_impossible_observations(self):
        for edit in (dict(No=4),dict(No=2),dict(Ms=0),dict(Ms=17083),dict(Flags=16),
                     dict(Len=3),dict(Check=0),dict(Pos=0),dict(Input=0),dict(After=13),
                     dict(Delivered=1),dict(Error=1),dict(Close=1)):
            with self.subTest(change=edit):
                self.assertEqual(assess(reset(**edit)), "POST_AUTH_NCM_INCOMPLETE")

    def test_same_ordinal_must_describe_one_segment(self):
        self.assertEqual(assess(reset().replace("lwN654RstAfter=4","lwN654RstAfter=0")),
                         "POST_AUTH_NCM_INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
