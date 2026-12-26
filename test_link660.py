"""6.60 aggregate report tests. All new timelines are synthetic and RAM-only."""
from pathlib import Path
import re
import unittest

from driver.iphone import link660
from driver.iphone.pair_check import assess, summary
from driver.iphone.test_pair_reports import report


def change(text, **changes):
    for key, value in changes.items():
        text, count = re.subn(r"(?<!\S)" + key + r"=\d+(?=\s|$)", key + "=" + str(value), text)
        assert count == 1, key
    return text


def simulated(**overrides):
    # Reuse the 6.59 report's control and cleanup metadata, not its early manual NS.
    text = report("QM47").replace("CEProbe 6.59 / ", "CEProbe 6.60 / ", 1)
    text = change(text, lwNsSent=0, lwNsFull=0, lwTNsMs=0, lwTFlags=425983 & ~(1 << 8))
    values = dict(Mode=1, Skip=1, First6=5, First6Ms=36,
                  UsMs=5136, NaQMs=5136, NaFullMs=5142,
                  ArpMs=36, V4Ms=36, DhcpMs=36, PreSyn6=6, PreSynUs=1,
                  PreSynNa=1, PreSynV4=4, PreSynArp=1, PreSynDhcp=1,
                  SaQ=2, SaQMs=19146, Sa2Ms=21978, SaLastMs=21978,
                  AckSeen=1, AckMs=21984, SaAtAck=2, SynAtAck=1,
                  SaAtAccept=2, SynAtAccept=1)
    values.update(overrides)
    assert set(values) <= {k[len(link660.PREFIX):] for k in link660.FIELDS}
    rows = [" ".join(k+"="+str(values.get(k[len(link660.PREFIX):],0)) for k in row)
            for row in link660.ROWS]
    return text.replace("[END]", "\n".join(rows)+"\n[END]", 1)


class Report660(unittest.TestCase):
    def test_shared_layout(self):
        fields = Path(__file__).parent / "net633/link660_fields.h"
        names = re.findall(r"\bX\((\w+)\)", fields.read_text(encoding="utf8"))
        self.assertEqual(28, len(set(names)))
        self.assertEqual(tuple("lwN660"+k for k in names), link660.FIELDS)

    def test_old_report_keeps_its_verdict(self):
        old = report("QM47")
        self.assertEqual(assess(old), "HOST637_TCP_ESTABLISHED")
        self.assertNotIn("link660", summary(old, details=True))
        self.assertEqual(assess(old.replace("6.59 / ", "6.60 / ", 1)), "POST_AUTH_NCM_INCOMPLETE")

    def test_two_full_writes_and_no_payload(self):
        text = simulated()
        self.assertEqual(assess(text), "HOST637_TCP_ESTABLISHED")
        self.assertEqual(summary(text), "HOST637_TCP_ESTABLISHED")
        detail = summary(text, details=True)
        for token in ("phase=ACCEPTED_NO_DATA", "first6=RS", "first6=12", "us=5112",
                      "naUsb=5118", "syn=19122", "saQ=19122", "saUsb=19128",
                      "sa2Usb=21954", "portAck=21960", "accept=21960", "data=-"):
            self.assertIn(token, detail)

    def test_zero_is_a_valid_observation_before_start(self):
        text = simulated(First6Ms=0)
        self.assertEqual(assess(text), "HOST637_TCP_ESTABLISHED")
        self.assertIn("sinceStartMs first6=-24 dad=-", summary(text, details=True))

    def test_all_rows_and_fields_required_exactly_once(self):
        text = simulated()
        for field in link660.FIELDS:
            token = next(t for t in text.split() if t.startswith(field+"="))
            for replacement in ("",token+" "+token,token+" lwN660Unknown=1"):
                with self.subTest(field=field, replacement=replacement):
                    self.assertEqual(assess(text.replace(token,replacement,1)), "POST_AUTH_NCM_INCOMPLETE")

    def test_unknown_or_inconsistent_evidence(self):
        for overrides in (dict(Skip=0), dict(Skip=2), dict(First6=10), dict(First6=1),
                          dict(First6=2), dict(First6=0), dict(PreSynV4=22), dict(PreSynDhcp=4),
                          dict(PreSynUs=2), dict(PreSynNa=2), dict(PreSyn6=31), dict(NaQMs=5280),
                          dict(SaQ=1), dict(Sa2Ms=19000), dict(SaLastMs=19750), dict(AckSeen=0),
                          dict(AckMs=65535), dict(AckData=2), dict(SaAtAck=3), dict(SynAtAccept=0),
                          dict(SynAtAck=2), dict(SaAtAccept=3), dict(Mode=0), dict(Mode=2),
                          dict(Mode="０"),dict(Skip="-1"),dict(DadMs="4294967296")):
            with self.subTest(**overrides):
                text = simulated(**overrides)
                self.assertEqual(assess(text), "POST_AUTH_NCM_INCOMPLETE")
                self.assertNotIn("link660=peer-first", summary(text, details=True))

    def test_delayed_stack_probe_allowed_not_manual_probe(self):
        self.assertEqual(assess(change(simulated(), lwNsFull=1, lwTNsMs=39000, lwTFlags=425983)),
                         "HOST637_TCP_ESTABLISHED")
        for changes in (dict(lwNsSent=1), dict(lwStartRetry=3), dict(lwN658WindowMs=45000)):
            self.assertEqual(assess(change(simulated(), **changes)), "POST_AUTH_NCM_INCOMPLETE")

    def test_port_ack_is_not_tcp_accept_or_app_data(self):
        d = dict(lwBytes=0, lwAccepted=0, lwSyn7000=0, lwN660SaQ=0, lwSaFull=0, lwN660AckSeen=0)
        self.assertEqual(link660.phase(d), "NO_TARGET_SYN")
        for key, stage in (("lwSyn7000","SYN_NO_SA_QUEUE"), ("lwN660SaQ","SA_NO_FULL_WRITE"),
                           ("lwSaFull","SA_WRITTEN_NO_ACK"), ("lwN660AckSeen","PORT_ACK_NO_ACCEPT"),
                           ("lwAccepted","ACCEPTED_NO_DATA"), ("lwBytes","APP_DATA")):
            d[key] = 1
            self.assertEqual(link660.phase(d), stage)


if __name__ == "__main__":
    unittest.main()
