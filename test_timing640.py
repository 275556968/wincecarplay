"""Regression for what can and cannot be inferred from 6.39 counters."""
from pathlib import Path
import unittest

from driver.iphone.pair_check import assess
from timing640 import analyze, analyze640, check_interface, read_report


MATCH = "ctrlIF=4 dataIF=5 alt=1 in=136 out=6 union=5 association=1"
TWO_CONFIGS = (
    "nextActive=5 ncmUif=4\nconfiguration=5 controls=1\n" + MATCH
    + "\nconfiguration=6 controls=1\n" + MATCH + "\n"
)


class DescriptorChecks(unittest.TestCase):
    def test_only_active_config_counts(self):
        self.assertIs(check_interface(TWO_CONFIGS), True)
        for old, new in (("in=136", "in=137"), ("out=6", "out=7"), ("ctrlIF=4", "ctrlIF=3"),
                         ("dataIF=5", "dataIF=3"), ("union=5", "union=3"), ("alt=1", "alt=0")):
            with self.subTest(field=old):
                self.assertIs(check_interface(TWO_CONFIGS.replace(old, new, 1)), False)

    def test_incomplete_or_ambiguous(self):
        for text in (TWO_CONFIGS.replace("controls=1", "controls=2", 1),
                     TWO_CONFIGS.replace("configuration=6", "configuration=5"),
                     TWO_CONFIGS.replace("configuration=5", "configuration=7")):
            self.assertIsNone(check_interface(text))
        for text in (TWO_CONFIGS + "nextActive=5\n", TWO_CONFIGS.replace("out=6", "out=invalid", 1)):
            with self.assertRaises(ValueError):
                check_interface(text)


class LocalReports(unittest.TestCase):
    def test_archive(self):
        folder = Path(__file__).resolve().parent / "reports/A4L"
        for name, sd, full in (("QM15",False,11), ("QM16",True,14), ("QM17",True,13)):
            path = folder / (name + ".TXT")
            if not path.is_file():
                self.skipTest("Local A4L reports not installed")
            with self.subTest(report=name):
                text = read_report(path)
                row = analyze(text)
                self.assertIs(row["sd"], sd)
                self.assertIs(row["descriptorMatch"], True)
                self.assertEqual(row["verdict"], "HOST637_NO_SYN")
                self.assertEqual((row["startMs"],row["lwFull"],row["lwSyn7000"]), (7,full,0))
                for field in ("postStartControlMessages", "firstReadArmedMs",
                              "preStartUnicastConfirmed", "declaredAddressMatchesLiveInterface"):
                    self.assertIsNone(row[field])
                for bad in (text.replace("6.39 /", "6.38 /", 1), text.split("[END]")[0],
                            text.replace("startMs=7", "startMs=7 startMs=7", 1)):
                    with self.assertRaises(ValueError):
                        analyze(bad)


class NewTiming640(unittest.TestCase):
    fixture = Path(__file__).resolve().parent / "driver/iphone/testdata/sd640_sim_metadata.txt"

    def test_delivered_timeline(self):
        text = self.fixture.read_text(encoding="utf-8")
        self.assertEqual(assess(text), "HOST637_TCP_DATA")
        row = analyze(text)
        self.assertEqual(row["version"], "6.40")
        self.assertEqual(row["verdict"], "HOST637_TCP_DATA")
        self.assertEqual(row["eventFlags"], 0x7ffff)
        self.assertEqual(row["readyMask"], 15)
        self.assertEqual(row["origin"], "post60_entry")
        self.assertTrue(all(row["ready"].values()))
        self.assertEqual(row["preStartMessages"], [{"ms": 65, "kind": 17152, "length": 36}])
        self.assertEqual(row["afterStartControl"]["messages"], 1)
        self.assertEqual(row["afterStartControl"]["timeouts"], 24)
        self.assertEqual(row["afterStartControl"]["first"][0],
                         {"ms": 160, "kind": 20481, "length": 11})
        self.assertEqual(row["neighbor"]["state"], "reachable")
        self.assertEqual(row["incomingToUs"]["tcp7000"], 5)
        events = row["eventsMs"]
        self.assertLessEqual(events["firstPump"], events["firstReadSubmit"])
        self.assertLessEqual(events["firstIpv6"], events["firstSyn7000"])
        self.assertLessEqual(events["firstSyn7000"], events["firstSynAckWritten"])
        self.assertLessEqual(events["firstAccepted"], events["firstData"])
        self.assertLessEqual(events["firstData"], events["firstClosed"])

    def test_rejects_counter_mismatch(self):
        text = self.fixture.read_text(encoding="utf-8")
        for old, new in (("lwTPollStored=1", "lwTPollStored=2"),
                         ("startSeqCount=1", "startSeqCount=0"),
                         ("lwTReady=15", "lwTReady=14"),
                         ("lwTFlags=524287", "lwTFlags=524288")):
            with self.subTest(field=old):
                mutated = text.replace(old, new, 1)
                expected = "HOST640_ENDPOINT_MISMATCH" if old == "lwTReady=15" else "POST_AUTH_NCM_INCOMPLETE"
                self.assertEqual(assess(mutated), expected)


if __name__ == "__main__":
    unittest.main()
