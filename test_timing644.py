"""Unit checks for read-only 6.44 Config 6 (NCM IF 3/4, uif=3) report parsing."""
from pathlib import Path
import unittest

from timing644 import analyze644

FIXTURE = Path(__file__).resolve().parent / "driver/iphone/testdata/sd644_sim_metadata.txt"


class Timing644(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = FIXTURE.read_text(encoding="utf-8")

    def test_config6_immediate_start_and_no_companion_spoof(self):
        row = analyze644(self.text)
        self.assertEqual(row["version"], "6.44")
        self.assertEqual(row["verdict"], "HOST637_TCP_DATA")
        self.assertTrue(row["descriptorMatch"])
        self.assertEqual(row["configValue"], 6)
        self.assertEqual(row["uif"], 3)
        self.assertEqual(row["lwClReply"], 0)
        self.assertEqual(row["config6"]["activeConfig"], 6)
        self.assertEqual(row["config6"]["ncmUif"], 3)
        self.assertTrue(row["config6"]["descriptorMatch"])
        self.assertEqual(row["config6"]["companionReply"], 0)
        self.assertEqual(row["start"]["sends"], 1)
        self.assertEqual(row["start"]["retries"], 0)
        self.assertEqual(row["start"]["delayAfterReadyMs"], 0)
        self.assertIn("reachable", row["neighbor"]["seenStates"])
        self.assertIsNotNone(row["eventsMs"]["firstSyn7000"])

    def test_four_sends_bounded_retries_checked(self):
        extra = self.text.replace(
            "lwRxBlocks=7 lwStartRetry=0 lwErr=0",
            "lwRxBlocks=7 lwStartRetry=3 lwErr=0", 1,
        ).replace("ncmStartCount=1 ncmSynAny=0", "ncmStartCount=4 ncmSynAny=0", 1)
        extra = extra.replace("ncmStartAgainMs=0", "ncmStartAgainMs=35400", 1)
        row = analyze644(extra)
        self.assertEqual(row["start"]["sends"], 4)
        self.assertEqual(row["start"]["retries"], 3)
        for bad in (
            extra.replace("ncmStartCount=4", "ncmStartCount=3", 1),
            extra.replace("lwStartRetry=3", "lwStartRetry=4", 1),
            extra.replace("ncmStartAgainMs=35400", "ncmStartAgainMs=0", 1),
        ):
            with self.assertRaises(ValueError):
                analyze644(bad)

    def test_descriptor_mismatch_and_wrong_version_detected(self):
        wrong_uif = self.text.replace("ncmUif=3 ", "ncmUif=4 ", 1)
        self.assertFalse(analyze644(wrong_uif)["descriptorMatch"])
        with self.assertRaises(ValueError):
            analyze644(self.text.replace("CEProbe 6.44 /", "CEProbe 6.43 /", 1))


if __name__ == "__main__":
    unittest.main()
