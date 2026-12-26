"""Unit checks for read-only 6.43 timing / RouteGuidance-identification run parsing."""
from pathlib import Path
import unittest

from timing643 import analyze643

FIXTURE = Path(__file__).resolve().parent / "driver/iphone/testdata/sd643_sim_metadata.txt"


class Timing643(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = FIXTURE.read_text(encoding="utf-8")

    def test_complete_start_waited_for_peer(self):
        row = analyze643(self.text)
        self.assertEqual(row["version"], "6.43")
        self.assertEqual(row["verdict"], "HOST637_TCP_DATA")
        self.assertEqual(row["start"]["firstMs"], 1570)
        self.assertEqual(row["start"]["delayAfterReadyMs"], 1455)
        self.assertTrue(row["start"]["peerSeenBeforeStart"])
        self.assertGreaterEqual(row["start"]["prePeerGraceMs"], 490)
        self.assertEqual(row["start"]["sends"], 1)
        self.assertEqual(row["start"]["retries"], 0)
        self.assertIn("reachable", row["neighbor"]["seenStates"])
        self.assertFalse(row["start"]["lastRetryAfterPeerNa"])
        self.assertEqual(row["eventsMs"]["firstSyn7000"], 1600)

    def test_four_sends_allowed_and_after_na_flagged(self):
        extra = self.text.replace(
            "lwRxBlocks=7 lwStartRetry=0 lwErr=0",
            "lwRxBlocks=7 lwStartRetry=3 lwErr=0", 1,
        ).replace("ncmStartCount=1 ncmSynAny=0", "ncmStartCount=4 ncmSynAny=0", 1)
        extra = extra.replace("ncmStartAgainMs=0", "ncmStartAgainMs=35400", 1)
        extra = extra.replace("ncmFirstPeerNaMs=140", "ncmFirstPeerNaMs=35000", 1)
        row = analyze643(extra)
        self.assertEqual(row["start"]["sends"], 4)
        self.assertEqual(row["start"]["retries"], 3)
        self.assertTrue(row["start"]["lastRetryAfterPeerNa"])
        for bad in (
            extra.replace("ncmStartCount=4", "ncmStartCount=3", 1),
            extra.replace("lwStartRetry=3", "lwStartRetry=4", 1),
            extra.replace("ncmStartAgainMs=35400", "ncmStartAgainMs=0", 1),
        ):
            with self.assertRaises(ValueError):
                analyze643(bad)

    def test_start_timestamp_and_grace_are_checked(self):
        with self.assertRaises(ValueError):
            analyze643(self.text.replace("ncmFirstStartMs=1570", "ncmFirstStartMs=1571", 1))
        early = self.text.replace("lwTStartAtMs=1570", "lwTStartAtMs=100", 1)
        early = early.replace("ncmFirstStartMs=1570", "ncmFirstStartMs=100", 1)
        with self.assertRaises(ValueError):
            analyze643(early)
        too_soon = self.text.replace("lwTRxMs=125", "lwTRxMs=1500", 1)
        with self.assertRaises(ValueError):
            analyze643(too_soon)

    def test_wrong_version_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze643(self.text.replace("CEProbe 6.43 /", "CEProbe 6.42 /", 1))


if __name__ == "__main__":
    unittest.main()
