"""Unit checks for read-only 6.41 timing/retry report parsing."""
from pathlib import Path
import unittest

from timing641 import analyze641

FIXTURE = Path(__file__).resolve().parent / "driver/iphone/testdata/sd641_sim_metadata.txt"


class Timing641(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = FIXTURE.read_text(encoding="utf-8")

    def test_complete_start_waited_for_peer(self):
        row = analyze641(self.text)
        self.assertEqual(row["version"], "6.41")
        self.assertTrue(row["sd"])
        self.assertEqual(row["verdict"], "HOST637_TCP_DATA")
        self.assertEqual(row["start"]["firstMs"], 1570)
        self.assertEqual(row["start"]["delayAfterReadyMs"], 1455)
        self.assertTrue(row["start"]["peerSeenBeforeStart"])
        self.assertGreaterEqual(row["start"]["prePeerGraceMs"], 490)
        self.assertEqual(row["start"]["sends"], 1)
        self.assertEqual(row["start"]["retries"], 0)
        self.assertEqual(row["start"]["linkReadyMs"], 125)
        self.assertEqual(row["start"]["peerNaMs"], 140)
        self.assertIsNone(row["start"]["probeNsMs"])
        self.assertEqual(row["neighbor"]["state"], "reachable")
        self.assertEqual(row["eventsMs"]["firstSyn7000"], 1600)

    def test_retry_metadata_must_agree(self):
        extra = self.text.replace(
            "lwRxBlocks=7 lwStartRetry=0 lwErr=0",
            "lwRxBlocks=7 lwStartRetry=1 lwErr=0", 1,
        ).replace("ncmStartCount=1 ncmSynAny=0", "ncmStartCount=2 ncmSynAny=0", 1)
        extra = extra.replace("ncmStartAgainMs=0", "ncmStartAgainMs=9000", 1)
        row = analyze641(extra)
        self.assertEqual(row["start"]["sends"], 2)
        self.assertEqual(row["start"]["retries"], 1)
        self.assertEqual(row["start"]["lastRetryMs"], 9000)
        for bad in (
            extra.replace("ncmStartCount=2", "ncmStartCount=1", 1),
            extra.replace("ncmStartAgainMs=9000", "ncmStartAgainMs=0", 1),
            extra.replace("lwStartRetry=1", "lwStartRetry=2", 1),
        ):
            with self.assertRaises(ValueError):
                analyze641(bad)

    def test_start_timestamp_and_grace_are_checked(self):
        with self.assertRaises(ValueError):
            analyze641(self.text.replace("ncmFirstStartMs=1570", "ncmFirstStartMs=1571", 1))
        early = self.text.replace("lwTStartAtMs=1570", "lwTStartAtMs=100", 1)
        early = early.replace("ncmFirstStartMs=1570", "ncmFirstStartMs=100", 1)
        with self.assertRaises(ValueError):
            analyze641(early)
        too_soon = self.text.replace("lwTRxMs=125", "lwTRxMs=1500", 1)
        with self.assertRaises(ValueError):
            analyze641(too_soon)

    def test_wrong_version_is_rejected(self):
        with self.assertRaises(ValueError):
            analyze641(self.text.replace("CEProbe 6.41 /", "CEProbe 6.40 /", 1))


if __name__ == "__main__":
    unittest.main()
