"""Synthetic, counter-only fixtures: do not depend on private or historical car logs."""
import unittest

from driver.iphone import link666, pair_check, report673


def fixture(polls=3, accepts=1, rx=16800):
    kept = min(240, polls)
    events = "\n".join(["S66 1 1 0"] + [f"P66 {2 + 50*i} 2 0" for i in range(kept)])
    return f"""{report673.HEADER}
lwMac=1 lwSyn7000=1 lwStage=1 lwAccepted=1 lwBytes=500 lwClosed=0 lwErrors=0 lwRxBlocks=88 lwStartRetry=0 lwErr=0 lwMs=60025
lwTFlags=15 lwTReady=15 lwTBootMs=0 lwTReadyMs=0 lwTStartAtMs=1 lwTStartDoneMs=2 lwTPumpMs=0 lwTInMs=0
lwTSaMs=1 lwTAcceptedMs=1 lwTDataMs=2 lwTClosedMs=0 lwTPreFirstMs=0 lwTPreIdMs=0 lwTMaxGap=46 lwTPumpCalls=5300 lwTInSubmits=89
lwTPoll={polls} lwTPollMsg=0 lwTPollTimeout={polls} lwTPollError=0 lwTPollStored=0 lwTPollMore=0
trace666Polls={kept} trace666Sends=1 trace666Lost={polls-kept}
{events}
trace668Starts=1 trace668Lost=0 trace668LastCtrlAt=0 trace668Nd=0 trace668NdLost=0
A68 at=1 reason=1 rc=0 ready=15 netState=1 ndState=2 ndSeen=4 ndQueued=0 phone=1 rxBlocks=4 frIPv6=5 frTCP=0 syn=0 accepted=0 bytes=0 queued=4 submitted=4 full=3 nsFull=1 naFull=0 failures=0 inPending=0 pollMsg=0 pollTimeout=0 pollError=0 lastCtrlMs=0
lwS645Armed=0 lwS645Svc=0 lwS645InMs=0 lwS645MaxNoIn=59997 lwS645OutTo=0 lwS645OutStop=0 lwS645InTo=0 lwS645InStop=1 lwS645OutMaxMs=46 lwS645PollMs=0 lwS645MaxPoll=0
lwN670MfiCertLen=0 lwN670SapBodyLen=0 lwN670EncRespErr=0 lwN670Setup1Seen=1 lwN670Setup2Seen=1 lwN670RecordSeen=1 lwN670CommandSeen=3 lwN670FeedbackSeen=3
lwN670TeardownSeen=0 lwN670OtherRtspSeen=0 lwN670EvAccepted=1 lwN670EvRxBytes=0 lwN670NtpRx=0 lwN670NtpTx=0 lwN670ScrAccepted={accepts} lwN670ScrRxBytes={rx}
wipe46=1 dllWiped=1 preWiped=1 muxConns=0 muxTx=0 muxRx=0 muxReads=0 partialAcks=0
RuleAbsent=1 cleanupCode=0
dllRemoved=1
[END]
"""


def details(text):
    return pair_check.summary(text, details=True)


class Report673Tests(unittest.TestCase):
    def test_screen_bytes_are_not_frames(self):
        text = "\ufeff" + fixture(1109).replace("\n", "\r\n")
        self.assertEqual(pair_check.assess(text), "SD673_METADATA_ONLY")
        self.assertEqual(pair_check.summary(text), pair_check.assess(text))
        result = details(text)
        self.assertIn("screen=BYTES_ONLY accepts=1 rxBytes=16800", result)
        self.assertIn("completeFrame=NOT_MEASURED decoded=NOT_MEASURED presented=NOT_MEASURED", result)
        self.assertIn("setup1=1 setup2=1 record=1", result)
        self.assertIn("polls=1109 keptPolls=240 omittedPolls=869", result)
        self.assertIn("inSubmits=89 rxBlocks=88 legacyInTiming=UNRELIABLE", result)

    def test_accept_without_bytes_and_no_accept(self):
        self.assertIn("screen=ACCEPTED_NO_BYTES", details(fixture(rx=0)))
        self.assertIn("screen=NO_ACCEPT", details(fixture(accepts=0, rx=0)))
        self.assertIn("bytes-without-accept", details(fixture(accepts=0)))

    def test_start_trigger_and_ready_delay_are_independent_of_legacy_in_timing(self):
        text = (fixture(0).replace("S66 1 1 0", "S66 1891 5 0")
                .replace("A68 at=1 reason=1", "A68 at=1891 reason=5")
                .replace("lwTReadyMs=0 lwTStartAtMs=1 lwTStartDoneMs=2",
                         "lwTReadyMs=889 lwTStartAtMs=1891 lwTStartDoneMs=1897"))
        self.assertIn("firstStartTrigger=FALLBACK_1S readyToAttemptMs=1002", details(text))
        self.assertIn("readyToAttemptMs=NA", details(text.replace("lwTFlags=15", "lwTFlags=13")))
        self.assertIn("start-snapshot", details(text.replace("reason=5", "reason=1")))
        self.assertIn("start-clock", details(text.replace("lwTStartAtMs=1891", "lwTStartAtMs=1920")))

    def test_empty_start_trace_does_not_invent_an_attempt(self):
        lines = [l for l in fixture(0).splitlines() if not l.startswith(("S66 ", "A68 "))]
        text = ("\n".join(lines).replace("trace666Sends=1", "trace666Sends=0")
                .replace("trace668Starts=1", "trace668Starts=0").replace("lwTFlags=15", "lwTFlags=3")
                .replace("lwTStartAtMs=1 lwTStartDoneMs=2", "lwTStartAtMs=0 lwTStartDoneMs=0"))
        self.assertIn("firstStartTrigger=NOT_OBSERVED readyToAttemptMs=NA", details(text))

    def test_trace_at_and_across_capacity(self):
        for n in (0, 1, 239, 240, 241, 1109, 1200):
            with self.subTest(n=n):
                result = details(fixture(n))
                self.assertIn("trace666=" + ("TRUNCATED" if n > 240 else "COMPLETE"), result)
                self.assertIn(f"omittedPolls={max(0, n-240)} ", result)
                self.assertIn("lastKeptPollAtMs=" + (str(2 + 50*(min(n, 240)-1)) if n else "NA"), result)

    def test_truncated_detail_still_has_full_totals(self):
        text = fixture(241).replace("lwTPollTimeout=241 lwTPollError=0", "lwTPollTimeout=240 lwTPollError=1")
        self.assertIn("timeouts=240 errors=1", details(text))
        self.assertIn("trace-prefix", details(text.replace("Timeout=240 lwTPollError=1",
                                                           "Timeout=239 lwTPollError=2")))

    def test_inconsistent_trace_is_not_a_truncated_trace(self):
        for before, after in (
            ("trace666Lost=869", "trace666Lost=868"), ("trace666Polls=240", "trace666Polls=239"),
            ("trace666Sends=1", "trace666Sends=2"), ("trace668Starts=1", "trace668Starts=0"),
            ("lwTPollTimeout=1109", "lwTPollTimeout=1108"), ("P66 2 2 0\n", ""),
            ("P66 2 2 0", "P66 2 9 0"), ("P66 52 2 0", "P66 0 2 0"),
            ("P66 2 2 0", "P66 2 3 0"), ("S66 1 1 0", "S66 1 1 99"),
        ):
            with self.subTest(before=before, after=after):
                self.assertEqual(pair_check.assess(fixture(1109).replace(before, after)), "SD673_INCONSISTENT")

    def test_bad_or_missing_counter_never_defaults_to_zero(self):
        for token in ("", "lwN670ScrRxBytes=1 lwN670ScrRxBytes=2", "lwN670ScrRxBytes=-1",
                      "lwN670ScrRxBytes=４", "lwN670ScrRxBytes=4294967296", "lwN670ScrRxBytes=bad"):
            with self.subTest(token=token):
                bad = fixture().replace("lwN670ScrRxBytes=16800", token)
                self.assertEqual(pair_check.assess(bad), "SD673_INCONSISTENT")
                self.assertNotIn("screen=", details(bad))

    def test_envelope_and_old_version_boundaries(self):
        text = fixture()
        self.assertEqual(details(text.replace("[END]", "")), "INCOMPLETE")
        self.assertEqual(details(text + "[END]\n"), "INCOMPLETE")
        self.assertEqual(details(text + text), "MIXED_REPORT")
        self.assertEqual(details(text.replace("full-duplex", "other")), "WRONG_VERSION")
        self.assertEqual(details(text.replace("6.73", "6.72")), "MIXED_REPORT")
        self.assertFalse(link666.consistent(fixture(1109).splitlines()))

    def test_mixed_lab_or_private_markers(self):
        text = fixture()
        self.assertEqual(details(text.replace("[END]", "labOnly=1\n[END]")), "MIXED_REPORT")
        self.assertEqual(details(text.replace("[END]", "SessionID=redacted\n[END]")), "LEAK")
        self.assertNotIn("do-not-echo", details(text.replace("[END]", "note=do-not-echo\n[END]")))
        self.assertNotIn("do-not-echo", details(text.replace("16800", "do-not-echo")))

    def test_cleanup_and_wipe_flags_are_not_ignored(self):
        for key in ("RuleAbsent", "dllRemoved", "wipe46", "dllWiped", "preWiped"):
            with self.subTest(key=key):
                edited = fixture().replace(key + "=1", key + "=0")
                self.assertEqual(details(edited), "CLEANUP" if key in ("RuleAbsent", "dllRemoved") else "WIPE")
        self.assertEqual(details(fixture().replace("cleanupCode=0", "cleanupCode=2")), "CLEANUP")


if __name__ == "__main__":
    unittest.main()
