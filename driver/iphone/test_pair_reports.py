"""Regression checks on the project's local, metadata-only reports."""
import unittest
from codecs import BOM_UTF16_LE, BOM_UTF16_BE
from pathlib import Path

from driver.iphone.pair_check import assess, compare, summary


def report(name):
    src = Path(__file__).resolve().parents[2] / "reports" / "A4L" / (name + ".TXT")
    data = src.read_bytes()
    return data.decode("utf-16" if data.startswith((BOM_UTF16_LE, BOM_UTF16_BE)) else "utf-8-sig")


class CheckReports(unittest.TestCase):
    def test_actual(self):
        for name, result in {
            "PR01": "PAIR_TLS12_ONLY", "CK01": "CARKIT_PORT_ONLY", "KS01": "CARKIT_TLS_ONLY",
            "IS01": "IAP2_SYNC_ONLY", "CM01": "CSM_IDENTIFICATION_REQUEST",
            "DI01": "IDENT_REJECTED", "DP01": "MODE_NOT_REQUESTED",
            "IU01": "POST_MODE_NOT_MATCHED", "PO01": "IDENT_REJECTED",
            "MF01": "IDENT_REJECTED", "LC01": "IDENT_REJECTED", "PW01": "IDENT_REJECTED",
            "V101": "CSM_CERT_REQUEST",
            "PP01": "POST_AUTH_AIRPLAY_OUT_REACHABLE",
            "PQ01": "POST_AUTH_CARPLAY_AVAILABLE",
            "PS01": "POST_AUTH_NCM_ERROR",
            "PT01": "POST_AUTH_NCM_ERROR",
            "PT02": "POST_AUTH_AIRPLAY_OUT_REACHABLE",
        }.items():
            with self.subTest(name=name):
                self.assertEqual(assess(report(name)), result)

    def test_ncm617_actual_comparison(self):
        # PT01 has an outer rxIF=5 frame, not a frame on the selected A path.
        # PT02 has Echo Replies but no peer NA or TCP connection.
        table = compare(report("PT02"), report("PT01"))
        rows = [line.split() for line in table.splitlines()]
        for key, a, b in (
                ("ncmDataIf", "3", "5"), ("ncmFrames", "0", "8"),
                ("ncmOutOk", "0", "8"), ("ncmPeerNa", "0", "0"),
                ("ncmEchoReply", "0", "2"), ("ncmSyn", "0", "0"),
                ("ncmRestore", "0", "1")):
            with self.subTest(field=key):
                self.assertIn([key, a, b], rows)

    def ncm617_example(self, mode=1):
        # In-memory only. PS01 and PP01 are metadata for two different runs,
        # not evidence that either path has been exercised in 6.17.
        text = report("PS01").replace("CEProbe 6.16 / ", "CEProbe 6.17 / ")
        if mode == 1:
            metrics = ("ncmMode=1 ncmUif=3 ncmCtrlIf=2 ncmDataIf=3\n"
                       "ncmMacRead=0 ncmIdMatch=1 ncmInTimeout=20 ncmOutTimeout=6\n"
                       "ncmOutOk=0 ncmFirstOutMs=0 ncmFirstFrameMs=0 ncmRestore=0\n"
                       "ncmInTry=20 ncmOutTry=6 ncmStage=6 ncmMacCtrlIf=2")
        else:
            other = report("PP01")
            text = (text[:text.index("ncmOpen=")]
                    + other[other.index("ncmOpen="):other.index("ncmTcpSynAck=")]
                    + text[text.index("ncmTcpSynAck="):])
            metrics = ("ncmMode=2 ncmUif=3 ncmCtrlIf=4 ncmDataIf=5\n"
                       "ncmMacRead=1 ncmIdMatch=0 ncmInTimeout=17 ncmOutTimeout=0\n"
                       "ncmOutOk=8 ncmFirstOutMs=0 ncmFirstFrameMs=24 ncmRestore=1\n"
                       "ncmInTry=26 ncmOutTry=8 ncmStage=6 ncmMacCtrlIf=2")
        return text.replace("ncmOpen=", f"selectedMode={mode}\n{metrics}\nncmOpen=")

    def test_ncm617_comparison(self):
        a, b = self.ncm617_example(), self.ncm617_example(2)
        self.assertEqual(assess(a), "POST_AUTH_NCM_ERROR")
        self.assertEqual(assess(b), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("ncmFirstFrameMs=-", summary(a, details=True))
        self.assertIn("ncmFirstOutMs=0", summary(b, details=True))
        self.assertIn("ncmFirstFrameMs=24", summary(b, details=True))
        table = compare(b, a)
        self.assertEqual(table, compare(a, b))
        self.assertIn("ncmFrames 0 9", " ".join(table.split()))
        self.assertIn("ncmSyn 0 0", " ".join(table.split()))
        self.assertNotIn("TCP_ESTABLISHED", table)
        for invalid in (a, report("PS01"), b+b, b.replace("ncmMacCtrlIf=2", ""),
                        b.replace("ncmRestore=1", "ncmRestore=2"), b+"BEGIN "):
            with self.assertRaises(ValueError):
                compare(a, invalid)

    def test_ncm617_progress(self):
        b = self.ncm617_example(2).replace("ncmFrames=9", "ncmFrames=11").replace("ncmErr=0", "ncmErr=6")
        for marker, count, result in [
                ("ncmSyn", 10, "TCP_SYN_SEEN"),
                ("ncmTcpSynAck", 1, "SYN_ACK"),
                ("ncmTcpEstablished", 1, "TCP_ESTABLISHED"),
                ("ncmRtspInfo", 1, "INFO_ANSWERED")]:
            b = b.replace(marker+"=0", marker+"="+str(count))
            self.assertEqual(assess(b), "POST_AUTH_AIRPLAY_"+result)

    def test_ncm617_recovery_and_passive_traffic(self):
        # The first failed OUT stays in ncmErr, even if a later USB write works.
        rx = (self.ncm617_example().replace("ncmBlocks=0 ncmFrames=0", "ncmBlocks=1 ncmFrames=1")
              .replace("ncmInTry=20", "ncmInTry=21"))
        self.assertEqual(assess(rx), "POST_AUTH_AIRPLAY_NCM_RX_ONLY")
        self.assertEqual(assess(rx.replace("ncmPeerNa=0", "ncmPeerNa=1")),
                         "POST_AUTH_AIRPLAY_NCM_RX_ONLY")
        self.assertEqual(assess(rx.replace("ncmSyn=0", "ncmSyn=1")), "POST_AUTH_AIRPLAY_TCP_SYN_SEEN")
        sent = rx.replace("ncmOutTry=6", "ncmOutTry=7").replace("ncmOutOk=0", "ncmOutOk=1")
        self.assertEqual(assess(sent), "POST_AUTH_AIRPLAY_NCM_RX_OUT_SENT")
        replied = self.ncm617_example(2).replace("ncmErr=0", "ncmErr=6")
        self.assertEqual(assess(replied), "POST_AUTH_AIRPLAY_OUT_REACHABLE")

    def test_ncm617_early_exit(self):
        early = report("DP01").replace("CEProbe 5.2 / ", "CEProbe 6.17 / ")
        self.assertEqual(assess(early), "MODE_NOT_REQUESTED")
        selected = early.replace("[END]", "selectedMode=2\n[END]")
        self.assertEqual(summary(selected, details=True), "MODE_NOT_REQUESTED\nmode=B")
        self.assertEqual(summary(selected+"BEGIN ", details=True), "LEAK")
        failed = (self.ncm617_example().replace("ncmOpen=1", "ncmOpen=0")
                  .replace("startResult=1", "startResult=0").replace("startLen=133", "startLen=0")
                  .replace("ncmStage=6", "ncmStage=4").replace("ncmErr=6", "ncmErr=12")
                  .replace("ncmInTry=20", "ncmInTry=0").replace("ncmOutTry=6", "ncmOutTry=0")
                  .replace("ncmInTimeout=20", "ncmInTimeout=0").replace("ncmOutTimeout=6", "ncmOutTimeout=0")
                  .replace("ncmStartRetry=2", "ncmStartRetry=0"))
        self.assertEqual(assess(failed), "POST_AUTH_AIRPLAY_NCM_FAILED")
        self.assertIn("ncmStage=4", summary(failed, details=True))

    def test_ncm617_reject_bad_counters(self):
        text = self.ncm617_example(2)
        for old, replacement in (
                ("ncmCtrlIf=4", "ncmCtrlIf=2"), ("ncmUif=3", "ncmUif=5"),
                ("selectedMode=2", "selectedMode=1"), ("ncmMode=2", "ncmMode=3"),
                ("ncmInTimeout=17", "ncmInTimeout=18"), ("ncmMacRead=1", "ncmMacRead=2"),
                ("ncmOutTry=8", "ncmOutTry=7"), ("ncmStage=6", "ncmStage=6 ncmStage=6"),
                ("ncmRtspInfo=0", "ncmRtspInfo=1"), ("ncmFirstFrameMs=24", "ncmFirstFrameMs=-1"),
                ("ncmFirstOutMs=0", "ncmFirstOutMs=4294967296"), ("ncmMacCtrlIf=2", "")):
            with self.subTest(field=old, replacement=replacement):
                self.assertIn(old, text)
                self.assertEqual(assess(text.replace(old, replacement)), "POST_AUTH_NCM_INCOMPLETE")
        for code in ("0", "2"):
            self.assertEqual(assess(text.replace("ncmRestore=1", "ncmRestore="+code)), "CLEANUP")
        self.assertEqual(summary(text+"BEGIN ", details=True), "LEAK")

    def test_ncm618_actual_no_peer_reply(self):
        a, b = report("PU01"), report("PU02")
        for sample in (a, b):
            self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_NO_REPLY")
        rows = [line.split() for line in compare(b, a).splitlines()]
        for pair in ("ncmUif 3 5", "ncmDataIf 5 5", "ncmFrames 8 7",
                     "ncmOutOk 9 8", "ncmPeerNa 0 0", "ncmEchoReply 0 0", "ncmSyn 0 0"):
            self.assertIn(pair.split(), rows)

    def ncm618_example(self, mode):
        # Synthetic reports only: reuse the shapes of the 6.17 B counters.
        text = report("PT02").replace("CEProbe 6.17 / ", "CEProbe 6.18 / ")
        return (text.replace("selectedMode=2", f"selectedMode={mode}")
                .replace("ncmMode=2", f"ncmMode={mode}")
                .replace("ncmUif=3", f"ncmUif={3 if mode == 1 else 5}"))

    def test_ncm618_same_path_two_declarations(self):
        a, b = (self.ncm618_example(i) for i in (1, 2))
        for sample in (a, b):
            self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("mode=A ncmUif=3", summary(a, details=True))
        self.assertIn("mode=B ncmUif=5", summary(b, details=True))
        table = compare(b, a)
        self.assertEqual(table, compare(a, b))
        rows = [line.split() for line in table.splitlines()]
        for pair in ("ncmUif 3 5", "ncmCtrlIf 4 4", "ncmDataIf 5 5",
                     "ncmMacCtrlIf 2 2", "ncmRestore 1 1", "ncmSyn 0 0"):
            self.assertIn(pair.split(), rows)
        connected = b.replace("ncmSyn=0", "ncmSyn=1")
        self.assertEqual(assess(connected), "POST_AUTH_AIRPLAY_TCP_SYN_SEEN")
        self.assertIn("ncmSyn 0 1", " ".join(compare(connected, a).split()))

    def test_ncm618_reject_mismatched_observations(self):
        a, b = (self.ncm618_example(i) for i in (1, 2))
        for first, second in ((a, report("PT02")), (report("PT01"), b), (a, a), (b, b)):
            with self.assertRaises(ValueError):
                compare(first, second)
        for left, right in ((a, b), (b, a)):
            for key in ("ncmUif", "ncmMode", "selectedMode"):
                old = next(t for t in left.split() if t.startswith(key+"="))
                new = next(t for t in right.split() if t.startswith(key+"="))
                self.assertEqual(assess(left.replace(old, new)), "POST_AUTH_NCM_INCOMPLETE")
            for old, new in (("ncmCtrlIf=4", "ncmCtrlIf=2"), ("ncmDataIf=5", "ncmDataIf=3"),
                             ("ncmMacCtrlIf=2", "ncmMacCtrlIf=4")):
                with self.assertRaises(ValueError):
                    compare(left.replace(old, new), right)
        self.assertEqual(assess(a.replace("selectedMode=1", "")), "POST_AUTH_NCM_INCOMPLETE")

    def test_ncm618_transport_group_rejection(self):
        sample = (self.ncm618_example(2).replace("postIdResult=1", "postIdResult=2")
                  .replace("postIdKind=7426", "postIdKind=7427")
                  .replace("postRejectMask=0", "postRejectMask=65536")
                  .replace("ncmStage=6", "ncmStage=0").replace("ncmOpen=1", "ncmOpen=0")
                  .replace("startResult=1", "startResult=0").replace("availWired=1", "availWired=2"))
        self.assertEqual(summary(sample, details=True), "POST_AUTH_IDENT_REJECTED_FIELD16\nmode=B")
        self.assertEqual(assess(sample.replace("postRejectOther=0", "postRejectOther=1")),
                         "POST_AUTH_IDENT_REJECTED")
        with self.assertRaises(ValueError):
            compare(self.ncm618_example(1), sample)

    def test_ncm618_restore_required_on_both_arms(self):
        for mode in (1, 2):
            sample = self.ncm618_example(mode)
            for code in (0, 2):
                bad = sample.replace("ncmRestore=1", f"ncmRestore={code}")
                self.assertEqual(assess(bad), "CLEANUP")
                with self.assertRaises(ValueError):
                    compare(bad, self.ncm618_example(3-mode))
            self.assertEqual(summary(sample+"BEGIN ", details=True), "LEAK")

    def test_mac619_actual(self):
        sample = report("PV01")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_NO_REPLY")
        details = summary(sample, details=True).split()
        for field in ("ctrl2=valid", "ctrl4=valid", "macRelation=different",
                      "ncmMacCtrlIf=2", "ncmSyn=0", "ncmRestore=1"):
            self.assertIn(field, details)

    def reply621_example(self):
        sample = report("PX01").replace("CEProbe 6.20 / ", "CEProbe 6.21 / ")
        return sample.replace("macRelation=2", "macRelation=2\n"
                              "nsOk=2 echoOk=2 naSeen=2 echoSeen=1\n"
                              "naMs=12 echoMs=0 peerIpChanges=1 peerMacChanges=0")

    def test_reply621_match_and_miss(self):
        sample = self.reply621_example()
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("echoMs=-", summary(sample, details=True))
        miss = sample.replace("naMs=12", "naMs=0").replace("ncmPeerNa=1", "ncmPeerNa=0")
        self.assertEqual(assess(miss), "POST_AUTH_AIRPLAY_UNMATCHED_REPLY")
        same_tick = miss.replace("ncmEchoReply=0", "ncmEchoReply=1")
        self.assertEqual(assess(same_tick), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("echoMs=0", summary(same_tick, details=True))
        failed = miss.replace("nsOk=2 echoOk=2", "nsOk=0 echoOk=0")
        self.assertEqual(assess(failed), "POST_AUTH_AIRPLAY_PROBE_WRITE_FAILED")
        with self.assertRaises(ValueError):
            compare(sample, sample)

    def test_records624(self):
        sample = report("QA01").replace("CEProbe 6.23 /", "CEProbe 6.24 /")
        row = "rrA=1 rrAAAA=2 rrPtr=2 rrSrv=1 rrTxt=1"
        sample = sample.replace("nsOk=2",row+"\nrrOther=1 rrZero=2 rrZeroService=1 rrAddressOnly=2 rrEmpty=1\nnsOk=2")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("rrZeroService=1", summary(sample, details=True))
        for old, new in ((row,""), ("rrEmpty=1","rrEmpty=6"), ("rrZero=2","rrZero=0"),
                         ("rrAddressOnly=2","rrAddressOnly=4"), ("rrPtr=2","rrPtr=9999")):
            self.assertEqual(assess(sample.replace(old,new)), "POST_AUTH_NCM_INCOMPLETE")

    def test_availability_not_seen624_actual(self):
        # Real QB01: the 8-message post-auth window filled up before 0x4300,
        # so start, NCM and the 6.24 record counters were never reached.
        sample = report("QB01")
        self.assertEqual(assess(sample), "POST_AUTH_AVAILABILITY_NOT_SEEN")
        for field in ("postSeqCount=8", "postLastKind=16725", "availWired=2",
                      "startResult=0", "ncmOpen=0", "ncmSyn=0", "cleanupCode=0",
                      "dllRemoved=1"):
            self.assertIn(field, sample)
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=9")),
                         "POST_AUTH_TRACE_INCOMPLETE")

    def test_window625(self):
        # 6.25 keeps the 6.24 record counters and widens the post-auth trace to 16.
        sample = report("QB01").replace("CEProbe 6.24 /", "CEProbe 6.25 /")
        self.assertEqual(assess(sample), "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=16")),
                         "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=17")),
                         "POST_AUTH_TRACE_INCOMPLETE")
        self.assertEqual(assess(report("QB01").replace("postSeqCount=8", "postSeqCount=16")),
                         "POST_AUTH_TRACE_INCOMPLETE")
        nine = (sample.replace("postSeqCount=8", "postSeqCount=9")
                .replace("postLastKind=16725", "postLastKind=17152")
                .replace("postLastLen=11", "postLastLen=75"))
        self.assertEqual(assess(nine), "POST_AUTH_AVAILABILITY_NOT_SEEN")
        row = "rrA=1 rrAAAA=2 rrPtr=2 rrSrv=1 rrTxt=1"
        records = report("QA01").replace("CEProbe 6.23 /", "CEProbe 6.25 /")
        records = records.replace(
            "nsOk=2", row + "\nrrOther=1 rrZero=2 rrZeroService=1 rrAddressOnly=2 rrEmpty=1\nnsOk=2")
        records = records.replace("postSeqCount=3", "postSeqCount=16")
        self.assertEqual(assess(records), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("rrZeroService=1", summary(records, details=True))

    def names626_example(self, slots=None, miss=0, raop=12, other=7, rrptr=39):
        sample = report("QC01").replace("CEProbe 6.25 /", "CEProbe 6.26 /")
        sample = sample.replace("rrPtr=39", f"rrPtr={rrptr}")
        if slots is None:
            slots = [(17, 0x12345678, 5, 0, 0, 0), (9, 0x9ABCDEF0, 2, 0, 0, 0)]
        rows = [
            f"rnPtrAirplay=0 rnPtrRaop={raop} rnPtrCtrl=0 rnPtrComp=5 rnPtrSvc=6 rnPtrOther={other}",
            "rnPtrZAirplay=0 rnPtrZRaop=9 rnPtrZCtrl=0 rnPtrZComp=0 rnPtrZSvc=0 rnPtrZOther=0",
            "rnSrvAirplay=0 rnSrvRaop=0 rnSrvCtrl=0 rnSrvComp=0 rnSrvSvc=0 rnSrvOther=0",
            "rnSrvZAirplay=0 rnSrvZRaop=0 rnSrvZCtrl=0 rnSrvZComp=0 rnSrvZSvc=0 rnSrvZOther=0",
            f"rnOtherNames={len(slots)} rnOtherMiss={miss}",
        ]
        for i in range(1, 9):
            values = slots[i - 1] if i <= len(slots) else (0, 0, 0, 0, 0, 0)
            rows.append(" ".join(
                f"rnOth{i}{key}={value}" for key, value in
                zip(("Len", "Hash", "Ptr", "PtrZ", "Srv", "SrvZ"), values)))
        anchor = "rrOther=2 rrZero=9 rrZeroService=9 rrAddressOnly=0 rrEmpty=0"
        self.assertIn(anchor, sample)
        return sample.replace(anchor, anchor + "\n" + "\n".join(rows))

    def test_names626(self):
        sample = self.names626_example()
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        details = summary(sample, details=True)
        for field in ("rrPtr=39", "rnPtrRaop=12", "rnPtrComp=5", "rnPtrSvc=6",
                      "rnPtrOther=7", "rnPtrZRaop=9", "rnOtherNames=2", "rnOtherMiss=0",
                      "rnOth1Len=17", "rnOth1Hash=305419896", "rnOth1Ptr=5",
                      "rnOth2Len=9", f"rnOth2Hash={0x9ABCDEF0}", "rnOth2Ptr=2"):
            self.assertIn(field, details)
        self.assertNotIn("rnOth3Len", details)
        with self.assertRaisesRegex(ValueError, "6.21–6.29"):
            compare(sample, sample)
        # A 6.26 header without the new rows must not pass _ncm617 validation.
        self.assertEqual(assess(report("QC01").replace("CEProbe 6.25 /", "CEProbe 6.26 /")),
                         "POST_AUTH_NCM_INCOMPLETE")
        for n, bad in enumerate((
                sample.replace("rnPtrRaop=12", "rnPtrRaop=11"),
                sample.replace("rnPtrZRaop=9", "rnPtrZRaop=8"),
                sample.replace("rnOtherNames=2", "rnOtherNames=3"),
                sample.replace("rnOtherMiss=0", "rnOtherMiss=1"),
                sample.replace("rnOth2Ptr=2", "rnOth2Ptr=0"),
                sample.replace("rnOth2Len=9", "rnOth2Len=17").replace(
                    "rnOth2Hash=2596069104", "rnOth2Hash=305419896"),
                sample.replace("rnOtherNames=2 rnOtherMiss=0\n", ""),
                sample.replace("rnSrvZAirplay=0 rnSrvZRaop=0 rnSrvZCtrl=0 "
                               "rnSrvZComp=0 rnSrvZSvc=0 rnSrvZOther=0\n", ""))):
            with self.subTest(case=n):
                self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")
        gap = sample
        for key in ("Len", "Hash", "Ptr", "PtrZ", "Srv", "SrvZ"):
            old = next(t for t in sample.split() if t.startswith(f"rnOth1{key}="))
            gap = gap.replace(old, f"rnOth1{key}=0")
        self.assertEqual(assess(gap), "POST_AUTH_NCM_INCOMPLETE")

    def test_names626_full_table_and_misses(self):
        slots = [(10 + i, 0x2000 + i, 1, 0, 0, 0) for i in range(8)]
        full = self.names626_example(slots=slots, miss=1, raop=14, other=9, rrptr=43)
        self.assertEqual(assess(full), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        details = summary(full, details=True)
        for field in ("rnOtherNames=8", "rnOtherMiss=1", "rnOth8Len=17",
                      "rnOth8Hash=8199", "rnOth8Ptr=1"):
            self.assertIn(field, details)
        for bad in (
                full.replace("rnOtherMiss=1", "rnOtherMiss=0"),
                full.replace("rnOth8Ptr=1", "rnOth8Ptr=0"),
                full.replace("rnOth8Len=17", "rnOth8Len=0")):
            self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_window626(self):
        sample = report("QB01").replace("CEProbe 6.24 /", "CEProbe 6.26 /")
        self.assertEqual(assess(sample), "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=16")),
                         "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=17")),
                         "POST_AUTH_TRACE_INCOMPLETE")

    def timing627_example(self, extra=""):
        sample = report("QD01").replace("CEProbe 6.26 /", "CEProbe 6.27 /")
        rows = (
            "ncmLinkReadyMs=70 ncmFirstStartMs=75 ncmStartCount=3 ncmSynAny=0",
            "ncmFirstNsMs=0 ncmFirstPeerNaMs=70 ncmFirstSynMs=0 ncmFirstSynPort=0",
            "ncmFirstDataMs=0 ncmFirstInfoMs=0 ncmMuxCount=0 ncmMuxOverflow=0",
        )
        anchor = "prep46="
        self.assertIn(anchor, sample)
        return sample.replace(anchor, "\n".join(rows) + extra + "\n" + anchor, 1)

    def test_timing627(self):
        sample = self.timing627_example()
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        details = summary(sample, details=True)
        for field in ("ncmLinkReadyMs=70", "ncmFirstStartMs=75", "ncmStartCount=3",
                      "ncmFirstPeerNaMs=70", "ncmSynAny=0", "ncmMuxCount=0",
                      "ncmMuxOverflow=0"):
            self.assertIn(field, details)
        with self.assertRaisesRegex(ValueError, "6.21–6.29"):
            compare(sample, sample)
        # A 6.27 header without the new timing rows must not pass validation.
        self.assertEqual(assess(report("QD01").replace("CEProbe 6.26 /", "CEProbe 6.27 /")),
                         "POST_AUTH_NCM_INCOMPLETE")
        muxed = self.timing627_example("\nncmMuxMsg0 kind=17152 len=75")
        muxed = muxed.replace("ncmMuxCount=0", "ncmMuxCount=1")
        self.assertEqual(assess(muxed), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("ncmMuxMsg0=17152/75", summary(muxed, details=True))
        for n, bad in enumerate((
                sample.replace("ncmLinkReadyMs=70", "ncmLinkReadyMs=80"),
                sample.replace("ncmFirstStartMs=75", "ncmFirstStartMs=60"),
                sample.replace("ncmStartCount=3", "ncmStartCount=2"),
                sample.replace("ncmFirstPeerNaMs=70", "ncmFirstPeerNaMs=7000"),
                sample.replace("ncmFirstSynPort=0", "ncmFirstSynPort=7000"),
                sample.replace("ncmMuxOverflow=0", "ncmMuxOverflow=1"),
                sample.replace("ncmMuxCount=0", "ncmMuxCount=1"),
                muxed.replace("kind=17152", "kind=abc"),
                muxed.replace("len=75", "len=513"),
                sample.replace("ncmFirstInfoMs=0", "ncmFirstInfoMs=5"))):
            with self.subTest(case=n):
                self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_window627(self):
        sample = report("QB01").replace("CEProbe 6.24 /", "CEProbe 6.27 /")
        self.assertEqual(assess(sample), "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=16")),
                         "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=17")),
                         "POST_AUTH_TRACE_INCOMPLETE")

    def test_out_reachable625_actual(self):
        # Real QC01: 6.25 caught 0x4300 as the 4th post-auth message, and the
        # 6.24 record counters ran on five external mDNS response frames.
        sample = report("QC01")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        for field in ("postSeqCount=4", "postLastKind=17152", "postLastLen=75",
                      "postMsg3 kind=17152 len=75", "availWired=1", "startResult=1",
                      "ncmOpen=1", "ncmPeerNa=2", "ncmEchoReply=0", "ncmSyn=0",
                      "mdExternal=5", "rrPtr=39", "rrZeroService=9", "rrSrv=0",
                      "RuleAbsent=1", "cleanupCode=0", "dllRemoved=1"):
            self.assertIn(field, sample)
        details = summary(sample, details=True)
        for field in ("rrPtr=39", "rrZeroService=9", "mdExternal=5", "ncmPeerNa=2"):
            self.assertIn(field, details)
        self.assertEqual(assess(sample.replace("postSeqCount=4", "postSeqCount=17")),
                         "POST_AUTH_TRACE_INCOMPLETE")
        self.assertEqual(assess(sample.replace("rrZero=9", "rrZero=8")),
                         "POST_AUTH_NCM_INCOMPLETE")

    def timing628_example(self, extra=""):
        sample = report("QF01").splitlines()[0] + "\n" + report("QE01").split("\n", 1)[1]
        sample = sample.replace("ncmMdnsAnnounce=3", "ncmMdnsAnnounce=0")
        sample = sample.replace("ncmCtrlIf=4 ncmDataIf=5", "ncmCtrlIf=2 ncmDataIf=3")
        sample = sample.replace("ncmStartRetry=2", "ncmStartRetry=1")
        sample = sample.replace("ncmStartCount=3", "ncmStartCount=2")
        rows = (
            "ncmStartAgainMs=2500 ncmFirstSynLocal=0 ncmIpv4=0 ncmArp=0",
            "ncmRs=0 ncmRa=0 ncmMld=0 ncmDhcp6=0",
        )
        return sample.replace("prep46=", "\n".join(rows) + extra + "\nprep46=", 1)

    def test_timing628(self):
        sample = self.timing628_example()
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        details = summary(sample, details=True)
        for field in ("ncmStartAgainMs=2500", "ncmFirstSynLocal=0",
                      "ncmIpv4=0", "ncmArp=0", "ncmRs=0", "ncmRa=0",
                      "ncmMld=0", "ncmDhcp6=0"):
            self.assertIn(field, details)
        with self.assertRaisesRegex(ValueError, "6.21–6.29"):
            compare(sample, sample)
        # A 6.28 header without the new rows must fail validation.
        self.assertEqual(assess(report("QE01").replace("CEProbe 6.27 /", "CEProbe 6.28 /")),
                         "POST_AUTH_NCM_INCOMPLETE")
        census = self.timing628_example().replace(
            "ncmFirstSynLocal=0 ncmIpv4=0 ncmArp=0",
            "ncmFirstSynLocal=1 ncmIpv4=2 ncmArp=1").replace(
            "ncmRs=0 ncmRa=0 ncmMld=0 ncmDhcp6=0", "ncmRs=1 ncmRa=1 ncmMld=2 ncmDhcp6=1")
        census = (census.replace("ncmSynAny=0", "ncmSynAny=1")
                  .replace("ncmFrames=8", "ncmFrames=14")
                  .replace("ncmTcpOther=0", "ncmTcpOther=1")
                  .replace("ncmFirstSynMs=0 ncmFirstSynPort=0", "ncmFirstSynMs=123 ncmFirstSynPort=1234"))
        self.assertEqual(assess(census), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        census_details = summary(census, details=True)
        for field in ("ncmFirstSynLocal=1", "ncmIpv4=2", "ncmArp=1",
                      "ncmRs=1", "ncmRa=1", "ncmMld=2", "ncmDhcp6=1"):
            self.assertIn(field, census_details)
        for n, bad in enumerate((
                sample.replace("ncmStartAgainMs=2500", "ncmStartAgainMs=0"),
                sample.replace("ncmFirstSynLocal=0", "ncmFirstSynLocal=1"),
                sample.replace("ncmFirstSynLocal=0", "ncmFirstSynLocal=3"),
                sample.replace("ncmDhcp6=0", "ncmDhcp6=9"),
                census.replace("ncmFirstSynMs=123", "ncmFirstSynMs=99999"),
                census.replace("ncmFirstSynPort=1234", "ncmFirstSynPort=0"),
                sample.replace("ncmRestore=1", "ncmRestore=0"))):
            with self.subTest(case=n):
                got = assess(bad)
                self.assertIn(got, ("POST_AUTH_NCM_INCOMPLETE", "CLEANUP"))

    def test_window628(self):
        sample = report("QB01").replace("CEProbe 6.24 /", "CEProbe 6.28 /")
        self.assertEqual(assess(sample), "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=16")),
                         "POST_AUTH_AVAILABILITY_NOT_SEEN")
        self.assertEqual(assess(sample.replace("postSeqCount=8", "postSeqCount=17")),
                         "POST_AUTH_TRACE_INCOMPLETE")

    @staticmethod
    def borrowed629(sample):
        # Synthetic metadata only. Outer port22 retains the IN pipe and restores alt 0.
        return (sample.replace("CEProbe 6.28 /", "CEProbe 6.29 /", 1)
                .replace("NCM 2/3 + immediate start", "NCM 2/3 borrowed IN + immediate start", 1)
                .replace("ncmRestore=1", "ncmRestore=0"))

    def timing629_example(self):
        return self.borrowed629(self.timing628_example())

    def test_timing629_borrowed(self):
        sample = self.timing629_example()
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        details = summary(sample, details=True)
        for field in ("ncmStage=6", "ncmOpen=1", "ncmRestore=0",
                      "ncmStartAgainMs=2500", "ncmFirstSynLocal=0",
                      "ncmIpv4=0", "ncmArp=0", "ncmRs=0", "ncmRa=0",
                      "ncmMld=0", "ncmDhcp6=0"):
            self.assertIn(field, details)
        with self.assertRaisesRegex(ValueError, "6.21–6.29"):
            compare(sample, sample)
        # 6.29 must leave alt restoration to outer port22: any self-restore
        # value is a cleanup inconsistency.
        self.assertEqual(assess(sample.replace("ncmRestore=0", "ncmRestore=1")), "CLEANUP")
        self.assertEqual(assess(sample.replace("ncmRestore=0", "ncmRestore=2")), "CLEANUP")
        for old, new in ((" ncmDhcp6=0", ""),
                         ("ncmStartAgainMs=2500", "ncmStartAgainMs=0"),
                         ("ncmFirstSynLocal=0", "ncmFirstSynLocal=1"),
                         ("ncmDataIf=3", "ncmDataIf=5")):
            with self.subTest(field=old):
                self.assertEqual(assess(sample.replace(old, new)), "POST_AUTH_NCM_INCOMPLETE")

    def test_syn_scope_actual(self):
        for name, scope, first in (("PT02", "target-only", "not-recorded"),
                                   ("QD01", "target-only", "not-recorded"),
                                   ("QE01", "local-ipv6", "none"),
                                   ("QF01", "not-observed", "not-observed"),
                                   ("QG01", "all-ipv6", "none")):
            with self.subTest(name=name):
                text = report(name)
                details = summary(text, details=True).split()
                self.assertIn(f"synScope={scope}", details)
                self.assertIn(f"firstSynDestination={first}", details)
                self.assertIn("ncmSyn=0", details)
                self.assertIn("ncmTcpOther=0", details)
                self.assertEqual("ncmSynAny=0" in details, scope != "target-only")
                self.assertEqual(summary(text), assess(text))
        self.assertIn("synScope=not-observed", summary(report("QB01"), details=True))

    def test_other_tcp_does_not_imply_syn(self):
        for sample in (report("QD01"), report("QE01"), self.timing629_example()):
            other = sample.replace("ncmTcpOther=0", "ncmTcpOther=1").replace("ncmFrames=8", "ncmFrames=9")
            details = summary(other, details=True).split()
            self.assertEqual(assess(other), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
            self.assertIn("ncmTcpOther=1", details)
            self.assertIn("ncmSyn=0", details)
            self.assertNotIn("firstSynDestination=local-other-port", details)
        table = compare(report("PT01"), report("PT02").replace("ncmTcpOther=0", "ncmTcpOther=1"))
        self.assertIn("ncmTcpOther 0 1", " ".join(table.split()))

    def test_first_syn_destination(self):
        for sample in (report("QE01"), self.timing628_example(), self.timing629_example()):
            # The first event can be in tick zero. 6.27 only counted local addresses.
            for local, port, destination in ((1, 1234, "local-other-port"), (1, 7000, "local-7000"),
                                             (2, 7000, "other-address"), (2, 65535, "other-address")):
                if local == 2 and "ncmFirstSynLocal=" not in sample:
                    continue
                with self.subTest(version=sample.splitlines()[0], local=local, port=port):
                    target = destination == "local-7000"
                    first = (sample.replace("ncmFrames=8", "ncmFrames=10")
                             .replace("ncmSynAny=0", "ncmSynAny=1")
                             .replace("ncmFirstSynPort=0", f"ncmFirstSynPort={port}")
                             .replace("ncmFirstSynLocal=0", f"ncmFirstSynLocal={local}"))
                    if target:
                        first = first.replace("ncmSyn=0", "ncmSyn=1")
                    else:
                        first = first.replace("ncmTcpOther=0", "ncmTcpOther=1")
                    self.assertEqual(assess(first), "POST_AUTH_AIRPLAY_TCP_SYN_SEEN" if target
                                     else "POST_AUTH_AIRPLAY_OUT_REACHABLE")
                    self.assertIn(f"firstSynDestination={destination}", summary(first, details=True).split())
                    if not target:
                        # A later target SYN is possible only if more than one SYN was counted.
                        mixed = first.replace("ncmSyn=0", "ncmSyn=1")
                        self.assertEqual(assess(mixed), "POST_AUTH_NCM_INCOMPLETE")
                        mixed = mixed.replace("ncmSynAny=1", "ncmSynAny=2")
                        self.assertEqual(assess(mixed), "POST_AUTH_AIRPLAY_TCP_SYN_SEEN")
                        self.assertIn(f"firstSynDestination={destination}", summary(mixed, details=True))

    def test_syn_counter_consistency(self):
        sample = self.timing629_example()
        first = (sample.replace("ncmSynAny=0", "ncmSynAny=1")
                 .replace("ncmFirstSynPort=0", "ncmFirstSynPort=1234")
                 .replace("ncmFirstSynLocal=0", "ncmFirstSynLocal=1"))
        for n, bad in enumerate((first, first.replace("ncmFirstSynPort=1234", "ncmFirstSynPort=7000"),
                                 sample.replace("ncmTcpOther=0", "ncmTcpOther=9"),
                                 sample.replace(" ncmSynAny=0", ""),
                                 sample.replace(" ncmFirstSynLocal=0", ""),
                                 report("QE01").replace("prep46=", "ncmFirstSynLocal=1\nprep46="),
                                 report("QD01").replace("prep46=", "ncmSynAny=0\nprep46="))):
            with self.subTest(case=n):
                self.assertEqual(summary(bad, details=True), "POST_AUTH_NCM_INCOMPLETE")
        self.assertEqual(summary(sample + "BEGIN ", details=True), "LEAK")

    def test_pipe629_open_failures(self):
        # Stage 3 is a missing borrowed IN handle. Stage 4 is an OUT open failure.
        for stage in (3, 4):
            with self.subTest(stage=stage):
                sample = self.borrowed629(report("QF01")).replace("ncmStage=3", f"ncmStage={stage}")
                self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_NCM_FAILED")
                details = summary(sample, details=True)
                for field in (f"ncmStage={stage}", "ncmErr=12", "ncmOpen=0", "ncmRestore=0"):
                    self.assertIn(field, details)
                self.assertEqual(assess(sample.replace("ncmRestore=0", "ncmRestore=1")), "CLEANUP")

    def test_pipe629_outer_restore(self):
        for sample in (self.timing629_example(), self.borrowed629(report("QF01"))):
            outer = next(line for line in sample.splitlines() if line.startswith("rxIF=3 "))
            for old, new in (("restore=1", "restore=0"), ("after=0", "after=1")):
                with self.subTest(field=old, opened="ncmOpen=1" in sample):
                    self.assertEqual(assess(sample.replace(outer, outer.replace(old, new))), "CLEANUP")

    def test_closed_ncm_has_no_session_activity(self):
        closed = report("QF01")
        for sample in (closed, self.borrowed629(closed).replace("ncmStage=3", "ncmStage=4")):
            for field in ("ncmInTry", "ncmOutTry", "ncmStartCount", "ncmArp", "ncmIpv4", "startLen"):
                with self.subTest(version=sample.splitlines()[0], field=field):
                    bad = sample.replace(f"{field}=0", f"{field}=1")
                    self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")
        mixed = (self.timing629_example().replace("ncmStage=6", "ncmStage=4")
                 .replace("ncmOpen=1", "ncmOpen=0").replace("ncmErr=0", "ncmErr=12")
                 .replace("startResult=1", "startResult=0"))
        self.assertEqual(assess(mixed), "POST_AUTH_NCM_INCOMPLETE")

    def test_passive_mdns_counters(self):
        for sample in (self.timing628_example(), self.timing629_example()):
            for field in ("ncmMdnsReply", "ncmMdnsAnnounce"):
                with self.subTest(version=sample.splitlines()[0], field=field):
                    bad = sample.replace(f"{field}=0", f"{field}=1")
                    self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_mux629_message_index(self):
        sample = self.timing629_example()
        rows = "\n".join(f"ncmMuxMsg{i} kind=1 len=6" for i in range(16))
        full = "\n".join(line for line in sample.splitlines() if not line.startswith("ncmMuxMsg"))
        full = full.replace("ncmMuxCount=6", "ncmMuxCount=16").replace("prep46=", rows + "\nprep46=", 1)
        self.assertEqual(assess(full), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("ncmMuxMsg15=1/6", summary(full, details=True))
        for index in ("", "1", "00", "9" * 4500):
            with self.subTest(length=len(index)):
                bad = sample.replace("ncmMuxMsg0 ", f"ncmMuxMsg{index} ")
                self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_qg01_pipe_open_all_timeout_actual(self):
        sample = report("QG01")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_NCM_IDLE")
        for field in ("CEProbe 6.29 /", "postSeqCount=9", "postMsg8 kind=17152 len=75",
                      "startResult=1", "ncmCtrlIf=2 ncmDataIf=3", "ncmFirstStartMs=6",
                      "rxIF=3 result=6", "rxIF=5 result=1", "cleanupCode=0", "dllRemoved=1"):
            self.assertIn(field, sample)
        # The outer interface-5 frame must not count toward the interface-3 session.
        for iface in (3, 5):
            row = next(s for s in sample.splitlines() if s.startswith(f"rxIF={iface} "))
            self.assertIn("restore=1 after=0", row)
            if iface == 5:
                self.assertIn("frames=1 ipv6=1", row)
        details = summary(sample, details=True).split()
        for field in ("ncmStage=6", "ncmOpen=1", "ncmErr=0", "ncmRestore=0", "ncmMs=30186",
                      "ncmInTry=100", "ncmInTimeout=100", "ncmOutTry=26", "ncmOutTimeout=26",
                      "ncmOutOk=0", "ncmFrames=0", "ncmBlocks=0", "ncmLinkReadyMs=0",
                      "ncmStartCount=1", "ncmStartRetry=0", "ncmSynAny=0",
                      "ncmMuxCount=2", "ncmMuxMsg0=16728/11", "ncmMuxMsg1=16728/11"):
            self.assertIn(field, details)
        for old, new in (("ncmInTimeout=100", "ncmInTimeout=101"),
                         ("ncmOutTimeout=26", "ncmOutTimeout=27"), ("ncmOutOk=0", "ncmOutOk=1"),
                         ("ncmLinkReadyMs=0", "ncmLinkReadyMs=1"), ("ncmMuxCount=2", "ncmMuxCount=1")):
            with self.subTest(field=old):
                self.assertEqual(assess(sample.replace(old, new)), "POST_AUTH_NCM_INCOMPLETE")
        self.assertEqual(assess(sample.replace("ncmRestore=0", "ncmRestore=1")), "CLEANUP")

    def test_qf01_pipe_collision_actual(self):
        # Real QF01: the interface 3 alt block reached ncmStage=3, then
        # opening 0x87 failed (err 12) because outer port22 still owns it.
        sample = report("QF01")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_NCM_FAILED")
        for field in (
                "CEProbe 6.28 / 05AC:12A8 / configuration 5 NCM 2/3 + immediate start",
                "selectedMode=1", "ncmMode=1 ncmUif=3 ncmCtrlIf=2 ncmDataIf=3",
                "ncmMacRead=1 ncmIdMatch=0 ncmInTimeout=0 ncmOutTimeout=0",
                "ncmStage=3", "ncmOpen=0", "ncmErr=12", "ncmRestore=1",
                "ncmMs=66", "startResult=0", "ncmStartCount=0", "ncmLinkReadyMs=0",
                "ncmFrames=0", "ncmSynAny=0", "ncmSyn=0",
                "rxIF=3 result=6 stage=5", "rxIF=5 result=1 stage=5",
                "RuleAbsent=1", "cleanupCode=0", "dllRemoved=1"):
            self.assertIn(field, sample)
        details = summary(sample, details=True)
        for field in ("ncmStage=3", "ncmOpen=0", "ncmErr=12",
                      "ncmRestore=1", "ncmMs=66"):
            self.assertIn(field, details)
        for n, bad, want in (
                (0, sample.replace("ncmErr=12", "ncmErr=0"), "POST_AUTH_NCM_INCOMPLETE"),
                (1, sample.replace("ncmOpen=0", "ncmOpen=1"), "POST_AUTH_NCM_INCOMPLETE"),
                (2, sample.replace("ncmDataIf=3", "ncmDataIf=5"), "POST_AUTH_NCM_INCOMPLETE"),
                (3, sample.replace("ncmRestore=1", "ncmRestore=0"), "CLEANUP"),
                (4, sample.replace("startResult=0", "startResult=1"), "POST_AUTH_NCM_INCOMPLETE")):
            with self.subTest(case=n):
                self.assertEqual(assess(bad), want)

    def test_out_reachable626_actual(self):
        # Real QD01: 6.26 name counters ran on five external mDNS responses;
        # all 23 PTRs and the single SRV were Other names, table full at 8.
        sample = report("QD01")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        for field in ("postSeqCount=8", "postMsg7 kind=17152 len=75",
                      "availWired=1", "startResult=1", "startSeqCount=0",
                      "ncmOpen=1", "ncmPeerNa=1", "ncmEchoReply=0", "ncmSyn=0",
                      "mdExternal=5", "rrPtr=23", "rrSrv=1", "rrZeroService=12",
                      "rnPtrOther=11", "rnPtrZOther=12", "rnSrvOther=1",
                      "rnOtherNames=8", "rnOtherMiss=0",
                      "rnOth4Len=25 rnOth4Hash=3068687205",
                      "rnOth5Len=25 rnOth5Hash=3472835927",
                      "rnOth8Len=23 rnOth8Hash=3673876863 rnOth8Ptr=1 rnOth8PtrZ=0 rnOth8Srv=1",
                      "RuleAbsent=1", "cleanupCode=0", "dllRemoved=1"):
            self.assertIn(field, sample)
        details = summary(sample, details=True)
        for field in ("rrPtr=23", "rnPtrOther=11", "rnPtrZOther=12", "rnSrvOther=1",
                      "rnOth1PtrZ=4", "rnOth4Hash=3068687205",
                      "rnOth5Hash=3472835927", "rnOth8Srv=1"):
            self.assertIn(field, details)
        for n, bad in enumerate((
                sample.replace("rnPtrOther=11", "rnPtrOther=10"),
                sample.replace("rnPtrZOther=12", "rnPtrZOther=11"),
                sample.replace("rnOth1PtrZ=4", "rnOth1PtrZ=3"),
                sample.replace("rnOth8Srv=1", "rnOth8Srv=0"),
                sample.replace("rnOtherNames=8", "rnOtherNames=7"),
                sample.replace("rnOth4Len=25", "rnOth4Len=0"))):
            with self.subTest(case=n):
                self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_out_reachable627_actual(self):
        # Real QE01: ready-first start + 30 s window + 6 late iAP2 messages,
        # still no TCP SYN; mDNS all Other names with 7 slots used.
        sample = report("QE01")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        for field in ("postSeqCount=2", "postMsg1 kind=17152 len=75",
                      "startResult=1", "ncmMs=30115", "ncmLinkReadyMs=84",
                      "ncmFirstStartMs=90", "ncmStartCount=3",
                      "ncmFirstPeerNaMs=84", "ncmSynAny=0", "ncmSyn=0",
                      "ncmMuxCount=6", "ncmMuxOverflow=0",
                      "ncmMuxMsg0 kind=44545 len=11",
                      "ncmMuxMsg5 kind=16725 len=11",
                      "ncmMdns=5", "ncmMdnsQuery=0", "mdExternal=5",
                      "rrPtr=31", "rrSrv=0", "rrZeroService=9",
                      "rnPtrOther=22", "rnPtrZOther=9", "rnSrvOther=0",
                      "rnOtherNames=7", "rnOtherMiss=0",
                      "rnOth4Hash=3068687205", "rnOth5Hash=3472835927",
                      "rnOth7Len=83 rnOth7Hash=996355168 rnOth7Ptr=17",
                      "RuleAbsent=1", "cleanupCode=0", "dllRemoved=1"):
            self.assertIn(field, sample)
        details = summary(sample, details=True)
        for field in ("ncmLinkReadyMs=84", "ncmFirstStartMs=90",
                      "ncmMuxCount=6", "ncmMuxMsg0=44545/11",
                      "ncmMuxMsg5=16725/11", "rnOth7Ptr=17"):
            self.assertIn(field, details)
        for n, bad in enumerate((
                sample.replace("ncmLinkReadyMs=84", "ncmLinkReadyMs=95"),
                sample.replace("ncmStartCount=3", "ncmStartCount=2"),
                sample.replace("ncmMuxCount=6", "ncmMuxCount=5"),
                sample.replace("ncmMuxOverflow=0", "ncmMuxOverflow=1"),
                sample.replace("rnOth7Ptr=17", "rnOth7Ptr=16"))):
            with self.subTest(case=n):
                self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_counts623(self):
        sample = report("PZ01").replace("CEProbe 6.22 /", "CEProbe 6.23 /")
        row = "mdLocal=1 mdUncertain=1 mdSkipped=1 mdExternal=3"
        sample = sample.replace("nsOk=2",row+"\nmdAirplay=2 mdRaop=2 mdControl=0 mdCompanion=1\nnsOk=2")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("mdExternal=3", summary(sample, details=True))
        for bad in (sample.replace(row,""), sample.replace("mdLocal=1","mdLocal=2"),
                    sample.replace("mdRaop=2","mdRaop=4")):
            self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")

    def test_srv622_single_report(self):
        sample = self.reply621_example().replace("CEProbe 6.21 / ", "CEProbe 6.22 / ")
        self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertIn("naMs=12", summary(sample, details=True))
        self.assertEqual(assess(sample.replace("echoOk=2", "")), "POST_AUTH_NCM_INCOMPLETE")
        with self.assertRaises(ValueError):
            compare(sample, sample)

    def test_reply621_bad_counters(self):
        sample = self.reply621_example()
        for key, value in (("nsOk=2", 0), ("echoOk=2", 3), ("naSeen=2", 0),
                           ("naMs=12", 1000), ("echoMs=0", 1), ("peerIpChanges=1", 9),
                           ("ncmMacCtrlIf=2", 4), ("ncmProbeSent=2", 3)):
            with self.subTest(key=key):
                bad = sample.replace(key, key.split("=")[0]+"="+str(value))
                self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")
        self.assertEqual(assess(sample.replace("echoOk=2", "")), "POST_AUTH_NCM_INCOMPLETE")

    def test_mac620_actual(self):
        a, b = report("PX01"), report("PX02")
        self.assertEqual(assess(a), "POST_AUTH_AIRPLAY_OUT_REACHABLE")
        self.assertEqual(assess(b), "POST_AUTH_AIRPLAY_OUT_NO_REPLY")
        rows = [line.split() for line in compare(b, a).splitlines()]
        for row in ("ncmMacCtrlIf 2 4", "ncmPeerNa 1 0", "ncmEchoReply 0 0",
                    "ncmSyn 0 0", "ncmRestore 1 1"):
            self.assertIn(row.split(), rows)

    def mac620_example(self, mode):
        return (report("PV01").replace("CEProbe 6.19 / ", "CEProbe 6.20 / ")
                .replace("selectedMode=1", f"selectedMode={mode}")
                .replace("ncmMode=1", f"ncmMode={mode}")
                .replace("ncmMacCtrlIf=2", f"ncmMacCtrlIf={2*mode}"))

    def test_mac620_source(self):
        a, b = self.mac620_example(1), self.mac620_example(2)
        self.assertIn("mode=B", summary(b, details=True))
        rows = [line.split() for line in compare(b, a).splitlines()]
        for row in ("ncmUif 3 3", "ncmMacCtrlIf 2 4", "ncmDataIf 5 5",
                    "macRelation different different"):
            self.assertIn(row.split(), rows)
        for bad in (b.replace("ncmMacCtrlIf=4", "ncmMacCtrlIf=2"),
                    b.replace("macRelation=2", "macRelation=1"),
                    b.replace("mac4State=4", "mac4State=0"),
                    b.replace("ncmUif=3", "ncmUif=5"), report("PU02"), report("PV01")):
            with self.assertRaises(ValueError):
                compare(a, bad)

    def test_mac620_no_fallback(self):
        import re
        test = self.mac620_example(2)
        test = re.sub(r"\b(?:start|ncm)\w+=\d+", lambda m: m[0] if m[0].split("=")[0]
                      in ("ncmMode", "ncmCtrlIf", "ncmDataIf", "ncmUif")
                      else m[0].split("=")[0]+"=0", test)
        test = test.replace("ncmStage=0", "ncmStage=1").replace("ncmErr=0", "ncmErr=15")
        same = test.replace("macRelation=2", "macRelation=1")
        missing = test.replace("mac4State=4 macRelation=2", "mac4State=1 macRelation=0")
        for sample in (same, missing):
            self.assertEqual(assess(sample), "POST_AUTH_AIRPLAY_MAC_UNUSABLE")
            with self.assertRaises(ValueError):
                compare(self.mac620_example(1), sample)

    def mac619_example(self, a=4, b=4, relation=2):
        # Synthetic metadata only, never stored as a road report.
        text = report("PU01").replace("CEProbe 6.18 / ", "CEProbe 6.19 / ")
        text = text.replace("ncmMacRead=1", f"ncmMacRead={int(a == 4)}")
        return text.replace("ncmMacCtrlIf=2", "ncmMacCtrlIf=2\n"
                            f"mac2State={a} mac4State={b} macRelation={relation}")

    def test_mac619_classification(self):
        for state, label in enumerate(("unknown", "absent", "io-error", "invalid")):
            for a, b, ctrl in ((4, state, 4), (state, 4, 2)):
                result = summary(self.mac619_example(a, b, 0), details=True)
                self.assertIn(f"ctrl{ctrl}={label}", result)
                self.assertIn("macRelation=unknown", result)
        for code, label in ((1, "same"), (2, "different")):
            text = self.mac619_example(relation=code)
            self.assertEqual(assess(text), "POST_AUTH_AIRPLAY_OUT_NO_REPLY")
            self.assertIn("macRelation="+label, summary(text, details=True))

    def test_mac619_inconsistent(self):
        text = self.mac619_example()
        for bad in (self.mac619_example(4, 0, 2), self.mac619_example(4, 4, 0),
                    self.mac619_example(5, 4, 0), text.replace("ncmUif=3", "ncmUif=5"),
                    text.replace("mac4State=4", ""), text.replace("ncmMacRead=1", "ncmMacRead=0"),
                    text.replace("ncmMacCtrlIf=2", "ncmMacCtrlIf=4")):
            self.assertEqual(assess(bad), "POST_AUTH_NCM_INCOMPLETE")
        with self.assertRaises(ValueError):
            compare(text, text)
        self.assertEqual(summary(text+"BEGIN ", details=True), "LEAK")

    def test_first_scan_only(self):
        early = report("DP01")
        new = early.replace("CEProbe 5.2 / ", "CEProbe 5.3 / ")
        self.assertNotEqual(new, early)
        for text in (early, new, early.replace("CEProbe 5.2 / ", "CEProbe 5.4 / ")):
            self.assertEqual(assess(text), "MODE_NOT_REQUESTED")
            for old, change in [
                ("transition=0", "transition=1"), ("Finish=callback", "Finish=secondTimeout"),
                ("attempts=0", "attempts=1"), ("scan=1 op=3", "scan=0 op=3"),
                ("prefStage=0", "prefStage=4"), ("firstStop=0", "firstStop=1"),
                ("firstSeen=1", "firstSeen=0"), ("nextCallback=0", "nextCallback=1"),
                ("idResult=0 sent=0", "idResult=0 sent=1"),
            ]:
                with self.subTest(field=old):
                    self.assertIn(old, text)
                    self.assertEqual(assess(text.replace(old, change)), "NO_SECOND_CALLBACK")
            self.assertEqual(assess(text.replace("dllRemoved=1", "dllRemoved=0")), "CLEANUP")
            self.assertEqual(assess(text + text), "INCOMPLETE")

    def test_identification(self):
        old = report("DI01")
        for version in ("5.2", "5.3", "5.4"):
            updated = old.replace("CEProbe 5.1 / ", "CEProbe " + version + " / ")
            self.assertEqual(assess(updated), "IDENT_INCOMPLETE")
            updated = updated.replace("tx=161 ", "tx=172 ")
            self.assertEqual(assess(updated), "IDENT_REJECTED")
            self.assertIn("8 (PowerProvidingCapability), 9 (MaximumCurrentDrawnFromDevice)",
                          summary(updated, details=True))
            self.assertEqual(assess(updated.replace("mask=768", "mask=769")), "IDENT_INCOMPLETE")
            self.assertEqual(summary(updated + "BEGIN ", details=True), "LEAK")

    def test_short_report_does_not_imply_authentication(self):
        text = report("MF01")
        self.assertIn("6 (MessagesSentByAccessory)", summary(text, details=True))
        for old, new in (("authResult=0", "authResult=1"), ("turns=0", "turns=1"),
                         ("tx=172 ", "tx=174 "), ("idResult=2 ", "idResult=1 ")):
            with self.subTest(change=new):
                self.assertIn(old, text)
                self.assertEqual(assess(text.replace(old, new)), "IDENT_INCOMPLETE")

    def test_lc01_real_rejected_lists(self):
        text = report("LC01")
        detail = summary(text, details=True)
        self.assertIn("6 (MessagesSentByAccessory), 7 (MessagesReceivedFromDevice)", detail)
        self.assertIn("rejected outbound messages = IdentificationInformation, CancelIdentification", detail)
        self.assertIn("rejected inbound messages = StartIdentification, IdentificationAccepted, IdentificationRejected", detail)
        self.assertIn("cancel = sent", detail)
        # Two TLVs and five distinct uint16 values need at least 24 bytes.
        self.assertIn("rx=24 length=24", text)
        for old, new in (("rx=24 length=24", "rx=22 length=22"),
                         ("rejectedSent=3", "rejectedSent=7"),
                         ("rejectedCaps=56", "rejectedCaps=57")):
            with self.subTest(field=old):
                self.assertIn(old, text)
                self.assertEqual(assess(text.replace(old, new)), "IDENT_INCOMPLETE")

    def test_pw01_empty_and_unknown_message_lists(self):
        text = report("PW01")
        self.assertIn("rx=10 length=10", text)
        self.assertIn("rejectedSent=0 powerCheck=1", text)
        for name in ("PO01", "MF01", "PW01"):
            with self.subTest(report=name):
                detail = summary(report(name), details=True)
                self.assertIn("6 (MessagesSentByAccessory)", detail)
                self.assertIn("outbound messages = empty list (no message IDs)", detail)
                self.assertNotIn("unrecognized message ID", detail)
        # Even an unknown message ID requires two bytes beyond the field header.
        unknown = text.replace("rejectedSent=0", "rejectedSent=4")
        self.assertEqual(assess(unknown), "IDENT_INCOMPLETE")
        unknown = unknown.replace("rx=10 length=10", "rx=12 length=12")
        detail = summary(unknown, details=True)
        self.assertIn("outbound messages = other (unrecognized message ID)", detail)
        self.assertNotIn("empty list", detail)

    def observer_example(self, base="PW01"):
        # Reuse recorded connection metadata, never the actual 5.7 verdict.
        lines = report(base).splitlines()
        lines[0] = "CEProbe 5.8 / synthetic control v1 observer"
        for i, line in enumerate(lines):
            if line.startswith("synResult="):
                lines[i] = (line.replace("controlVer=2 ", "controlVer=1 offered=1 ")
                                .replace("controlVer=0 ", "controlVer=0 offered=1 "))
            elif line.startswith("cmResult="):
                lines[i] = (line.replace("kind=1 ", "kind=1 request=0 ")
                                .replace("kind=0 ", "kind=0 request=0 "))
            elif line.startswith("idResult="):
                lines[i] = ("idResult=0 sent=0 tx=0 rx=0 length=0 frames=0 ackOnly=0 mask=0 "
                            "other=0 follow=0 rejectedCaps=0 cancel=0 cancelIO=0 rejectedSent=0 "
                            "powerCheck=0 io=0 elapsedMs=0")
        return "\n".join(lines)

    def test_v101_first_request(self):
        text = report("V101")
        detail = summary(text, details=True)
        self.assertIn("CSM_CERT_REQUEST", detail)
        self.assertIn("first message length = 6, elapsed ms = 12", detail)
        self.assertIn("no accessory authentication response", detail)
        for old, new, expected in [
                ("controlVer=1 ", "controlVer=2 ", "CSM_INCOMPLETE"),
                ("kind=2 request=1", "kind=2 request=0", "CSM_INCOMPLETE"),
                ("request=1 length=6 bytes=6", "request=1 length=6 bytes=5", "CSM_INCOMPLETE"),
                ("idResult=0 sent=0", "idResult=0 sent=1", "IDENT_INCOMPLETE"),
                ("dllRemoved=1", "dllRemoved=0", "CLEANUP")]:
            with self.subTest(old=old):
                self.assertIn(old, text)
                self.assertEqual(summary(text.replace(old,new), details=True), expected)

    def test_observer_rejects_lab_fields_and_joined_reports(self):
        text = report("V101")
        for marker in ("labOnly=1 phone=0 liveAuth=0 transport=0", "case=1 authResult=1",
                       "sampleOK=1 verifyOK=1", "checksPass=1"):
            with self.subTest(marker=marker):
                for mixed in (text.replace("[END]", marker + "\n[END]"),
                              text.replace("request=1 ", "request=1 " + marker + " ")):
                    self.assertEqual(summary(mixed, details=True), "MIXED_REPORT")
        self.assertEqual(assess(text + text), "INCOMPLETE")
        self.assertEqual(assess(text.replace("[END]", "[END]\n[END]")), "INCOMPLETE")
        for extra in (" authResult=1 ", "\n  authResult=1\n"):
            self.assertEqual(assess(text.replace("request=1 ", "request=1" + extra)), "IDENT_INCOMPLETE")

    def test_observer_strict_counters(self):
        text = report("V101")
        for key, reason in (("synResult", "SYNC_INCOMPLETE"), ("cmResult", "CSM_INCOMPLETE"),
                            ("idResult", "IDENT_INCOMPLETE")):
            row = next(s for s in text.splitlines() if s.startswith(key + "="))
            for invalid in (row + " stray", row + " extra=0", row + "\n  " + row,
                            row.rsplit(" ", 1)[0], row + " io=0", row.replace("io=0", "io=-1")):
                with self.subTest(key=key, invalid=invalid):
                    self.assertNotEqual(row, invalid)
                    self.assertEqual(assess(text.replace(row, invalid)), reason)
        self.assertEqual(assess(text.replace("rootDer=", "rootDer=" + "1"*5000)), "KEYGEN")

    def test_observer_trailing_bytes_are_unclassified(self):
        text = report("V101")
        self.assertIn("unclassified trailing bytes = 0", summary(text, details=True))
        extra = text.replace("length=6 bytes=6", "length=6 bytes=12")
        self.assertNotEqual(text, extra)
        self.assertEqual(assess(extra), "CSM_CERT_REQUEST")
        self.assertIn("unclassified trailing bytes = 6", summary(extra, details=True))

    def test_control_v1_kinds(self):
        text = self.observer_example()
        for kind, request, result in (
            (1, 0, "CSM_IDENTIFICATION_REQUEST"),
            (2, 1, "CSM_CERT_REQUEST"),
            (2, 2, "CSM_CHALLENGE_REQUEST"),
            (3, 0, "CSM_AUTH_STATUS"),
            (4, 0, "CSM_IDENTIFICATION_STATUS"),
            (5, 0, "CSM_OTHER"),
            (0, 0, "CSM_INCOMPLETE"),
            (1, 1, "CSM_INCOMPLETE"),
            (2, 0, "CSM_INCOMPLETE"),
            (2, 3, "CSM_INCOMPLETE"),
            (3, 2, "CSM_INCOMPLETE"),
        ):
            with self.subTest(kind=kind, request=request):
                altered = text.replace("kind=1 request=0", f"kind={kind} request={request}")
                self.assertEqual(assess(altered), result)
        for old, replacement, expected in (
            ("offered=1", "offered=2", "SYNC_INCOMPLETE"),
            ("offered=1", "", "SYNC_INCOMPLETE"),
            ("offered=1", "offered=1 offered=1", "SYNC_INCOMPLETE"),
            ("controlVer=1", "controlVer=2", "CSM_INCOMPLETE"),
            ("request=0", "", "CSM_INCOMPLETE"),
            ("request=0", "request=0 request=0", "CSM_INCOMPLETE"),
        ):
            with self.subTest(field=old, replacement=replacement):
                self.assertIn(old, text)
                self.assertEqual(assess(text.replace(old, replacement)), expected)

    def test_control_v1_negotiation(self):
        text = self.observer_example().replace("controlVer=1", "controlVer=2")
        cm = next(line for line in text.splitlines() if line.startswith("cmResult="))
        idle = ("cmResult=2 kind=0 request=0 length=0 bytes=0 frames=0 ackOnly=0 "
                "repeat=0 io=0 elapsedMs=0")
        self.assertEqual(assess(text.replace(cm, idle)), "CSM_UNSUPPORTED")
        no_sessions = (text.replace(cm, idle)
                           .replace("sessions=1 controlVer=2", "sessions=0 controlVer=0")
                           .replace("marker=1 bytes=29", "marker=1 bytes=26"))
        self.assertEqual(assess(no_sessions), "CSM_UNSUPPORTED")
        for field in ("kind", "request", "length", "bytes", "frames", "ackOnly", "repeat", "io"):
            with self.subTest(field=field):
                altered = idle.replace(field + "=0", field + "=1")
                self.assertEqual(assess(text.replace(cm, altered)), "CSM_INCOMPLETE")
        self.assertEqual(assess(text.replace(cm, idle).replace("controlVer=2", "controlVer=1")
                                .replace("cmResult=2", "cmResult=3")), "CSM_TIMEOUT")

    def test_control_v1_no_identification(self):
        for base, expected in (("DP01", "MODE_NOT_REQUESTED"), ("IU01", "POST_MODE_NOT_MATCHED"),
                               ("PW01", "CSM_IDENTIFICATION_REQUEST")):
            text = self.observer_example(base)
            self.assertEqual(assess(text), expected)
            idle = next(line for line in text.splitlines() if line.startswith("idResult="))
            for field in idle.split():
                with self.subTest(report=base, field=field):
                    altered = idle.replace(field, field[:-1] + "1")
                    self.assertEqual(assess(text.replace(idle, altered)), "IDENT_INCOMPLETE")
            for invalid in ("", idle + " tx=0", idle + "\nauthResult=1", idle.replace("cancel=0", "")):
                with self.subTest(report=base, invalid=invalid):
                    self.assertEqual(assess(text.replace(idle, invalid)), "IDENT_INCOMPLETE")

    def test_capability_rejection(self):
        # Keep variations synthetic and never save them to the real reports folder.
        text = (report("PO01").replace("CEProbe 5.4 / ", "CEProbe 5.6 / ")
                .replace("tx=172 ", "tx=182 ")
                .replace("rejectedCaps=0 ", "rejectedCaps=0 cancel=1 cancelIO=0 rejectedSent=0 "))
        self.assertEqual(assess(text), "IDENT_REJECTED")
        self.assertIn("cancel = sent", summary(text, details=True))
        detail = (text.replace("rx=10 length=10", "rx=28 length=28").replace("mask=64 ", "mask=192 ")
                  .replace("rejectedCaps=0", "rejectedCaps=56").replace("rejectedSent=0", "rejectedSent=3"))
        self.assertEqual(assess(detail), "IDENT_REJECTED")
        self.assertIn("IdentificationInformation, CancelIdentification", summary(detail, details=True))
        self.assertIn("StartIdentification, IdentificationAccepted, IdentificationRejected",
                      summary(detail, details=True))
        for old, new in (("cancel=1", "cancel=0"), ("cancel=1", "cancel=2"),
                         ("cancelIO=0", "cancelIO=4"), ("tx=182 ", "tx=172 "),
                         ("rejectedSent=0", "rejectedSent=1"), ("rejectedCaps=0", "rejectedCaps=8"),
                         ("cancel=1", "cancel=1 cancel=1"), ("rx=10 ", "rx=16 ")):
            with self.subTest(change=new):
                self.assertIn(old, text)
                self.assertEqual(assess(text.replace(old, new)), "IDENT_INCOMPLETE")
        error = text.replace("cancel=1 cancelIO=0", "cancel=2 cancelIO=4")
        self.assertIn("cancel = send error", summary(error, details=True))
        skipped = text.replace("cancel=1", "cancel=3").replace("rx=10 ", "rx=16 ")
        self.assertIn("cancel = skipped", summary(skipped, details=True))

    def power_example(self, row):
        # In memory only. Never produce a report file for an untested device.
        text = report("LC01").replace("CEProbe 5.6 / ", "CEProbe 5.7 / ")
        old = next(line for line in text.splitlines() if line.startswith("idResult="))
        return text.replace(old, row + " io=0 elapsedMs=24")

    def test_power_lists_synthetic(self):
        row = ("idResult=2 sent=1 tx=178 rx=20 length=20 frames=1 ackOnly=0 mask=192 other=0 "
               "follow=0 rejectedCaps=8 cancel=1 cancelIO=0 rejectedSent=3 powerCheck=1")
        text = self.power_example(row)
        self.assertEqual(assess(text), "IDENT_REJECTED")
        detail = summary(text, details=True)
        self.assertIn("rejected outbound messages = StartPowerUpdates, StopPowerUpdates", detail)
        self.assertIn("rejected inbound messages = PowerUpdate", detail)
        self.assertNotIn("StartIdentification", detail)
        for a,b in (("rx=20 length=20","rx=18 length=18"),("tx=178","tx=182"),
                    ("powerCheck=1",""), ("powerCheck=1","powerCheck=0"),
                    ("powerCheck=1","powerCheck=2"), ("rejectedCaps=8","rejectedCaps=32"),
                    ("cancel=1","cancel=0"), ("mask=192","mask=64")):
            with self.subTest(change=(a,b)):
                self.assertEqual(assess(self.power_example(row.replace(a,b))),"IDENT_INCOMPLETE")
        legacy = row.replace("rejectedCaps=8","rejectedCaps=16").replace("rejectedSent=3","rejectedSent=4")
        detail = summary(self.power_example(legacy), details=True)
        self.assertIn("outbound messages = other",detail)
        self.assertIn("inbound messages = other",detail)

    def test_power_update_synthetic(self):
        row = ("idResult=1 sent=1 tx=178 rx=18 length=6 frames=1 ackOnly=0 mask=0 other=0 "
               "follow=7 rejectedCaps=0 cancel=0 cancelIO=0 rejectedSent=0 powerCheck=1")
        self.assertEqual(assess(self.power_example(row)), "IDENT_ACCEPTED_POWER_UPDATE")
        self.assertEqual(assess(self.power_example(row.replace("rx=18","rx=17"))), "IDENT_INCOMPLETE")
        direct = row.replace("idResult=1 ", "idResult=14 ").replace("follow=7","follow=0")
        self.assertEqual(assess(self.power_example(direct)), "IDENT_INCOMPLETE")
        direct = direct.replace("rx=18 length=6","rx=12 length=12")
        self.assertEqual(assess(self.power_example(direct)), "IDENT_POWER_UPDATE")
        old = self.power_example(direct).replace("CEProbe 5.7 / ", "CEProbe 5.6 / ").replace("tx=178", "tx=182")
        self.assertEqual(assess(old),"IDENT_INCOMPLETE")

    def test_power_preflight_synthetic(self):
        row = ("idResult=5 sent=0 tx=0 rx=0 length=0 frames=0 ackOnly=0 mask=0 other=0 "
               "follow=0 rejectedCaps=0 cancel=0 cancelIO=0 rejectedSent=0 powerCheck=2")
        self.assertEqual(assess(self.power_example(row)), "POWER_CODEC_FAILED")
        self.assertEqual(assess(self.power_example(row.replace("powerCheck=2","powerCheck=0"))), "IDENT_SKIPPED")
        self.assertEqual(assess(self.power_example(row.replace("sent=0 ","sent=1 "))), "IDENT_INCOMPLETE")

    def test_post_mode_skip(self):
        base = report("IU01")
        for text in (base, base.replace("CEProbe 5.3 / ", "CEProbe 5.4 / ")):
            self.assertEqual(assess(text), "POST_MODE_NOT_MATCHED")
            for old, change, want in [
                ("ntbIF=2 result=1 ", "ntbIF=2 result=0 ", "NCM"),
                ("ntbIF=4 result=1 ", "ntbIF=4 result=0 ", "NCM"),
                ("rxIF=3 result=0 stage=0 ", "rxIF=3 result=0 stage=1 ", "NCM"),
                ("rxIF=5 result=0 stage=0 before=0 active=0 opened=0 ", "rxIF=5 result=0 stage=0 before=0 active=0 opened=1 ", "CLEANUP"),
                ("pair46=0 ", "pair46=1 ", "NCM"),
                ("attempts=0 ", "attempts=1 ", "NCM"),
                ("idResult=0 sent=0 ", "idResult=0 sent=1 ", "NCM"),
                ("dllRemoved=1", "dllRemoved=0", "CLEANUP"),
            ]:
                with self.subTest(field=old):
                    self.assertIn(old, text)
                    self.assertEqual(assess(text.replace(old, change)), want)
            self.assertEqual(assess(text + text), "INCOMPLETE")


    def test_qi01_cdc_registry_actual(self):
        sample = report('QI01')
        self.assertEqual(assess(sample), 'CDC31_INCONCLUSIVE')
        self.assertEqual(sample.splitlines().count('not MZ'), 2)
        details = summary(sample, details=True).split()
        for field in ('cdcFile=1', 'ncmFile=0', 'cdcPeOk=0', 'cdcModMode=2',
                      'serPeOk=0', 'serModMode=2', 'cdcTcdcPrefixSeen=1',
                      'cdcRulesSeen=21', 'cdcAppleRulesSeen=0', 'cdcNcmRulesSeen=0',
                      'cdcNdisImagesSeen=0'):
            self.assertIn(field, details)
        # Synthetic changes must not turn a registration into proof of a working adapter.
        modified = sample.replace(r'7111\Default\Default\CDC_Class', r'1452\0_0_0\2_13_0\CDC_Class')
        modified = modified.replace('ImagePath SZ=rndisfn.dll', 'ImagePath SZ=UsbCdcDriver.dll', 1)
        self.assertEqual(assess(modified), 'CDC31_INCONCLUSIVE')
        details = summary(modified, details=True).split()
        for field in ('cdcRulesSeen=21', 'cdcAppleRulesSeen=1', 'cdcNcmRulesSeen=1', 'cdcNdisImagesSeen=1'):
            self.assertIn(field, details)
        self.assertEqual(assess(sample.replace('[END]', '')), 'CDC31_INCOMPLETE')
        self.assertEqual(summary(sample+'BEGIN ', details=True), 'LEAK')

    def test_qj01_host_no_syn_actual(self):
        # Real 6.34 QJ01: actual MAC read succeeded and nine IPv6 frames were
        # counted by the 6.30 parser, but lwIP rejected all nine NCM blocks.
        sample = report("QJ01")
        self.assertEqual(assess(sample), "HOST634_NO_SYN")
        detail = summary(sample, details=True)
        self.assertIn("lwMac=1", detail)
        self.assertIn("lwDrop=9", detail)
        self.assertIn("lwRxBlocks=0", detail)
        self.assertIn("lwSyn7000=0", detail)

    def test_qk01_host_partial_blocks_actual(self):
        # Real 6.35 QK01: all nine NCM blocks were parsed and delivered to
        # lwIP (rxBlocks=9, maxFrame=1513), but trailing padding made each
        # transfer report a drop (lwDrop=9, lwErr=1).
        sample = report("QK01")
        self.assertEqual(assess(sample), "HOST635_NO_SYN")
        detail = summary(sample, details=True)
        self.assertIn("lwMac=1", detail)
        self.assertIn("lwRxBlocks=9", detail)
        self.assertIn("lwDrop=9", detail)
        self.assertIn("lwErr=1", detail)
        self.assertIn("lwMaxFrame=1513", detail)
        self.assertIn("lwSyn7000=0", detail)

    def test_637_transport_evidence(self):
        # Report-only fixture. No USB or signing keys.
        sample = report("QG01").replace("CEProbe 6.29 /", "CEProbe 6.37 /", 1)
        metrics = ("lwMac=1 lwSyn7000=0 lwStage=5 lwAccepted=0 lwBytes=0 lwClosed=0 "
                   "lwErrors=0 lwRxBlocks=0 lwStartRetry=0 lwErr=0 lwMs=30000")
        diag = (" lwRxPad=0 lwRxMulti=0 lwMaxFrame=0 lwTail=0 lwTailNZ=0 "
                "lwFeedErr=0 lwTx=0")
        def verdict(line):
            return assess(sample.replace("[END]", line + "\n[END]"))
        self.assertEqual(verdict(metrics), "HOST637_NO_SYN")
        self.assertEqual(verdict(metrics + diag), "HOST637_NO_SYN")
        self.assertEqual(verdict(metrics.replace("lwErr=0", "lwErr=5")), "POST_AUTH_NCM_ERROR")
        self.assertEqual(verdict(metrics + " lwMac=0"), "POST_AUTH_NCM_INCOMPLETE")
        self.assertEqual(verdict(metrics.replace("lwBytes=0", "lwBytes=7")), "POST_AUTH_NCM_INCOMPLETE")
        syn = metrics.replace("lwSyn7000=0", "lwSyn7000=1").replace("lwRxBlocks=0", "lwRxBlocks=3")
        self.assertEqual(verdict(syn), "HOST637_SYN_SEEN")
        connected = syn.replace("lwAccepted=0", "lwAccepted=1")
        self.assertEqual(verdict(connected), "HOST637_TCP_ESTABLISHED")
        self.assertEqual(verdict(connected.replace("lwBytes=0", "lwBytes=7")), "HOST637_TCP_DATA")
        self.assertEqual(assess(sample + sample), "INCOMPLETE")
        self.assertEqual(assess(sample.replace("dllRemoved=1", "dllRemoved=0")), "CLEANUP")

    def test_ql01_host_tail_ignored_actual(self):
        # Real 6.36 QL01: trailing bytes after valid NCM blocks were tolerated
        # (lwDrop=0), and seven IPv6 frames entered lwIP; still no TCP SYN
        # because this host-only build does not start iAP2/CarPlay.
        sample = report("QL01")
        self.assertEqual(assess(sample), "HOST636_NO_SYN")
        detail = summary(sample, details=True)
        self.assertIn("lwMac=1", detail)
        self.assertIn("lwRxBlocks=7", detail)
        self.assertIn("lwDrop=0", detail)
        self.assertIn("lwErr=0", detail)
        self.assertIn("lwMaxFrame=1513", detail)
        self.assertIn("lwTail=1531", detail)
        self.assertIn("lwTailNZ=234", detail)
        self.assertIn("lwSyn7000=0", detail)

    def test_qh01_passive_data_no_tcp_actual(self):
            # Real 6.30 QH01: passive interface-5 observation without pairing or
            # a start request receives mDNS/MLD only; no TCP and no SYN.
            sample = report("QH01")
            self.assertEqual(assess(sample), "PASSIVE_DATA_NO_VALID_TCP")
            details = summary(sample, details=True).split()
            for field in (
                    "passive=1", "synScope=all-ipv6", "checksumRequired=1",
                    "windowIF=5", "tries=35", "timeouts=20", "elapsed=31092",
                    "trafficIF=5", "blocks=15", "bytes=18179", "frames=15",
                    "firstMs=42", "lastMs=15414", "tail=13",
                    "ip6=15", "checked=15", "badSum=0", "badBody=0",
                    "icmp=1", "udp=14", "tcp=0", "mdnsPort=14",
                    "synTotal=0", "synRef=0", "synPort7000=0", "synRef7000=0",
                    "firstSynRef=0", "synOtherAddress=0", "synOtherPort=0"):
                self.assertIn(field, details)
            self.assertIn("rxIF=5 result=1 stage=5 before=0 active=1 opened=1", sample)
            self.assertIn("restore=1 after=0", sample)
            self.assertIn("RuleAbsent=1 cleanupCode=0", sample)
            self.assertIn("dllRemoved=1", sample)
            for old, new, want in (
                    ("synTotal=0", "synTotal=1", "PASSIVE_INCOMPLETE"),
                    ("tcp=0", "tcp=1", "PASSIVE_INCOMPLETE"),
                    ("tail=13", "tail=6", "PASSIVE_READ_ERROR"),
                    ("restore=1 after=0", "restore=0 after=1", "CLEANUP")):
                with self.subTest(field=old):
                    self.assertIn(old, sample)
                    self.assertEqual(assess(sample.replace(old, new)), want)


if __name__ == "__main__":
    unittest.main()
