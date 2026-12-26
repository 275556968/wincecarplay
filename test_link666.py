"""Synthetic, metadata-only tests for the SD 6.66 timeline and its invariants."""
import unittest

from driver.iphone import link666, pair_check

# Typed rows are (source, tick from post60, reason or kind, rc or length).
FIRST = ("S", 1000, 1, 0)
FOUR = [("P", 1250 + i*250, 0x5001, 11+i) for i in range(4)]
TAIL = [("P", 2250, 0x4300, 36), ("S", 2250, 4, 0),
        ("P", 2500, 0xae01, 12), ("P", 2750, 0x4155, 11)]


def model(rows, **overrides):
    """Create the subset consumed by link666; never needs a device report."""
    sends = [r for r in rows if r[0]=="S"]
    retries = [r for r in sends[1:] if not r[-1]]
    polls = [r for r in rows if r[0]=="P"]
    messages = [r for r in polls if r[-1]]
    timeouts = sum(not n and k==2 for _, _, k, n in polls)
    kept = messages[:4]
    flags = 0x3f if sends else 0x33
    d = dict(postSeqCount=1, startSeqCount=len(kept), startResult=1 if sends else 0,
             startIO=next((r[-1] for r in reversed(sends) if r[-1]), 0),
             ncmFirstStartMs=1000 if sends else 0, ncmStartCount=len(retries)+int(bool(sends)),
             ncmStartAgainMs=retries[-1][1] if retries else 0, lwStartRetry=len(retries),
             lwTFlags=flags, lwTStartAtMs=1000 if sends else 0, lwTStartDoneMs=1005 if sends else 0,
             lwTReadyMs=970, lwTInMs=990, lwTPumpMs=976, lwTPre0Ms=227,
             lwTPoll=len(polls), lwTPollMsg=len(messages), lwTPollTimeout=timeouts,
             lwTPollError=len(polls)-len(messages)-timeouts, lwTPollStored=len(kept),
             lwTPollMore=len(messages)-len(kept), lwS645Armed=1,
             lwN660First6=1, lwN660First6Ms=36, lw61Ns0F=0x4001, lw61Ns0Ms=1080,
             lw61Ns0NaMs=1092, lw61Ns1F=0, lwSyn7000=0, lwAccepted=0, lwBytes=0,
             lwN652PaySeg=0, lwN649M4Sent=0, lwN649M5Seen=0, lwErr=0, lwErrors=0,
             lw61PostAppRx=0, lw61PostTcpRx=0, lw61PostV6In=0, lw61PostNcmErr=0)
    prefix = []
    for i in range(4):
        _, t, k, n = kept[i] if i < len(kept) else ("P", 0, 0, 0)
        d.update({f"lwTCtl{i}Ms": t, f"lwTCtl{i}Kind": k, f"lwTCtl{i}Len": n})
        if n:
            prefix.append(f"startMsg{i} kind={k} len={n}")
    d.update(overrides)
    return "\n".join(["CEProbe 6.66 / synthetic timeline / SD",
                      "postMsg0 kind=17152 len=44", *prefix,
                      " ".join(f"{k}={v}" for k, v in d.items()),
                      f"trace666Polls={len(polls)} trace666Sends={len(sends)} trace666Lost=0",
                      *(f"{op}66 {t} {k} {n}" for op,t,k,n in rows), "[END]"])


class Startup666(unittest.TestCase):
    def test_seven_messages_preserve_type_length_time_and_order(self):
        s = model([FIRST]+FOUR+TAIL)
        x = link666.analyze(s)
        self.assertEqual(x["control"][4:], [(1250,0x4300,36),(1500,0xae01,12),(1750,0x4155,11)])
        self.assertEqual(x["sends"], [(0,"IN_ARMED",0),(1250,"RX_4300",0)])
        out = link666.details(s)
        self.assertLess(out.index("RX#5"),out.index("TX#2"))
        self.assertIn("RX#7=0x4155/11B",out)

    def test_timer_and_retry_failures_are_not_successes(self):
        s = model([FIRST, ("S",7005,2,9), ("S",16005,3,0)])
        x = link666.analyze(s)
        self.assertEqual(x["retries"],1)
        self.assertEqual(x["sends"][1:], [(6005,"TIMER_6S",9),(15005,"TIMER_15S",0)])
        self.assertIn("ERR9",link666.details(s))

    def test_separate_status_codes_and_no_phantom_data(self):
        s = model([FIRST]+[("P",1250+j*250,k,0) for j,k in enumerate((2,3,4,5))])
        x = link666.analyze(s)
        self.assertEqual((x["timeouts"],x["errors"],x["control"]),(1,3,[]))
        self.assertIn("poll/stop",link666.details(s))

    def test_fallback_and_prestart_poll(self):
        s = model([("P",750,0x4158,11),("S",1000,5,0)],lwS645Armed=0)
        self.assertEqual(link666.analyze(s)["control"],[(-250,0x4158,11)])
        self.assertIn("FALLBACK_1S",link666.details(s))

    def test_empty_and_failed_start(self):
        self.assertEqual(link666.analyze(model([]))["stage"],"NOT_STARTED")
        self.assertEqual(link666.analyze(model([]))["base"],"sincePostMs")
        for result, rc in ((2,4),(3,9),(3,31)):
            s = model([("S",1000,1,rc)],startResult=result)
            self.assertEqual(link666.analyze(s)["stage"],"START_WRITE_FAILED")

    def test_common_clock(self):
        s=model([FIRST],lwTFlags=0xf03f,lwTSynMs=5122,lwTSaMs=5128,lwTAcceptedMs=5134,
                lwTDataMs=6364,lwSyn7000=1,lwAccepted=1,lwBytes=274,
                lwN652PaySeg=1,lwN652FirstPayMs=5388)
        timeline=link666.analyze(s)["timeline"]
        self.assertEqual(sorted(timeline,key=lambda e:e[0]),timeline)
        for e in [(-773,"pre#1=0x4300/44B"),(12,"IPv6"),(1056,"NS0"),(1068,"NA0/USB"),
                  (4122,"Syn"),(4128,"Sa"),(4134,"Accepted"),(5364,"Data"),(5364,"FirstPayload")]:
            self.assertIn(e,timeline)

    def test_stage_boundaries(self):
        def stage(**kw):
            return link666.analyze(model([FIRST],**kw))["stage"]
        self.assertEqual(stage(),"NO_SYN")
        self.assertEqual(stage(lwSyn7000=1),"SYN_NO_ACCEPT")
        common = dict(lwSyn7000=1,lwAccepted=1)
        self.assertEqual(stage(**common,lwN648PostAccNonIP=17),"NONIP_ONLY_NO_V6")
        self.assertEqual(stage(**common,lw61PostV6In=1),"V6_IN_NO_TCP7000")
        self.assertEqual(stage(**common,lw61PostTcpRx=1),"TCP_SEEN_NO_APP")
        self.assertEqual(stage(**common,lwN652PaySeg=1,lwN652FirstPayMs=240),"PAYLOAD_SEEN_NO_APP")
        self.assertEqual(stage(**common,lwBytes=1001,lwN649M4Sent=1),"SETUP_M4_NO_M5")
        self.assertEqual(stage(**common,lwBytes=1001,lwN649M4Sent=1,lwN649M5Seen=1),"APP_DELIVERED")

    def test_reject_bad_records_and_missing_tails(self):
        raw = model([FIRST]+FOUR+TAIL)
        line = "P66 2750 16725 11"
        for a,b in [("trace666Lost=0","trace666Lost=1"), ("trace666Sends=2","trace666Sends=1"),
                    ("lwTPollMore=3","lwTPollMore=0"),(line,""),(line,line+"\n"+line),
                    ("S66 2250 4 0","S66 2230 4 0"), ("S66 2250 4 0","S66 2250 2 0"),
                    ("lwTCtl0Len=11","lwTCtl0Len=12"), ("ncmStartAgainMs=2250","ncmStartAgainMs=2251"),
                    ("P66 2250 17152","P66 2250 17153"), (line, "P66 2750 65536 11"),
                    (line,"P66 2750 11 0"),(line,"P66 2750 16725 11 extra=1"),
                    ("startIO=0","startIO=9"), ("[END]",""), ("[END]","[END]\n[END]")]:
            self.assertIn(a,raw)
            with self.subTest(a=a,b=b),self.assertRaises(ValueError):
                link666.analyze(raw.replace(a,b,1))

    def test_timers_monotonic_and_bounded(self):
        for seq in [[("S",7004,2,0)],[("S",16006,3,0)],
                    [("S",7005,2,0),("S",16005,2,0)],[("S",7005,4,0)],
                    [("P",500,0x4300,11)], [("S",7010,1,0)]]:
            self.assertFalse(link666.consistent(model([FIRST]+seq).splitlines()))

    def test_no_foreign_trace_in_older_header(self):
        text = model([FIRST]).replace("6.66 /","6.65 /")
        self.assertEqual(pair_check.assess(text),"MIXED_REPORT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
