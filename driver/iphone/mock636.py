"""WinCE host callback integration for CEProbe 6.36; synthetic USB table only."""
from driver.iphone.mock634 import Host as BaseHost


class Host(BaseHost):
    size, opened, finished = 2372, 0x84554950, 0x84444e45


def tests636(t):
    for base in (0x10000000, 0x81000000):
        for case in ('connected', 'idle', 'noout', 'stuck', 'nomac'):
            first = t.Callback('io_sw_rx' + case, base).observe(t.words(t.OPEN) + bytes(t.SIZE - 4))
            t.Callback('io_post_rx' + case, base).observe(first)
        print('PASS USB host', hex(base))
    for base in (0x10000, 0x50000):
        for case in ('normal', 'cleanup', 'decline', 'wrongdir', 'occupied', 'foreign'):
            t.check(case, base, False)
        for case in ('connected', 'idle', 'noout', 'stuck', 'nomac'):
            w = t.LiveModel('io_sw_rx' + case, True)
            msg, logs, names = t.execute(t.HELPER, 'io_sw_rx' + case, base, w)
            assert names == [t.USB + 'QL01.TXT'], names
            log, = logs
            assert 'SECRET' not in log and 'RuleAbsent=1 cleanupCode=0' in log
            from driver.iphone.pair_check import assess, summary
            if case == 'stuck':
                assert assess(log) == 'CLEANUP' and 'lwRetries=100' in log
                continue
            assert 'restore=1 after=0' in log and 'dllRemoved=1' in log and 'CEProbe 6.36' in log
            want = {'connected': 'HOST636_DATA', 'idle': 'HOST636_NO_SYN',
                    'noout': 'HOST636_INTERRUPTED', 'nomac': 'HOST636_MAC_FAILED'}[case]
            assert assess(log) == want, (case, assess(log))
            assert 'lwBytes=' in summary(log, details=True)
            assert assess(log.replace('[END]', '')) == 'HOST636_INCOMPLETE'
            assert assess(log.replace('restore=1 after=0', 'restore=0 after=1')) == 'CLEANUP'
            if case == 'connected':
                assert 'lwMac=1' in log and 'lwRxBlocks=' in log and 'lwTxPad=' in log and 'lwErr=0' in log and 'lwTail=' in log
                assert assess(log.replace('lwAccepted=1', 'lwAccepted=0')) == 'HOST636_INCOMPLETE'
                assert 'lwAccepted=1 lwBytes=6 lwFin=1' in log
                assert 'lwSyn7000=1' in log and 'trafficIF=5 blocks=5' in log
                assert 'lwTx=0 ' not in log
            elif case == 'nomac':
                assert 'lwMac=4' in log
            else:
                assert 'lwAccepted=0 lwBytes=0' in log
        print('PASS launcher/helper', hex(base))
