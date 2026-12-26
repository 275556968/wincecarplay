"""RAM-only CE 6.30 tests. The USB mock accepts bulk IN on interface 5 only."""
import struct
from ipaddress import IPv6Address

from driver.iphone.mock21 import Ncm
from driver.iphone.mock22 import Receive, RX
from driver.iphone.mock24 import packet
from driver.iphone.test_driver import MAPPING


def tcp(port, ref=False, flags=2, ext=False, damaged=False):
    src = IPv6Address('fe80::4321').packed
    dst = IPv6Address('fe80::2' if ref else 'fe80::9').packed
    body = bytearray(struct.pack('!HHIIBBHHH', 5678, port, 1, 0, 80, flags, 32, 0, 0))
    pseudo = src + dst + struct.pack('!II', len(body), 6) + body
    total = sum(struct.unpack('!30H', pseudo))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    struct.pack_into('!H', body, 16, 65535 - total)
    if damaged:
        body[0] ^= 1
    if ext:
        body = bytes([6, 0]) + bytes(6) + body
    header = struct.pack('!IHBB', 6 << 28, len(body), 60 if ext else 6, 64)
    return bytes(12) + b'\x86\xdd' + header + src + dst + body


def block(*frames):
    data = bytearray(24 + 4 * len(frames))
    for i, frame in enumerate(frames):
        struct.pack_into('<HH', data, 20 + i * 4, len(data), len(frame))
        data.extend(frame)
        data.extend(bytes(-len(data) % 4))
    struct.pack_into('<4sHHHH4sHH', data, 0, b'NCMH', 12, 1, len(data), 12,
                     b'NCM0', 12 + len(frames) * 4, 0)
    return bytes(data)


class Passive(Receive):
    size, opened, finished = 2252, 0x7e554950, 0x7e444e45

    def __init__(self, p):
        super().__init__(p)
        self.reads = 0
        self.queue = {
            'mixed': [None, block(packet('dns'), tcp(1234, True), tcp(7000)),
                      block(tcp(7000, True, ext=True), tcp(7000, True, 18), tcp(1, flags=6)),
                      block(tcp(7000, True, damaged=True), packet('frag'), packet('deep'),
                            bytes(12) + b'\x08\x00', bytes(12) + b'\x08\x06')],
            'ref': [block(tcp(7000, True))], 'other': [block(tcp(7000))],
            'ack': [block(tcp(7000, True, 18))], 'idle': [],
            'corrupt': [block(tcp(7000, True, damaged=True), packet('deep'), packet('frag'))],
            'wrongport': [block(tcp(1234, True))],
            'layout': [block(packet('rs')), b'bad'],
        }.get(self.case, [block(packet('rs'))])

    def run(self, u, name, args):
        if name in ('getAlt', 'setAlt'):
            assert args[4] == 5
        if name == 'LocalFree' and args[0] == RX:
            assert not any(u.mem_read(RX, 32768))
        if name == 'Sleep' and self.op == 'bulk' and self.wait and self.case != 'stop':
            # Simulate coarse scheduling while retaining the driver's 1200 ms deadline.
            self.time += 95
        rc = super().run(u, name, args)
        if name == 'bulk':
            assert self.iface == 5 and args[3] == 0x380
            self.reads += 1
            if self.case not in ('idle', 'abort', 'stop', 'unplug', 'size', 'zero'):
                frame = self.queue.pop(0) if self.queue else None
                if self.case == 'cap':
                    frame = block(bytes(12) + b'\x08\x00')
                self.wait = frame is None
                self.dataIn = frame or b''
        return rc

    def next_result(self, before, out, rc):
        Ncm.next_result(self, before, out, rc)
        assert not self.op and not self.pipe and self.alt[3] == 0
        assert not any(out[1772:1828]) and not any(out[1900:2076])
        assert b'SECRET' not in out and IPv6Address('fe80::4321').packed not in out
        assert self.allocated == (self.case in ('abort', 'close'))
        if not self.active5 or self.case in ('caps', 'changed') or self.s.startswith('io_post_ntb'):
            assert not self.actions
            return
        rx = struct.unpack_from('<14I', out, 1828)
        counts = struct.unpack_from('<12I', out, 2204)
        assert counts[0] == self.reads
        if self.case in ('abort', 'close', 'back', 'backread'):
            assert rx[12] != 1 and struct.unpack_from('<I', out, 564+388+24)[0] & 32
        elif self.actions and self.case != 'getwait':
            assert rx[12:] == (1, 0) and self.alt[5] == 0
        if self.case == 'mixed':
            assert counts[3:] == (1, 1, 3, 2, 1, 2, 1210, 1234, 1), counts
            assert counts[0] == counts[1]+3 and 30000 <= counts[2] < 31200
        if self.case == 'cap':
            assert counts[:4] == (2048, 0, 20480, 2048)
        if self.case == 'idle':
            assert counts[:3] == (25, 25, 30000) and rx[0] == 6
        if self.case == 'abort':
            assert self.reads == 1


def helper(t, case, base):
    w = t.LiveModel(case, True)
    msg, logs, names = t.execute(t.HELPER, case, base, w)
    assert names == [t.USB + ('QH02.TXT' if case == 'existing' else 'QH01.TXT')], names
    log, = logs
    assert '报告已保存并核对' in msg and 'SECRET' not in log and 'network TX' in log
    assert log.endswith('[END]\r\n') and 'rxIF=3 result=0 stage=0' in log
    assert 'RuleAbsent=1 cleanupCode=0' in log and 'dllRemoved=1' in log
    assert t.TOP not in w.keys and t.DLL not in w.files
    if case == 'existing':
        assert w.files[t.USB+'QH01.TXT'] == b'old'
    return log


def verify_reports(t, base):
    from driver.iphone.pair_check import assess, summary
    cases = {
        'SYN_SEEN': 'mixed ref other wrongport',
        'NO_DATA': 'idle', 'TCP_NO_SYN': 'ack', 'DATA_NO_VALID_TCP': 'dns corrupt',
        'OPEN_FAILED': 'open api alloc noalt getwait seterr', 'READ_LIMIT': 'cap',
        'READ_ERROR': 'layout unplug size zero', 'STOPPED': 'stop',
        'NOT_OBSERVED': 'caps changed', 'CLEANUP': 'abort close back backread',
    }
    count = 0
    for outcome, names in cases.items():
        for name in names.split():
            log = helper(t, 'io_sw_rx'+name, base)
            expected = outcome if outcome == 'CLEANUP' else 'PASSIVE_'+outcome
            assert assess(log) == expected, (name, assess(log))
            details = summary(log, details=True)
            assert details.splitlines()[0] == expected and 'SECRET' not in details
            count += 1
            if name == 'mixed':
                mixed = log
                for field in ('tcp=5', 'badSum=1', 'badBody=1', 'fragment=1', 'ext=2',
                              'synTotal=3', 'synRef=2', 'synPort7000=2', 'synRef7000=1',
                              'firstSynPort=1234', 'firstSynRef=1', 'firstSynMs=1210',
                              'synOtherPort=1', 'synOtherAddress=1'):
                    assert field in details.split(), field
            if name in ('ref', 'other', 'wrongport'):
                assert 'synRef7000='+str(int(name == 'ref')) in details.split()
            if name == 'corrupt':
                assert 'synTotal=0' in details and 'badSum=1' in details
    for case in ('existing', 'io_sw_noattach', 'timeout', 'stop', 'close'):
        want = 'PASSIVE_STOPPED' if case in ('stop', 'close') else 'PASSIVE_NO_CALLBACK'
        assert assess(helper(t, case, base)) == want
        count += 1
    for old, new in (('synTotal=3', 'synTotal=6'), ('synRef=2', 'synRef=3'),
                     ('synRef7000=1', 'synRef7000=3'), ('firstSynPort=1234', 'firstSynPort=65536'),
                     ('firstSynMs=1210', 'firstSynMs=1209'), ('firstSynRef=1', 'firstSynRef=2'),
                     ('tries=28', 'tries=29'), ('elapsed=30030', 'elapsed=29999'),
                     ('synRef=2', 'synRef=2 synRef=2'), ('synRef=2', 'synRef=0x2'),
                     ('synRef=2', 'synRef='+'1'*4500), ('windowIF=5', 'windowIF=3'),
                     ('[END]', ''), ('[END]', '[END]\n[END]')):
        assert old in mixed
        assert assess(mixed.replace(old, new)) == 'PASSIVE_INCOMPLETE', old
    assert assess(mixed.replace('restore=1 after=0', 'restore=0 after=1')) == 'CLEANUP'
    assert assess(mixed.replace('[END]', 'pair46=1\n[END]')) == 'MIXED_REPORT'
    assert summary(mixed+'BEGIN ', details=True) == 'LEAK'
    print('PASS helper', hex(base), count, 'reports, 17 negative cases')


def tests630(t):
    for base in (0x10000000, 0x81000000):
        for case in ('cfg1', 'cfg3', 'bad_table', 'wrong_phone', 'no_map', 'no_view'):
            driver = t.Callback(case, base)
            driver.observe(t.words(t.OPEN) + bytes(t.SIZE-4))
            driver.observe(bytes(t.SIZE))
        for case in ('mixed', 'idle', 'abort', 'stop'):
            first = t.Callback('io_sw_rx'+case, base).observe(t.words(t.OPEN) + bytes(t.SIZE-4))
            t.Callback('io_post_rx'+case, base).observe(first)
        print('PASS DLL', hex(base))
    for base in (0x10000, 0x50000):
        for case in ('normal', 'reuse', 'cleanup', 'restore5', 'foreign', 'wrong_dll', 'occupied',
                     'wrongdir', 'old_nochange', 'old_mixed', 'old_all', 'decline'):
            t.check(case, base, False)
        print('PASS launcher', hex(base))
        verify_reports(t, base)
    print('ALL IPNCM30 checks PASSED!')
