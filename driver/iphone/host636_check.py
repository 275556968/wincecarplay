"""Aggregate counters only; do not echo untrusted input."""
try:
    from .passive630 import _fields, RX, TRAFFIC
except ImportError:
    from passive630 import _fields, RX, TRAFFIC

BAD = 'HOST636_INCOMPLETE', {}
def evaluate(lines):
    def one(prefix):
        line, = [s for s in lines if s.lstrip().startswith(prefix)]
        return line
    try:
        if (one('CEProbe ') != 'CEProbe 6.36 / 05AC:12A8 / lwIP NCM 5 IPv6 TCP 30 s'
                or lines[-1] != '[END]' or lines.count('[END]') != 1):
            return BAD
        if any(s.startswith(('pair46=', 'ncmOpen=', 'authResult=', 'windowIF=')) for s in lines):
            return 'MIXED_REPORT', {}
        if one('RuleAbsent=') != 'RuleAbsent=1 cleanupCode=0' or one('dllRemoved=') != 'dllRemoved=1':
            return 'CLEANUP', {}
        if not one('Finish=').startswith('Finish=secondCallback armed=1 '):
            return 'HOST636_NO_CALLBACK', {}
        if not one('scan=').endswith(' ioCleanup=0') or not one('nextCallback=').endswith(' nextCleanup=0'):
            return 'CLEANUP', {}
        r = _fields(one('rxIF=5 '),RX)
        if r['stage'] >= 2 and (r['restore'] != 1 or r['after']):
            return 'CLEANUP', {}
        data = _fields(one('lwAccepted='),'lwAccepted lwBytes lwFin lwErrors lwState lwRetries')
        data.update(_fields(one('lwMs='),'lwMs lwIdle lwDrop lwTx lwSyn7000'))
        data.update(_fields(one('lwMac='),'lwMac lwRxBlocks lwRxPad lwRxMulti lwTxPad'))
        data.update(_fields(one('lwErr='),'lwErr lwMaxFrame'))
        data.update(_fields(one('lwTail='),'lwTail lwTailNZ'))
        traffic = _fields(one('trafficIF=5 '),TRAFFIC)
        data['blocks'] = traffic['blocks']
        if data['lwFin'] > data['lwAccepted'] or (data['lwBytes'] and not data['lwAccepted']):
            return BAD
        if data['lwRxPad'] > data['lwRxBlocks'] or data['lwRxMulti'] > data['lwRxBlocks'] or data['lwTxPad'] > data['lwTx']:
            return BAD
        if data['lwErr'] > 7 or data['lwMaxFrame'] > 65535 or data['lwTail'] > 65535 or data['lwTailNZ'] > 65535 or (data['lwDrop'] and not data['lwErr']):
            return BAD
        if data['lwMac'] != 1:
            return 'HOST636_MAC_FAILED', data
        if r['result'] != 1:
            return 'HOST636_INTERRUPTED', data
        if (r['active'] != 1 or r['opened'] != 1 or data['lwState'] != 2
                or data['lwMs'] < 30000 or data['lwSyn7000'] > traffic['frames']):
            return BAD
        if data['lwBytes']:return 'HOST636_DATA', data
        if data['lwAccepted']:return 'HOST636_ACCEPTED', data
        if data['lwSyn7000']:return 'HOST636_SYN_OBSERVED', data
        return 'HOST636_NO_SYN', data
    except (ValueError, IndexError):
        return BAD
