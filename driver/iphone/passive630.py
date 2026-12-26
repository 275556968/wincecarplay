"""Check the standalone 6.30 receive-only report. No raw lines in output."""
HEADER = 'CEProbe 6.30 / 05AC:12A8 / passive NCM 5 IPv6 TCP 30 s'
RX = 'rxIF result stage before active opened bytes usbError osError ntb frames ipv6 ipv4 portMs inMs restore after'
WINDOW = 'windowIF tries timeouts elapsed v4 arp'
SYN = 'synTotal synRef synRef7000 synPort7000 firstSynMs firstSynPort firstSynRef'
TRAFFIC = 'trafficIF blocks bytes frames firstMs lastMs tail tailUsb tailOs layout'
IP = 'ip6 shortIP zeroSrc linkSrc multi ext fragment other'
CHECKED = 'checked badSum badBody linkOK icmp udp tcp mdnsPort dhcpPorts'
ICMP = 'rs ra ns na dadHint mld'
BAD = 'PASSIVE_INCOMPLETE', {}


def _fields(line, spec):
    keys = spec.split()
    items = [tok.partition('=') for tok in line.split()]
    if [k for k, _, _ in items] != keys:
        raise ValueError
    if any(not v.isascii() or not v.isdecimal() or len(v) > 10 or int(v) > 0xffffffff
           for _, _, v in items):
        raise ValueError
    return {k: int(v) for k, _, v in items}


def evaluate(lines):
    def row(key):
        found = [s for s in lines if s.lstrip().startswith(key + '=')]
        if len(found) != 1 or not found[0].startswith(key + '='):
            raise ValueError
        return found[0]

    if (not lines or lines[0] != HEADER or lines[-1] != '[END]'
            or sum(s.strip() == '[END]' for s in lines) != 1
            or sum(s.lstrip().startswith('CEProbe ') for s in lines) != 1):
        return BAD
    if any(s.lstrip().startswith(('ncmOpen=', 'startResult=', 'authResult=', 'pair46=')) for s in lines):
        return 'MIXED_REPORT', {}
    try:
        if row('RuleAbsent') != 'RuleAbsent=1 cleanupCode=0' or row('dllRemoved') != 'dllRemoved=1':
            return 'CLEANUP', {}
        finish = row('Finish')
        if finish.startswith('Finish=stop '):
            return 'PASSIVE_STOPPED', {}
        if not finish.startswith('Finish=secondCallback armed=1 '):
            return 'PASSIVE_NO_CALLBACK', {}
        if not row('scan').endswith(' ioCleanup=0') or not row('nextCallback').endswith(' nextCleanup=0'):
            return 'CLEANUP', {}
        start = lines.index(row('windowIF'))
        # The emitter writes contiguous summaries for interface 3 (unused), then 5.
        specs = (RX, TRAFFIC, IP, CHECKED, ICMP, RX, WINDOW, SYN, TRAFFIC, IP, CHECKED, ICMP)
        if start < 6 or start + 6 > len(lines):
            return BAD
        prefixes = tuple(s.split()[0] + '=' for s in specs)
        if [i for i, line in enumerate(lines) if line.lstrip().startswith(prefixes)] != list(range(start-6, start+6)):
            return BAD
        rows = [_fields(line, spec) for line, spec in zip(lines[start-6:start+6], specs)]
        if rows[0]['rxIF'] != 3 or rows[1]['trafficIF'] != 3 or any(
                value for r in rows[:5] for key, value in r.items() if key not in ('rxIF', 'trafficIF')):
            return BAD
        rx, w, syn, t, ip, checked, icmp = rows[5:]
        if (rx['rxIF'], w['windowIF'], t['trafficIF']) != (5, 5, 5):
            return BAD
        if rx['stage'] >= 2 and (rx['restore'] != 1 or rx['after']):
            return 'CLEANUP', {}
        stopped = row('stopSource')
        if (not stopped.startswith('stopSource=none ') or not stopped.endswith(' firstStop=0 secondStop=0')
                or rx['result'] == 9):
            return 'PASSIVE_STOPPED', {}
        if not rx['opened']:
            if any(v for r in rows[6:] for k, v in r.items() if k not in ('windowIF', 'trafficIF')):
                return BAD
            return ('PASSIVE_OPEN_FAILED' if rx['result'] else 'PASSIVE_NOT_OBSERVED'), {}
        if (not row('nextCallback').startswith('nextCallback=1 nextStatus=1 nextConfigs=6 nextActive=5 nextScan=1 ')
                or (rx['stage'], rx['before'], rx['active'], rx['opened']) != (5, 0, 1, 1)
                or not 1 <= w['tries'] <= 2048 or w['timeouts'] + t['blocks'] > w['tries']
                or not t['firstMs'] <= t['lastMs'] <= w['elapsed'] <= rx['inMs'] <= rx['portMs']
                or not t['blocks'] <= t['frames'] <= t['bytes'] // 14
                or bool(t['frames']) != bool(t['blocks'])
                or (not t['blocks'] and (t['bytes'] or t['lastMs']))
                or ip['ip6'] + ip['shortIP'] + w['v4'] + w['arp'] > t['frames']
                or checked['checked'] != checked['tcp'] + checked['udp'] + checked['icmp']
                or checked['mdnsPort'] + checked['dhcpPorts'] > checked['udp']
                or checked['checked'] + checked['badSum'] + checked['badBody']
                   + ip['fragment'] + ip['other'] != ip['ip6']):
            return BAD
        total, ref, both, port = (syn[k] for k in ('synTotal', 'synRef', 'synRef7000', 'synPort7000'))
        # Reconstruct the four disjoint bins. A first event must occupy its own bin.
        bins = {(1, True): both, (1, False): ref-both,
                (2, True): port-both, (2, False): total-ref-port+both}
        if min(bins.values()) < 0 or total > checked['tcp']:
            return BAD
        if total:
            if (syn['firstSynPort'] > 65535 or not t['firstMs'] <= syn['firstSynMs'] <= t['lastMs']
                    or not bins.get((syn['firstSynRef'], syn['firstSynPort'] == 7000))):
                return BAD
        elif syn['firstSynMs'] or syn['firstSynPort'] or syn['firstSynRef']:
            return BAD
    except ValueError:
        return BAD
    metrics = dict(w, **syn, **t, **ip, **checked, **icmp)
    metrics['synOtherAddress'] = total - ref
    metrics['synOtherPort'] = total - port
    if t['tail'] not in (13, 14):
        return 'PASSIVE_READ_ERROR', metrics
    if (w['tries'] != w['timeouts'] + t['blocks'] or rx['result'] != (1 if t['blocks'] else 6)
            or t['layout'] or t['tailUsb'] or t['tailOs']):
        return BAD
    if t['tail'] == 14:
        return ('PASSIVE_READ_LIMIT', metrics) if w['tries'] == 2048 else BAD
    if w['elapsed'] < 30000:
        return BAD
    if total:
        return 'PASSIVE_SYN_SEEN', metrics
    if checked['tcp']:
        return 'PASSIVE_TCP_NO_SYN', metrics
    return ('PASSIVE_DATA_NO_VALID_TCP' if t['blocks'] else 'PASSIVE_NO_DATA'), metrics
