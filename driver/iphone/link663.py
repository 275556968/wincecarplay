"""6.63 post-accept IPv6 classification report helpers."""

PREFIX = "lw63"

ROWS = (
    tuple(PREFIX + k for k in (
        "P6", "Tcp7k", "TcpO", "Mdns", "UdpO", "Ns", "Mld", "IcmpO",
    )),
    tuple(PREFIX + k for k in (
        "Rs", "Ra", "Frag", "Hop", "Other", "FirstK", "LastMs", "KindMask",
    )),
)
FIELDS = tuple(k for row in ROWS for k in row)

_BUCKETS = ("Tcp7k", "TcpO", "Mdns", "UdpO", "Ns", "Mld", "Rs", "Ra",
            "IcmpO", "Frag", "Hop", "Other")


def collect(lines, row):
    data = {}
    for keys in ROWS:
        group = row(keys[0])
        if group.keys() != set(keys):
            return None
        source = next(line for line in lines if line.startswith(keys[0] + "="))
        if len(source.split()) != len(keys):
            return None
        data.update(group)
    return data


def consistent(d):
    p6 = d["%sP6" % PREFIX]
    if p6 == 0:
        return all(d[k] == 0 for k in FIELDS)
    if not (1 <= d["%sFirstK" % PREFIX] <= 12):
        return False
    for k in ("Tcp7k", "TcpO", "Mdns", "UdpO", "Ns", "Mld", "Rs", "Ra", "IcmpO", "Other"):
        if d["%s%s" % (PREFIX, k)] > p6:
            return False
    return True


def details(text):
    d = {}
    for line in text.lstrip("\ufeff").splitlines():
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                if v.isascii() and v.isdecimal():
                    d[k] = int(v)
    return (f"post663 P6={d.get(PREFIX + 'P6', 0)} tcp7k={d.get(PREFIX + 'Tcp7k', 0)} "
            f"tcpO={d.get(PREFIX + 'TcpO', 0)} mdns={d.get(PREFIX + 'Mdns', 0)} "
            f"udpO={d.get(PREFIX + 'UdpO', 0)} ns={d.get(PREFIX + 'Ns', 0)} "
            f"mld={d.get(PREFIX + 'Mld', 0)} icmpO={d.get(PREFIX + 'IcmpO', 0)} "
            f"rs={d.get(PREFIX + 'Rs', 0)} ra={d.get(PREFIX + 'Ra', 0)} "
            f"frag={d.get(PREFIX + 'Frag', 0)} hop={d.get(PREFIX + 'Hop', 0)} "
            f"other={d.get(PREFIX + 'Other', 0)} firstK={d.get(PREFIX + 'FirstK', 0)} "
            f"lastMs={d.get(PREFIX + 'LastMs', 0)} mask=0x{d.get(PREFIX + 'KindMask', 0):x}")
