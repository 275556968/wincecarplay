"""6.40 controlled timing experiment. Synthetic traffic only; no device, socket,
pairing, identity, phone commands, or recorded packet payloads.
"""
import argparse
from pathlib import Path
from struct import unpack_from
from test_net633 import Model, HOST, mac, local, remote, ip, packet, tcp, checksum
from net632.test_receiver import peer

EVENTS = ("listen pump in_armed ipv6 out_full ns_full na_target peer_ok start "
          "deadline syn synack accepted data fin error stop").split()
MESSAGE, TIMEOUT, READ_ERROR = 1, 2, 3
TOKEN = b"\x06\x40\x00\x01offline:round-trip"
ECHO = packet(58, b"\x80\0\0\0" + TOKEN)
MASK32 = 0xffffffff
CALL_MS = 7  # QM16 and QM17 startMs. Simulated pause, not an observed USB delay.


def na(target=peer):
    return packet(58, b"\x88\0\0\0\x60\0\0\0" + target + b"\x02\x01" + remote)


def echo_delivered(ntb, expected):
    """Verify the returned Ethernet frame at the independent simulated peer."""
    offset, n = unpack_from("<HH", ntb, 20)
    frame = ntb[offset:offset+n]
    body = frame[54:]
    return (len(frame) == n and n == 54 + 4 + len(expected)
            and frame[:14] == remote + mac + b"\x86\xdd" and frame[14] >> 4 == 6
            and frame[20] == 58 and frame[22:54] == local + peer
            and int.from_bytes(frame[18:20], "big") == len(body)
            and body[:2] == b"\x81\0" and body[4:] == expected
            and checksum(local, peer, 58, body) == 0)


class Trial(Model):
    """One clock and one owner for the ARM model and memory-only peer."""
    def __init__(self, base, image, budget=1500, station=mac, advertised=None,
                 port=0, interface=5):
        super().__init__(base, image=image, station=station, prime=False)
        self.expected = None
        self.offer = None
        self.origin = self.now
        self.u.mem_write(HOST+288, station if advertised is None else advertised)
        self.checks = self.call("begin640", self.now, budget, HOST+288, port, interface)

    def call(self, name, *args):
        return super().call({"boot": "boot640", "pump633": "pump640"}.get(name, name), *args)

    @property
    def ms(self):
        return (self.now - self.origin) & MASK32

    def step(self, dt=5, stop=0, want=0):
        # One queued synthetic IN frame. A peer offer may precede the first read.
        if (self.offer is not None and self.ms + dt >= self.offer[0]
                and self.pending and self.pending[0] == 5 and self.data is None and not stop):
            self.data = self.offer[1]
            self.offer = None
        # Model.sent records submission. It is not evidence of completion.
        out = self.data if self.pending and self.pending[0] == 6 else None
        before = self.stat(67) if out is not None else None
        super().step(dt, stop, want)
        if (not stop and out is not None and self.expected is not None
                and self.stat(67) == before + 1 and echo_delivered(out, self.expected)):
            self.call("peer640", self.now)
            self.expected = None

    def arm(self, dt=0):
        self.step(dt)
        self.drain()
        assert self.pending[0] == 5

    def idle(self, until):
        """Advance in real 5 ms pump increments, including pending IN expiry."""
        assert until >= self.ms
        while self.ms < until:
            dt = min(5, until - self.ms)
            if not self.pending:
                self.step(dt)
            elif self.pending[0] == 6 or self.data is not None:
                self.step(dt)
            else:
                # Return 1 is an ordinary rotation of an idle 200 ms read.
                self.now = (self.now+dt) & MASK32
                rc = self.call("pump633", HOST, 5, 6, self.now, 0)
                assert rc in (0, 1)
                if rc:
                    assert not self.pending

    def sample(self, status, kind=0, length=0):
        return self.call("read640", self.now, status, kind, length)

    def trace(self):
        # Only relative times and numeric metadata cross the fixture boundary.
        target = HOST + 1024
        n = self.call("copy640", target, 512)
        assert n == 4 * (3 + len(EVENTS) + 2 * (5 + 8*4) + 4)
        data = self.u.mem_read(target, n)
        assert unpack_from("<I", data)[0] == self.origin
        times = unpack_from(f"<{len(EVENTS)}I", data, 12)
        result = {e: t for e, t in zip(EVENTS, times) if t != MASK32}
        pos = 12 + len(EVENTS)*4
        for name in ("pre", "post"):
            msg, timeout, error, used, dropped = unpack_from("<5I", data, pos)
            assert used <= 8 and msg + error == used + dropped
            rows = [unpack_from("<4I", data, pos+20+j*16) for j in range(used)]
            result[name] = (msg, timeout, error, dropped, rows)
            pos += 20 + 8*16
        result["pump_stats"] = unpack_from("<4I", data, pos)
        return result

    def finish(self):
        self.step(stop=1, want=2)
        assert self.stat(7) == 2 and not self.pending
        assert not any(self.stat(i) for i in (4, 5, 6))
        return self.trace()


def ready_trial(base, image, budget):
    # Same peer input at 20/35 ms. Account for the same blocking call in
    # both schedules: before any transfers, or after confirmed delivery.
    m = Trial(base, image, budget)
    assert m.checks == 15
    m.arm(0 if budget else CALL_MS)
    m.idle(15)
    assert m.sample(MESSAGE, 11, 32)
    m.expected = TOKEN
    solicits = m.send(ECHO)
    assert m.ms == 30 and any(t == 58 and b[0] == 135 for t, b in solicits)
    assert "peer_ok" not in m.trace()
    m.send(na())
    assert m.ms == 40 and m.expected is None
    assert m.stat(81) == 1 and m.stat(17) == 0
    if budget and "start" in m.trace():
        m.step(dt=CALL_MS)
    else:
        m.idle(40+CALL_MS)
    assert m.sample(MESSAGE, 22, 18)
    return m


def compare(base, image):
    for budget in (0, 1500):
        m = ready_trial(base, image, budget)
        t = m.trace()
        assert t["listen"] == 0 and t["pump"] == (0 if budget else 7)
        assert t["in_armed"] == (5 if budget else 12)
        assert t["ipv6"] == 20 and t["na_target"] == 35 and t["peer_ok"] == 40
        assert t["start"] == (40 if budget else 0)
        assert t["pre"][0] == int(bool(budget)) and t["post"][0] == (1 if budget else 2)
        assert t["post"][4][-1] == (40 + CALL_MS, MESSAGE, 22, 18)
        # A successful Echo does not force TCP. No SYN is injected in this arm.
        m.idle(t["start"] + CALL_MS + 30000)
        assert m.now < m.origin  # crossed GetTickCount rollover
        t = m.finish()
        assert not {"syn", "accepted", "data", "deadline", "error"} & t.keys()
        assert m.stat(17) == m.stat(0) == m.stat(1) == 0
        assert t["pump_stats"][2] == (CALL_MS if budget else 5) and t["pump_stats"][3] > 0
        print(hex(base), "ready-first" if budget else "legacy-order",
              {k:v for k,v in t.items() if k not in ("pre", "post")}, "no SYN")


def transport(base, image):
    for budget in (0, 1500):
        m = ready_trial(base, image, budget)
        m.idle(55)
        reply, = [b for proto, b in m.send(tcp(100, 0, 2)) if proto == 6 and b[13]&18 == 18]
        seq, ack = unpack_from("!II", reply, 4)
        assert ack == 101 and int.from_bytes(reply[:2], "big") == 7000
        assert not m.stat(0) and m.stat(76) == 1
        m.send(tcp(101, seq+1, 16))
        chunk = tcp(101, seq+1, 24, b"net640!")
        m.send(chunk)
        m.send(chunk)
        assert m.stat(1) == 7
        fin, = [b for proto, b in m.send(tcp(108, seq+1, 17)) if proto == 6 and b[13]&1]
        m.send(tcp(109, unpack_from("!I", fin, 4)[0]+1, 16))
        t = m.finish()
        assert t["syn"] == 60 < t["synack"] < t["accepted"] < t["data"] < t["fin"]
        assert "error" not in t
        assert m.stat(0) == m.stat(2) == 1
        print(hex(base), "TCP at ms:", {k:t[k] for k in ("start","syn","synack","accepted","data","fin")})
    print(hex(base), "PASS both orders: SYN, full SYN-ACK, accept, 7 unique bytes, FIN")


def readiness_limits(base, image):
    m = Trial(base, image, budget=250)
    m.arm()
    m.idle(300)
    t = m.finish()
    assert t["deadline"] == 250 and not {"start", "ipv6", "peer_ok", "error"} & t.keys()
    assert t["pre"] == t["post"] == (0,0,0,0,[])

    m = Trial(base, image, budget=300)
    m.arm()
    m.send(na())
    t = m.trace()
    assert t["na_target"] < t["ns_full"] and "start" not in t
    assert m.stat(81) == 1
    m.expected = TOKEN
    m.send(ECHO)
    m.send(na(ip("fe80::99")))
    assert m.stat(81) == 1 and "peer_ok" not in m.trace()
    m.idle(300)
    t = m.trace()
    assert t["deadline"] == 300 and "start" not in t and m.now < m.origin
    m.send(na())
    t = m.finish()
    assert t["peer_ok"] > t["deadline"] and "start" not in t

    # A proof exactly at the exclusive deadline is late.
    m = ready_trial(base, image, 40)
    t = m.finish()
    assert t["deadline"] == t["peer_ok"] and "start" not in t

    m = Trial(base, image, budget=250)
    m.arm()
    m.expected = TOKEN + b"wrong"
    m.send(ECHO)
    out = m.send(na())
    assert any(proto == 58 and b[0] == 129 for proto,b in out)
    t = m.finish()
    assert not {"peer_ok", "start", "deadline"} & t.keys()

    # A short transfer must never be counted as proof or an ordinary timeout.
    m = Trial(base, image)
    m.arm()
    m.expected = TOKEN
    m.send(ECHO)
    m.data = na()
    m.step()
    assert m.pending[0] == 6 and echo_delivered(m.data, TOKEN)
    m.short = True
    m.step(want=-4)
    t = m.trace()
    assert "error" in t and not {"peer_ok", "start", "deadline"} & t.keys()
    assert m.stat(68) == 1 and not m.pending and m.stat(7) == 2

    # If TCP arrives before an Echo, the observer must not hold up the stack.
    m = Trial(base, image)
    m.arm()
    m.send(tcp(101, 0, 2))
    m.send(na())
    t = m.finish()
    assert "start" not in t and t["syn"] < t["synack"]
    print(hex(base), "PASS idle, early/wrong NA, timeout across wrap, boundary, wrong echo, short OUT, early SYN")


def queued_and_stalled(base, image):
    # Same offer at 8 ms. The simulated device *holds* the frame until IN;
    # lack of an outstanding read at a given instant does not imply loss.
    for budget in (0, 1500):
        m = Trial(base, image, budget)
        m.offer = (8, tcp(500, 0, 2))
        m.arm(0 if budget else CALL_MS)
        assert (m.ms < 8) == bool(budget) and m.offer is not None
        m.step()
        assert m.offer is None
        m.drain()
        reply, = [b for proto,b in m.send(na()) if proto == 6 and b[13]&18 == 18]
        m.send(tcp(501, unpack_from("!I", reply, 4)[0]+1, 16))
        t = m.finish()
        assert t["syn"] == (10 if budget else 17)
        print(hex(base), "queued SYN: offered=8, armed=%d, observed=%d, accepted=%d" %
              (t["in_armed"], t["syn"], t["accepted"]))
        assert t["accepted"] > t["synack"] > t["syn"]
    m = Trial(base, image)
    m.arm()
    m.step(dt=260, want=1)
    assert m.sample(TIMEOUT)
    m.arm(5)
    m.expected = TOKEN
    m.send(ECHO)
    m.send(na())
    t = m.finish()
    assert t["pump_stats"][2:] == (260,1) and t["pre"][1] == 1
    assert t["peer_ok"] == t["start"] > 260 and "error" not in t
    print(hex(base), "PASS peer holds early SYN; 260 ms pump gap, idle rotation, recovery")


def endpoints(base, image):
    for station in (mac, bytes.fromhex("021122334488"), bytes.fromhex("00120000ff00"),
                    bytes.fromhex("fa00ffffffff"), bytes.fromhex("040000000000")):
        m = Trial(base, image, station=station)
        assert m.checks == 15 and m.trace()["listen"] == 0
        m.finish()
    for override, missing in (({"advertised":remote},1), ({"port":7001},2), ({"interface":3},4)):
        m = Trial(base, image, budget=0, **override)
        assert m.checks == (15 ^ missing)
        t = m.finish()
        assert t["error"] == 0 and "start" not in t
    print(hex(base), "PASS five synthetic NICs, reject address / port / data interface mismatch")


def feedback(base, image):
    m = Trial(base, image)
    m.arm()
    for _ in range(12):
        assert m.sample(TIMEOUT)
    for i in range(10):
        assert m.sample(MESSAGE, 100+i, 42)
    assert not m.sample(MESSAGE, 65536, 12)
    assert not m.sample(42)
    m.expected = TOKEN
    m.send(ECHO)
    m.send(na())
    assert m.sample(TIMEOUT)
    assert m.sample(MESSAGE, 200, 12)
    assert m.sample(READ_ERROR)
    t = m.finish()
    assert t["pre"][:4] == (10,12,0,2) and t["post"][:4] == (1,1,1,0)
    assert t["pre"][4][0] == (5, MESSAGE, 100, 42)
    assert t["post"][4] == [(t["start"], MESSAGE, 200, 12), (t["start"], READ_ERROR, 0, 0)]
    assert not m.sample(MESSAGE, 1, 0)
    assert m.call("boot", 5, HOST+256) == 0
    m.origin = m.now
    assert m.call("begin640", m.now, 1500, HOST+256, 0, 5) == 15
    t = m.trace()
    assert t == {"listen":0, "pre":(0,0,0,0,[]), "post":(0,0,0,0,[]),
                 "pump_stats":(0,0,0,0)}
    m.finish()
    print(hex(base), "PASS pre/post read status, bounded overflow, zero timestamp, clean restart")


def run(image):
    if not __debug__:
        raise RuntimeError("Assertions required")
    for base in (0x10000000, 0x32000000):
        endpoints(base, image)
        compare(base, image)
        transport(base, image)
        readiness_limits(base, image)
        queued_and_stalled(base, image)
        feedback(base, image)
    print("6.40 OFFLINE ONLY: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, help="Use an existing isolated NET640SIM.DLL")
    args = parser.parse_args()
    if args.image:
        run(args.image)
    else:
        from build_net640 import build_fixture
        run(build_fixture())
