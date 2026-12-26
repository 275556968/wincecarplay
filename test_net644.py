"""6.44 network fixture: Config 6 IF 4, short OUT NAK tolerance, no companion-link spoof, long NDP cache."""
import argparse
from pathlib import Path
import struct

from test_net640 import Trial, na
from test_net633 import HOST, tcp, packet, ip, mac, local, remote, checksum, Model


def mdns_companion_query():
    dst_ip = ip("ff02::fb")
    qname = b"\x0f_companion-link\x04_tcp\x05local\x00"
    dns = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", 12, 1)
    udp = struct.pack(">HHHH", 5353, 5353, 8 + len(dns), 0) + dns
    udp = udp[:6] + struct.pack(">H", checksum(ip("fe80::1"), dst_ip, 17, udp)) + udp[8:]
    return packet(17, udp, to=dst_ip, link=bytes.fromhex("3333000000fb"))


class Trial644(Trial):
    def __init__(self, base, image, budget=1500, station=mac, advertised=None,
                 port=0, interface=4, nak_outs=0):
        self.nak_outs = nak_outs
        Model.__init__(self, base, image=image, station=station, prime=False)
        self.expected = None
        self.offer = None
        self.origin = self.now
        self.u.mem_write(HOST + 288, station if advertised is None else advertised)
        self.checks = self.call("begin640", self.now, budget, HOST + 288, port, interface)

    def call(self, name, *args):
        if name == "boot":
            # Model.__init__ probes boot(3) == 4 and boot(5) == 0; swap to verify
            # NET644 rejects IF 5 and accepts IF 4 instead.
            if args and args[0] == 5:
                assert super().call("boot640", 5, *args[1:]) == 4
                return super().call("boot640", 4, *args[1:])
        return super().call(name, *args)

    def hook(self, u, pc, size, user):
        name = self.apis[pc]
        if name == 29:
            from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R3, UC_ARM_REG_SP
            a = u.reg_read(UC_ARM_REG_R0)
            d = u.reg_read(UC_ARM_REG_R3)
            if a == 6 and d == 0x100 and self.nak_outs > 0:
                length, ptr, zero = struct.unpack("<3I", u.mem_read(u.reg_read(UC_ARM_REG_SP), 12))
                assert not self.pending and zero == 0
                self.nak_outs -= 1
                self.pending = (a, length, ptr)
                # Leave self.data = None so complete() returns 0 until 25 ms abort!
                self.data = None
                from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC
                u.reg_write(UC_ARM_REG_R0, 77)
                u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
                return
        return super().hook(u, pc, size, user)


def test_nak_and_no_spoof(base, image):
    # 1. Initial OUT NAKs (2 frames) dropped at 25 ms without killing pump633,
    #    then recovery -> full TCP 7000 handshake + data.
    m = Trial644(base, image, budget=1500, nak_outs=2)
    assert m.checks == 15, m.checks
    # Step through initial lwIP DAD/MLD OUT writes (spanning ~1.5 s): first 2 NAK for 25 ms each and drop non-fatally.
    for _ in range(300):
        m.now = (m.now + 5) & 0xffffffff
        rc = m.call("pump633", HOST, 5, 6, m.now, 0)
        assert rc in (0, 1), rc
    assert m.stat(70) == 2, f"expected 2 cancelled OUT frames, got {m.stat(70)}"
    assert m.stat(69) == 0, f"unexpected writeError {m.stat(69)}"
    assert m.aborts >= 2

    # 2. Companion-link mDNS query must be counted but NOT answered (clReply == 0).
    m.arm(0)
    before_sent = len(m.sent)
    out = m.send(mdns_companion_query())
    assert m.stat(58) == 1 and m.stat(63) == 1, (m.stat(58), m.stat(63))
    assert m.stat(64) == 0, f"companion-link spoof must be disabled, got clReply={m.stat(64)}"
    assert not any(proto == 17 for proto, _ in out), out
    assert len(m.sent) == before_sent

    # 3. Full TCP 7000 handshake + data after NAK recovery.
    first = m.send(tcp(100, 0, 2))
    assert any(proto == 58 and body[0] == 135 for proto, body in first), first
    after = m.send(na())
    synacks = [body for proto, body in after if proto == 6 and (body[13] & 0x12) == 0x12]
    assert synacks, after
    iss = struct.unpack_from(">I", synacks[0], 4)[0]
    m.send(tcp(101, iss + 1, 0x10))
    m.send(tcp(101, iss + 1, 0x18, b"GET /info RTSP/1.0\r\n\r\n"))
    assert m.stat(17) == 1 and m.stat(0) == 1 and m.stat(1) == 22
    m.finish()

    # 4. Long NDP cache (20 s INCOMPLETE NA still delivers SYN-ACK).
    m = Trial644(base, image, budget=1500, nak_outs=0)
    m.arm(0)
    m.idle(10)
    first = m.send(tcp(100, 0, 2))
    assert any(proto == 58 and body[0] == 135 for proto, body in first), first
    for _ in range(20):
        m.idle(m.ms + 1000)
    after = m.send(na())
    assert any(proto == 6 and (body[13] & 0x12) == 0x12 for proto, body in after), after
    assert m.stat(83) == 2 and (m.stat(84) & (1 << 2))
    trace = m.finish()
    assert trace.get("synack") is not None and trace.get("synack") >= 20000
    print(hex(base), "PASS: IF4 + 25ms OUT NAK drop/recovery + no companion-link spoof + 20s NDP cache")


def run(image):
    for base in (0x10000000, 0x32000000):
        test_nak_and_no_spoof(base, image)
    print("6.44 OFFLINE ONLY: PASS")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    args = parser.parse_args()
    run(args.image)
