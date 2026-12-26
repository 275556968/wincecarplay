"""Drive an ARM RAM fixture with a virtual clock. Only numeric traces leave the VM."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import json

import pefile
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0
from test_net633 import Model, REG, HOST, END, tcp

ROOT = Path(__file__).resolve().parents[1]
BASES = (0x10000000, 0x32000000)
NEVER = 0xffffffff
RX, TX = 5, 6  # handles, NOT USB interface numbers
MAX_MOVES, MAX_POLLS = 384, 192
HEADER_WORDS = 18
POLLS_OFFSET = HEADER_WORDS * 4 + MAX_MOVES * 24
SIZE = POLLS_OFFSET + MAX_POLLS * 8


def validate_image(image):
    """Reject stale fixture/source mixes; never load the image as a host DLL."""
    import build_net645
    image = Path(image)
    manifest = json.loads((image.parent / "sources.json").read_text(encoding="ascii"))
    files = {"build_net645.py": ROOT / "build_net645.py", "fixture.c": ROOT / "net645/fixture.c",
             "gate645.h": ROOT / "net645/gate645.h", "port.c": ROOT / "net633/port.c",
             "lwipopts.h": ROOT / "net632/lwipopts.h", "NET645SIM.DLL": image}
    expected = {k: sha256(f.read_bytes()).hexdigest() for k, f in files.items()}
    expected.update({k: sha256(v.encode("utf-8")).hexdigest()
                     for k, v in build_net645.fragments().items()})
    if expected != manifest:
        raise ValueError("Stale 6.45 fixture: rebuild from the current sources")
    with pefile.PE(str(image)) as pe:
        imports = [(d.dll.lower(), {v.name for v in d.imports}) for d in pe.DIRECTORY_ENTRY_IMPORT]
        exports = {s.name for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        if (imports != [(b"coredll.dll", {b"memcmp", b"memcpy", b"memset"})]
                or exports != {b"boot", b"stats633", b"run645"}):
            raise ValueError("Not the memory-only 6.45 ARM fixture")
    return expected["NET645SIM.DLL"]


@dataclass(frozen=True)
class Plan:
    gate: int = 0           # 0 immediate / 1 outstanding IN / 2 fixed 500 ms
    short: int = 0          # alternate 15 ms vs ordinary 1200 ms phase-5 wait
    tick: int = 6           # cost of Sleep(5), assumed, not a measured platform tick
    retire: int = 6         # simulated abort cost on both handles
    origin: int = 0xffffff00
    first_work: int = 1
    marker_cost: int = 6
    out_after: int = NEVER  # ready relative to first marker; NEVER = silent
    in_after: int = NEVER   # one synthetic offer relative to first marker
    lifetime: int = 0       # 0 means buffered until read; nonzero is a stress model
    from_end: int = 0       # measure 250 ms between return and next poll
    out_cost: int = 0       # additional device-side latency after the OUT gate opens
    warm_limit: int = 25    # proposed OUT limit in the simulator only
    service: int = 0        # also pump during empty control wait

    def encode(self):
        return pack("<14I", self.gate, self.short, self.tick, self.retire, self.origin,
                    self.first_work, self.marker_cost, self.out_after, self.in_after,
                    self.lifetime, self.from_end, self.out_cost, self.warm_limit, self.service)


@dataclass(frozen=True)
class Move:
    pipe: int
    submit: int
    ready: int              # NEVER if not completed
    decision: int           # completion observed or cancellation requested
    release: int
    reason: int             # 0 complete, 1 runtime expiry, 2 end of observation

    @property
    def armed_until(self):
        # A completed request waiting for the host to poll it is NOT armed.
        return min(self.ready, self.decision)


class _VM(Model):
    def call(self, name, *args):
        if name == "boot" and args[0] == 5:
            # Model's default transport is IF5. This build must reject it.
            assert super().call("boot", *args) == 4
            return super().call("boot", 4, args[1])
        return super().call(name, *args)

    def run(self, plan):
        args, packet, dst = HOST + 1024, HOST + 2048, HOST + 4096
        u = self.u
        # A single deterministic synthetic local frame, never a device capture.
        offer = tcp(100, 0, 2)
        u.mem_write(args, plan.encode())
        u.mem_write(packet, offer)
        for reg, val in zip(REG, [args, packet, len(offer), dst]):
            u.reg_write(reg, val)
        u.reg_write(UC_ARM_REG_SP, 0x83f000)
        u.reg_write(UC_ARM_REG_LR, END)
        u.emu_start(self.exports["run645"], END, count=30000000)
        if u.reg_read(UC_ARM_REG_PC) != END or u.reg_read(UC_ARM_REG_R0):
            raise ValueError(f"ARM trial rejected or did not finish: {u.reg_read(UC_ARM_REG_R0)}")
        raw = u.mem_read(dst, SIZE)
        assert self.stat(7) == 2 and not any(self.stat(i) for i in (4, 5, 6, 13, 68, 69))
        return raw, {n: self.stat(i) for n, i in (
            ("inSubmits", 82), ("rxBlocks", 9), ("ipv6", 23), ("syn", 17),
            ("outSubmits", 66), ("outFull", 67), ("outCancel", 70))}


def _first(rows, key, default=None):
    return getattr(rows[0], key) if rows else default


def simulate(image, base, plan):
    if not __debug__:
        raise RuntimeError("Run without -O: fixture assertions must remain enabled")
    machine = _VM(base, image=image, prime=False)
    raw, stats = machine.run(plan)
    (magic, size, err, stop, elapsed, pumps, max_gap, count, waits, n_starts,
     s0, s1, s2, s3, armed, n_moves, seen, serviced) = unpack_from("<18I", raw)
    assert (magic, size, err) == (645, SIZE, 0)
    assert 1 <= n_starts <= 4 and 1 <= n_moves <= MAX_MOVES and 1 <= count <= MAX_POLLS
    starts = [s0, s1, s2, s3][:n_starts]
    assert 45000 <= stop <= elapsed and starts == sorted(set(starts)) and starts[-1] < stop
    moves = [Move(*unpack_from("<6I", raw, 4 * HEADER_WORDS + 24 * i)) for i in range(n_moves)]
    polls = [unpack_from("<2I", raw, POLLS_OFFSET + 8 * i) for i in range(count)]
    for i, m in enumerate(moves):
        assert m.pipe in (RX, TX) and m.reason in (0, 1, 2)
        assert 0 <= m.submit <= m.armed_until <= m.decision <= m.release <= elapsed
        assert m.submit < stop and (not i or m.submit >= moves[i-1].release)
        assert (m.ready == NEVER) == bool(m.reason)
        assert m.release-m.decision == (plan.retire if m.reason else 0)
        if m.reason == 2:
            assert i == n_moves-1 and m.decision == stop
        if m.reason == 1:
            warm = any(not prev.reason for prev in moves[:i])
            limit = (300 if warm else plan.warm_limit) if m.pipe == TX else 200
            assert m.decision-m.submit >= limit
    assert all(0 <= t <= end <= stop and (not i or polls[i-1][1] <= t)
               for i, (t, end) in enumerate(polls))
    rx = [m for m in moves if m.pipe == RX]
    tx = [m for m in moves if m.pipe == TX]
    complete = [m for m in tx if not m.reason]
    delivered = [m for m in rx if not m.reason]
    assert len(rx) == stats["inSubmits"] and len(tx) == stats["outSubmits"]
    assert len(complete) == stats["outFull"] and len(tx)-len(complete) == stats["outCancel"]
    # On stop a completed read can be released without feeding its payload.
    assert stats["syn"] == stats["ipv6"] == stats["rxBlocks"] <= len(delivered) <= 1
    assert bool(stats["syn"]) == (seen != NEVER)
    assert bool(armed) == any(m.submit <= s0 < m.decision for m in rx)
    in_ms = sum(m.armed_until - m.submit for m in rx)
    out_ms = sum(m.armed_until - m.submit for m in tx)
    assert in_ms + out_ms <= elapsed
    holes = [(b-a, a, b) for a, b in zip(
        [0]+[m.armed_until for m in rx], [m.submit for m in rx]+[elapsed])]
    assert sum(gap for gap, _, _ in holes)+in_ms == elapsed
    # A fixed, marker-relative slice; do not count retained completed reads.
    early_ms = sum(max(0, min(m.armed_until, s0+10000)-max(m.submit, s0+2000))
                   for m in rx)
    assert s0+10000 <= stop and 0 <= early_ms <= 8000
    longest, hole_from, hole_until = max(holes)
    control_ms = sum(end-beg for beg, end in polls)
    assert control_ms <= stop and waits >= sum(end > start for start, end in polls)
    assert 0 <= serviced < pumps and (plan.service or not serviced)
    stats.update(
        windowMs=elapsed, stopAtMs=stop, pumpCalls=pumps, outerCalls=pumps-serviced,
        maxGapMs=max_gap,
        pollCount=count, controlTransfers=waits, controlWaitMs=control_ms,
        maxPollMs=max(end-beg for beg, end in polls),
        starts=n_starts, startMs=s0, lastStartMs=starts[-1], armedAtStart=bool(armed),
        firstInMs=_first(rx, "submit"), firstInMinusStartMs=(rx[0].submit-s0 if rx else None),
        inArmedMs=in_ms, inCoveragePct=round(100*in_ms/elapsed, 3),
        inArmed2to10Ms=early_ms, inCoverage2to10Pct=round(100*early_ms/8000, 3),
        longestNoInMs=longest, noInFromMs=hole_from, noInUntilMs=hole_until,
        outWaitingMs=out_ms,
        inTimeout=sum(m.reason == 1 for m in rx), inStop=sum(m.reason == 2 for m in rx),
        outTimeout=sum(m.reason == 1 for m in tx), outStop=sum(m.reason == 2 for m in tx),
        maxOutWaitMs=max((m.decision-m.submit for m in tx), default=None),
        firstOutReadyMs=_first(complete, "ready"),
        firstOutObservedMs=_first(complete, "decision"),
        firstInReadyMs=_first(delivered, "ready"),
        synObservedMs=None if seen == NEVER else seen,
        synLagMs=None if seen == NEVER else seen-s0-plan.in_after,
    )
    return stats, moves, polls, starts
