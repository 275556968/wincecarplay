"""Offline serial decode split sensitivity, Python 3. No device dependencies.

Source: docs/FRAME_RATE_IDEAS_20261222.md section 0, 6.89 lwI681Cost.
For each render, preserve DecN/RenN and charge all timed decode attempts.
D = DecSum/RenN, R = RenSum/RenN, gap = window/RenN - D - R (ms).
T = gap + R + D*(1-f + f*h) + overhead*DecN/RenN.
f is a fraction of original decode TIME transferred, not a frame fraction.
h is hardware time / replaced software time. Overhead is incremental ms
per timed decode when the split is active, including copies and sync.
The gap is an accounting residual, not measured idle or CPU time. Holding
it constant per render assumes unchanged scheduling, mix and drop ratio.
Linear costs, no overlap. No evidence of offload feasibility or actual h.
1000/T is uncapped budget capacity, not delivered FPS or latency.

Run python hw2_budget.py or python hw2_budget.py --self-test.
"""
import argparse
import math
from typing import NamedTuple


class Sample(NamedTuple):
    name: str
    dec_n: int
    dec_ms: int
    ren_n: int
    ren_ms: int
    window_ms: int

    def period(self, fraction, overhead, ratio):
        if not (0 <= fraction <= 1 and math.isfinite(overhead) and
                overhead >= 0 and math.isfinite(ratio) and ratio >= 0):
            raise ValueError('invalid split parameters')
        saved = self.dec_ms * fraction * (1 - ratio)
        extra = self.dec_n * overhead if fraction else 0
        return (self.window_ms - saved + extra) / self.ren_n

    def required(self, fps, overhead, ratio):
        """Minimum continuous fraction, or None if even full transfer fails."""
        deficit = self.window_ms - 1000 * self.ren_n / fps
        if deficit <= 0:
            return 0.0
        gain = self.dec_ms * (1 - ratio)
        need = deficit + overhead * self.dec_n
        return need / gain if gain >= need else None


SAMPLES = (Sample('QH89 800x480', 557, 59787, 482, 8311, 70690),
           Sample('QH90 480x288', 3027, 145375, 2872, 17700, 189150))


def self_test():
    for s, baseline in zip(SAMPLES, (6.82, 15.18)):
        assert round(1000 / s.period(0, 10, 0), 2) == baseline
        gap = s.window_ms - s.dec_ms - s.ren_ms
        assert math.isclose(s.period(1, 0, 0), (gap + s.ren_ms) / s.ren_n)
        assert s.period(.5, 0, 1) == s.period(0, 0, 0)
        assert s.period(.75, 5, .25) < s.period(.5, 5, .25)
        assert math.isclose(s.period(.5, 5, .25) - s.period(.5, 0, .25),
                            5 * s.dec_n / s.ren_n)
        assert s.required(30, 0, 1) is None
        assert s.required(5, 10, 1) == 0
        f = s.required(30, 5, 0)
        assert f is not None and math.isclose(s.period(f, 5, 0), 1000 / 30)
    print('PASS baseline, full transfer, scaling, overhead and target inversion')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--fractions', type=float, nargs='+', default=[0, .25, .5, .75, 1])
    p.add_argument('--overheads', type=float, nargs='+', default=[0, 2, 5, 10])
    p.add_argument('--ratios', type=float, nargs='+', default=[0, .25, .5])
    p.add_argument('--target', type=float, default=30)
    p.add_argument('--self-test', action='store_true')
    a = p.parse_args()
    if a.self_test:
        if not __debug__:
            p.error('self-test requires assertions enabled')
        return self_test()
    if not (math.isfinite(a.target) and a.target > 0 and
            all(0 <= x <= 1 for x in a.fractions) and
            all(math.isfinite(x) and x >= 0 for x in a.overheads + a.ratios)):
        p.error('use finite fractions in [0,1], nonnegative overheads and ratios, positive target')
    for s in SAMPLES:
        gap = s.window_ms - s.dec_ms - s.ren_ms
        print(f'\n{s.name} ms/render D={s.dec_ms/s.ren_n:.3f} R={s.ren_ms/s.ren_n:.3f} '
              f'gap={gap/s.ren_n:.3f} baseline={1000*s.ren_n/s.window_ms:.3f} FPS')
        print('h  ms/decode', *(f'FPS@{f:g}' for f in a.fractions), f'min_f@{a.target:g}FPS', sep='\t')
        for h in a.ratios:
            for o in a.overheads:
                need = s.required(a.target, o, h)
                rates = [1000 / s.period(f, o, h) for f in a.fractions]
                print(f'{h:g}  {o:8g}', *(f'{v:.2f}' for v in rates),
                      'infeasible' if need is None else f'{need:.3%}', sep='\t')


if __name__ == '__main__':
    main()
