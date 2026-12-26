"""Read-only 6.94 full-CarPlay report checker.

Accepts the 6.94 header (same telemetry schema as 6.93, fixing the 0x8001
PostMessageW touch starvation, fixing ui683_sync_cfg() videoResMode<=3 so
400x240 takes effect, moving SW polling to a 5 ms low-priority WM_TIMER,
and exempting local UI buttons and menu gestures from stale cutTick drops).
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report693
else:
    import report693

PREFIX = "CEProbe 6.94 / "
HEADER = PREFIX + "05AC:12A8 / touch-unstarve + res400-sync + timer5ms + aud-pool / SD"
VERDICT = "SD694_FULL_CARPLAY"
BAD_CODE = "SD694_INCONSISTENT"
FOOTER = report693.FOOTER


def summary(lines, lab_fields, *, details=False):
    if not lines:
        return "WRONG_VERSION"
    if lines[0] != HEADER:
        return "MIXED_REPORT" if lines[0].startswith(PREFIX) else "WRONG_VERSION"
    if any(line.lstrip().startswith("CEProbe ") for line in lines[1:]) or any(
            token.partition("=")[0] in lab_fields for line in lines for token in line.split() if "=" in token):
        return "MIXED_REPORT"
    if lines[-1] != "[END]" or sum(line.strip() == "[END]" for line in lines) != 1:
        return "INCOMPLETE"
    if len(lines) < 3 or lines[-2] != FOOTER:
        return BAD_CODE + ("\nreason=footer-mismatch" if details else "")

    norm_lines = [report693.HEADER, *lines[1:]]
    res = report693.summary(norm_lines, lab_fields, details=details)
    head = res.split("\n", 1)[0]
    if head == report693.VERDICT:
        return VERDICT + (res[len(report693.VERDICT):] if details else "")
    if head == report693.BAD_CODE:
        return BAD_CODE + res[len(report693.BAD_CODE):]
    return res
