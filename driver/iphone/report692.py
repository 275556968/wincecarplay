"""Read-only 6.92 full-CarPlay report checker.

Accepts the 6.92 header (same telemetry schema as 6.88–6.91, with multi-iPhone
PAIR692.DAT auto-match/auto-pair, relaxed USB NCM caps bitmask 0x3B, default
16 KB USB bulk IN + compatible mode without blocking cvrWait + zero-idle frame
chaining, and Stage-2 ARMv5TE edge264 IDCT optimization).
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report688
else:
    import report688

PREFIX = "CEProbe 6.92 / "
HEADER = PREFIX + "05AC:12A8 / multi-phone + caps-fix + 16k-fast-sync + swar2 / SD"
VERDICT = "SD692_FULL_CARPLAY"
BAD_CODE = "SD692_INCONSISTENT"
FOOTER = report688.FOOTER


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

    norm_lines = [report688.HEADER, *lines[1:]]
    res = report688.summary(norm_lines, lab_fields, details=details)
    head = res.split("\n", 1)[0]
    if head == report688.VERDICT:
        return VERDICT + (res[len(report688.VERDICT):] if details else "")
    if head == report688.BAD_CODE:
        return BAD_CODE + res[len(report688.BAD_CODE):]
    return res
