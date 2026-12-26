"""Read-only 6.89 full-CarPlay report checker.

Accepts the 6.89 header (same telemetry schema as 6.88, with 16x128 KB video ring,
TCP_WND=24576, tighter BP, 128-slot audio ring, 12x1024 waveOut, and Scheme B BT mode).
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report688
else:
    import report688

PREFIX = "CEProbe 6.89 / "
HEADER = PREFIX + "05AC:12A8 / zero-drop-ring + smooth-audio + bt-mode / SD"
VERDICT = "SD689_FULL_CARPLAY"
BAD_CODE = "SD689_INCONSISTENT"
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
