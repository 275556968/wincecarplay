"""Read-only 6.96 full-CarPlay report checker.

Accepts the 6.96 header (same core telemetry schema as 6.93-6.95, adding ARMv6
user-mode SIMD decode, HKLM\\init boot autostart via \\iNAND\\CEBOOT696.EXE,
Bluetooth Audio Profile B default, resistive finger-pad touch stabilization with
per-resolution HID scaling, and CVR double-buffered rendering).
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report693
else:
    import report693

PREFIX = "CEProbe 6.96 / "
HEADER = PREFIX + "05AC:12A8 / armv6-simd + boot-autostart + bt-default + pad-touch + cvr-2buf / SD"
VERDICT = "SD696_FULL_CARPLAY"
BAD_CODE = "SD696_INCONSISTENT"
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

    import re
    extra = [l for l in lines if l.startswith(('lwA696Boot=', 'lwI696Pad='))]
    if extra and (len(extra)!=2 or not re.fullmatch(r'lwA696Boot=[0-1](?:,[0-1]){3},[0-9]+',extra[0]) or
                  not re.fullmatch(r'lwI696Pad=[0-9]+,[0-9]+,[0-9]+',extra[1])):
        return BAD_CODE
    norm_lines = [report693.HEADER, *(l for l in lines[1:] if l not in extra)]
    res = report693.summary(norm_lines, lab_fields, details=details)
    head = res.split("\n", 1)[0]
    if head == report693.VERDICT:
        return VERDICT + (res[len(report693.VERDICT):] if details else "")
    if head == report693.BAD_CODE:
        return BAD_CODE + res[len(report693.BAD_CODE):]
    return res
