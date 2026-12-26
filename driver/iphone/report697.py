"""Read-only 6.97 full-CarPlay report checker.

Accepts the 6.97 header (same core telemetry schema as 6.93-6.95, adding ARMv6
user-mode SIMD decode, HKLM\\init boot autostart via \\iNAND\\CEBOOT697.EXE,
Bluetooth Audio Profile B default, resistive finger-pad touch stabilization with
per-resolution HID scaling, and CVR double-buffered rendering).
Zero raw payload, zero keys, zero device IDs, strict mixed-version isolation.
"""
if __package__:
    from . import report693
else:
    import report693

PREFIX = "CEProbe 6.97 / "
HEADER = PREFIX + "05AC:12A8 / boot-diag + short-drag + cvr-cost / SD"
VERDICT = "SD697_FULL_CARPLAY"
BAD_CODE = "SD697_INCONSISTENT"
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
    diag = [l for l in lines if l.startswith('lwDiag697=')]
    if len(diag)!=1 or not re.fullmatch(r'lwDiag697=[0-9]+(?:,[0-9]+){7}',diag[0]):
        return BAD_CODE
    lines = [l for l in lines if l not in diag]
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
