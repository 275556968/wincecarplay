"""Compare NCM candidates in a CEProbe report. No USB or network access."""
import re
from pathlib import Path
import sys

def candidates(text):
    active = re.search(r"\bnextActive=(\d+)", text)
    if not active:
        raise ValueError("Missing active configuration")
    config = None
    rows = []
    for line in text.splitlines():
        fields = {k:int(v) for k,v in re.findall(r"(\w+)=(\d+)", line)}
        if "configuration" in fields:
            config = fields["configuration"]
        if config == int(active[1]) and "ctrlIF" in fields:
            rows.append(fields)
    if not rows:
        raise ValueError("No NCM records in active configuration")
    # Approximate Android enumeration by report order. Require the union
    # descriptor to agree before treating the first two choices as a pair.
    data = min(rows, key=lambda r: r["alt"] != 1)
    if rows[0]["union"] != data["dataIF"] or not data["association"]:
        raise ValueError("Ambiguous control/data association")
    return rows

if __name__ == "__main__":
    for name in sys.argv[1:] or ["reports/A4L/RT01.TXT"]:
        raw = Path(name).read_bytes()
        text = raw.decode("utf-16" if raw.startswith(b"\xff\xfe") else "utf-8-sig")
        rows = candidates(text)
        print(name, "candidate (assuming report order)", rows[0]["ctrlIF"], rows[0]["dataIF"])
        for row in rows:
            status = next((s for s in text.splitlines() if s.startswith(f"rxIF={row['dataIF']} ")), "no receive record")
            print("notify",hex(row["notify"]),status.split("usbError=")[0])
