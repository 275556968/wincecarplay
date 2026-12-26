"""Import CEProbe's first report into a small device profile."""
import re
import json
import sys
from pathlib import Path

def parse(path):
    report=path.read_text(encoding="utf-16")
    def nums(pattern):
        match=re.search("^"+pattern+"$", report, re.MULTILINE)
        if not match:
            raise ValueError(pattern)
        return [int(n) for n in match.groups()]
    def value(key):
        return nums(re.escape(key)+r": (\d+)")[0]
    return dict(os=nums(r"OS (\d+)\.(\d+) build (\d+)"), display=nums(r"Display (\d+) x (\d+)"),
        platform=value("Platform ID"),arch=value("CPU architecture"),cpu=value("Processor type"),
        level=nums(r"Level: (\d+) revision: (\d+)"),cores=value("Processor count"),page=value("Page bytes"),
        ram=value("Physical bytes"),free=value("Available physical bytes"),virtual=value("Available virtual bytes"),
        folder=re.search(r"^EXE: (.+\\)[^\\]+$",report,re.MULTILINE).group(1))

if __name__=="__main__":
    print(json.dumps(parse(Path(sys.argv[1])),ensure_ascii=False,indent=2))

def hardware(path):
    """Read the additional API results returned to SCAN on this device."""
    sections={}
    for line in path.read_text(encoding="utf-16").splitlines():
        if line.startswith("[") and line.endswith("]"):
            current=sections[line[1:-1]]=[]
        elif line and sections:
            current.append(line)
    if "END" not in sections:
        raise ValueError("Incomplete scan")
    def payload(key):
        lines=sections[key]
        if lines and lines[0].startswith("error "):
            return int(lines[0].split()[1])
        return lines
    waves={}
    for name in ["WaveIn","WaveOut"]:
        desc,chan,fmt=re.fullmatch(r"(.*) channels=(\d+) formats=(\d+)",sections[name][1]).groups()
        waves[name]=(desc,int(chan),int(fmt))
    caps=list(map(int,re.findall(r"\d+"," ".join(sections["Display caps"]))))
    active={}
    for line in sections["Drivers\\Active"]:
        k,*values=line.split("  ")
        active[k]=dict(x.split("=",1) for x in values)
    registry={k:payload(k) for k in sections if k.startswith(("Drivers\\","Software\\","System\\"))}
    registry["Drivers\\Active"]=list(active)
    return dict(params=parse(path),spi={k:v.split(": ",1)[1] for k,v in zip([257,258,262],sections["Platform"])},
                waves=waves,caps=dict(zip([12,14,88,90,38],caps)),registry=registry,active=active,
                files={k:payload(k) for k in sections if k.startswith("\\")})
