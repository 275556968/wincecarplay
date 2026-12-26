"""6.45: compare a quiet 6.44 report with an isolated ARM USB scheduler."""
import argparse
import csv
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from build_net645 import build_fixture
from driver.iphone.pair_check import read_report
from net645.model import BASES, NEVER, ROOT, RX, Plan, simulate, validate_image
from timing640 import number
from timing644 import analyze644

DEFAULT_REPORT = ROOT / "reports/A4L/QM22.TXT"

# Only timing and counts cross the report boundary.
def measured(text):
    if number(text, "postSeqCount") > 16 or number(text, "lwTPollStored") > 4:
        raise ValueError("Report counters exceed their storage")
    r = analyze644(text)
    e, start, ctl = r["eventsMs"], r["start"], r["afterStartControl"]
    if (not r["sd"] or r["verdict"] != "HOST637_NO_SYN" or r["readyMask"] != 15
            or r["descriptorMatch"] is not True or (r["configValue"], r["uif"]) != (6, 3)
            or number(text, "lwStage") != 5 or number(text, "cleanupCode") != 0):
        raise ValueError("Need a clean completed 6.44 SD, config 6, IF 3/4 observation")
    if (ctl["poll"] == 0 or ctl["timeouts"] != ctl["poll"] or ctl["stored"] or ctl["omitted"]
            or not r["inSubmits"] or not r["lwSubmitted"] or r["lwCancelled"] != r["lwSubmitted"]
            or any(number(text, k) for k in (
                "lwFull", "lwShortWrite", "lwWriteError", "lwRxBlocks", "lwFrIPv6",
                "lwSyn7000", "lwErr", "lwFeedErr", "lwErrors", "lwAccepted", "lwBytes"))
            or r["eventFlags"] & 0x1ffc0):
        raise ValueError("Non-quiet or inconsistent report; not a silent-peer baseline")
    if r["eventFlags"] & 63 != 63:
        raise ValueError("Missing boot, ready, pump, start, return or IN timestamp")
    ready = e["readyCheck"]
    first, done, read = e["startRequest"], e["startReturn"], e["firstReadSubmit"]
    last = start["lastRetryMs"] if start["retries"] else first
    if (not e["boot"] <= ready <= e["firstPump"] <= first <= done <= read
            or not first <= last or done-first != r["startMs"] or not 45000 <= r["lwMs"]
            or max(last, read) - e["firstPump"] >= r["lwMs"]
            or r["pumpCalls"] < max(r["inSubmits"] + r["lwSubmitted"], ctl["poll"])
            or not 0 < r["maxPumpGapMs"] <= r["lwMs"]):
        raise ValueError("Invalid 6.44 clock order or observation counts")
    return dict(windowMs=r["lwMs"], pumpCalls=r["pumpCalls"], maxGapMs=r["maxPumpGapMs"],
                pollCount=ctl["poll"], starts=start["sends"], startMs=first-ready,
                lastStartMs=last-ready, firstInMs=read-ready, firstInMinusStartMs=read-first,
                inSubmits=r["inSubmits"], rxBlocks=r["lwRxBlocks"], outSubmits=r["lwSubmitted"],
                outFull=r["lwFull"], outCancel=r["lwCancelled"], syn=r["lwSyn7000"])


PROFILES = {
    "baseline": Plan(),
    "arm-only": Plan(gate=1),
    "delay-500": Plan(gate=2),
    "timer-end": Plan(from_end=1),
    "short": Plan(short=1),
    "arm-short": Plan(short=1, gate=1),
    "service": Plan(service=1),
    "arm-service": Plan(service=1, gate=1),
    "arm-service-50": Plan(service=1, gate=1, warm_limit=50),
}
# Offer offsets are stress inputs, not car measurements of TCP arrival.
INPUTS = {
    "quiet": {},
    "early-10": dict(in_after=0, lifetime=10, out_after=0),
    "held-7483": dict(in_after=7483, out_after=7483),
    "held-8259": dict(in_after=8259, out_after=8259),
    "pulse-7483": dict(in_after=7483, out_after=7483, lifetime=40),
    "in-only": dict(in_after=7483),
    "slow-out": dict(out_after=0, out_cost=40),
}
SWEEP = ("baseline", "arm-only", "arm-short", "arm-service", "arm-service-50")


def cases():
    for name, profile in PROFILES.items():
        for stimulus, changes in INPUTS.items():
            yield name, stimulus, replace(profile, **changes)
    for name in SWEEP:
        for tick in (5, 6, 8, 10):
            for retire in (0, 6, 12):
                if (tick, retire) == (6, 6):  # already covered by "quiet"
                    continue
                yield name, f"clock-{tick}-{retire}", replace(PROFILES[name], tick=tick, retire=retire)


def verify_bases(image, plan):
    a, b = [simulate(image, base, plan) for base in BASES]
    if a != b:  # includes every submission, release, poll interval and marker
        raise AssertionError("Trace differs between ARM load bases")
    return a


def trials(image, folder):
    rows = []
    with ((folder / "moves.csv").open("x", newline="", encoding="ascii") as mf,
          (folder / "polls.csv").open("x", newline="", encoding="ascii") as pf):
        mw, pw = csv.writer(mf), csv.writer(pf)
        mw.writerow(("profile", "input", "direction", "submitMs", "readyMs",
                     "decisionMs", "releaseMs", "reason"))
        pw.writerow(("profile", "input", "beginMs", "endMs"))
        for profile, stimulus, plan in cases():
            s, moves, polls, marks = verify_bases(image, plan)
            for m in moves:
                mw.writerow((profile, stimulus, "IN" if m.pipe == RX else "OUT", m.submit,
                             None if m.ready == NEVER else m.ready, m.decision,
                             m.release, ("done", "expiry", "stop")[m.reason]))
            pw.writerows((profile, stimulus, a, b) for a, b in polls)
            if plan.in_after == NEVER and (s["syn"] or s["rxBlocks"]):
                raise AssertionError("Unexpected read without a synthetic offer")
            if plan.out_after == NEVER and s["outFull"]:
                raise AssertionError("Unexpected complete write without an OUT grant")
            rows.append(dict(profile=profile, input=stimulus, plan=asdict(plan),
                             markersMs=marks, **s))
    return rows


def ranges(rows):
    result = {}
    for name in SWEEP:
        quiet = [r for r in rows if r["profile"] == name and
                 (r["input"] == "quiet" or r["input"].startswith("clock-"))]
        if len(quiet) != 12:
            raise AssertionError("Clock sweep incomplete")
        result[name] = {k: [min(r[k] for r in quiet), max(r[k] for r in quiet)] for k in (
            "longestNoInMs", "maxGapMs", "inCoveragePct", "inArmed2to10Ms", "controlTransfers")}
    return result


def describe(data):
    rows = data["simulated"]
    lookup = {(r["profile"], r["input"]): r for r in rows}
    base = lookup["baseline", "quiet"]
    out = [
        "# 6.45 · USB 调度与启动时序（离线）", "",
        f"{len(rows)} 组 × 2 个 ARM 基址。两次逐笔轨迹一致，只保留一份。"
        "除下表的实车列外，均为虚拟时钟结果，不是对手机的抓包。", "",
        "## 实车与静默对照", "",
        "配置 6，控制 3 / 数据 4。计时原点为本地就绪；首读相对启动延迟单列。"
        "模拟从静默条件出发，零输入与零写入完成是设定，不用于证明原因。", "",
        "|指标|6.44 实车|6.45 模拟 6.44|差值（模拟−实车）|", "|---|---:|---:|---:|"]
    for k, value in data["measured"].items():
        out.append(f"|{k}|{value}|{base[k]}|{base[k]-value:+}|")
    out += ["", "## 调度对照 · 无数据", "",
            "时间单位 ms。挂读只计 IN 请求仍可接收的时段；完成后等主机处理的时间不计入。"
            "2–10 秒列是首次启动后 8,000 ms 内的累计挂读。", "",
            "|策略|首次启动|启动时有 IN|控制读取数|最大循环间隔|IN 覆盖率|最长无 IN|2–10 秒挂读|",
            "|---|---:|---|---:|---:|---:|---:|---:|"]
    for name in PROFILES:
        r = lookup[name, "quiet"]
        out.append(f"|{name}|{r['startMs']}|{'是' if r['armedAtStart'] else '否'}|"
                   f"{r['controlTransfers']}|{r['maxGapMs']}|{r['inCoveragePct']}%|"
                   f"{r['longestNoInMs']}|{r['inArmed2to10Ms']}|")
    out += ["", f"基线最大空档为就绪后 [{base['noInFromMs']}, {base['noInUntilMs']}) ms。"
            f"控制轮询共耗时 {base['controlWaitMs']} ms，单次最长 {base['maxPollMs']} ms。"
            "service 在控制等待期间也处理数据，不能把轮询耗时直接当作数据停顿时长。", "",
            "arm = 先挂读；delay-500 = 只等时间；timer-end = 从控制轮询结束起算 250 ms；"
            "short = 模拟 15 ms 单次等待；service = 等待期间协作处理数据；"
            "后缀 50 = 初始 OUT 期限从 25 改为 50 ms。仅用于对照。", "",
            "## 合成输入 · 非实车", "",
            "前五列为提供合成帧到 ARM 处理该帧的延迟（ms），— 表示未处理。"
            "短脉冲会过期，保留帧则等待主机读取。末列单独模拟只写、每笔需 40 ms。", "",
            "|策略|启动时 10 ms 脉冲|+7483 保留|+8259 保留|+7483 脉冲 40 ms|+7483 仅入站保留|慢写完成/提交|",
            "|---|---:|---:|---:|---:|---:|---:|"]
    for name in PROFILES:
        cols = [lookup[name, key]["synLagMs"] for key in
                ("early-10", "held-7483", "held-8259", "pulse-7483", "in-only")]
        slow = lookup[name, "slow-out"]
        out.append("|" + "|".join([name] + ["—" if n is None else str(n) for n in cols] +
                                  [f"{slow['outFull']}/{slow['outSubmits']}"]) + "|")
    out += ["", "## 时钟敏感性 · 无数据", "",
            "Sleep(5) 实耗取 5/6/8/10 ms，取消成本取 0/6/12 ms，"
            "每种策略 12 组。下表给出最小至最大值，并非置信区间。", "",
            "|策略|最长无 IN (ms)|最大循环间隔 (ms)|IN 覆盖率 (%)|2–10 秒挂读 (ms)|控制读取数|",
            "|---|---:|---:|---:|---:|---:|"]
    for name, limits in data["clockRanges"].items():
        out.append("|" + name + "|" + "|".join(f"{lo}–{hi}" for lo, hi in limits.values()) + "|")
    out += ["", "## 证据边界", "",
            "启动仅为耗时标记，控制读只建模空闲；合成帧来自本地测试数据。"
            "偏移量用于压力测试，不代表本车数据到达时刻。"
            "取消不等于设备 NAK，未挂读也不等于丢包。未接设备，未修改实车程序。", "",
            "[逐笔请求](moves.csv) · [控制等待](polls.csv) · [完整数字结果](summary.json)", ""]
    return "\n".join(out)


def run(report=DEFAULT_REPORT, image=None, out=None):
    if not __debug__:
        raise RuntimeError("Run without -O")
    if out is not None:
        out = Path(out).resolve()
        if out.exists() or out.is_symlink():
            raise FileExistsError(f"Output must be a new folder: {out}")
        if not out.parent.is_dir():
            raise FileNotFoundError("Create the parent folder first")
    report = Path(report)
    original = sha256(report.read_bytes()).hexdigest()
    observation = measured(read_report(report))
    image = Path(image) if image is not None else build_fixture()
    digest = validate_image(image)
    if out is None:
        out = Path(tempfile.mkdtemp(prefix="timing645_", dir=ROOT / ".build")) / "results"
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".run645_") as tmp:
        temp = Path(tmp) / "results"
        temp.mkdir()
        rows = trials(image, temp)
        if (digest != validate_image(image) or
                original != sha256(report.read_bytes()).hexdigest()):
            raise ValueError("Input changed during the experiment")
        data = dict(version="6.45-offline", timeOrigin="ready", reportSha256=original,
                    imageSha256=digest, basesChecked=len(BASES), measured=observation,
                    simulated=rows, clockRanges=ranges(rows))
        (temp / "summary.json").write_bytes((json.dumps(data, indent=2) + "\n").encode("ascii"))
        (temp / "RESULTS.md").write_bytes(describe(data).encode("utf-8"))
        if json.loads((temp / "summary.json").read_bytes()) != data:
            raise ValueError("Result verification failed")
        temp.rename(out)
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--image", type=Path, help="Reuse a verified NET645SIM.DLL")
    parser.add_argument("--out", type=Path, help="New offline output folder; never overwrite")
    print(run(**vars(parser.parse_args())) / "RESULTS.md")
