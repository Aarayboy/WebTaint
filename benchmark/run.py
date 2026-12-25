"""在基准用例上比较 WebTaint 的几种配置和 Bandit。

用法：python benchmark/run.py [--no-bandit]

每个用例是一个独立文件，危险行用 ``# BUG: 类别`` 标注。
WebTaint 按 (行号, 类别) 判定：漏报任何一处标注，或多报任何一处，都算错。
Bandit 报告的是 SQL 拼接所在的行而不是执行所在的行，所以放宽为按文件判定：
只要在文件里报告了该类别的问题，就算报警。
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from webtaint.analysis import Options  # noqa: E402
from webtaint.cli import analyze  # noqa: E402

CASES = ROOT / "cases"

# Bandit 中与各类别对应的检查项。路径穿越没有对应的检查项。
# 不计入 B404（导入 subprocess）、B603、B607：它们提示的不是命令拼接问题。
BANDIT_TESTS = {
    "sqli": {"B608", "B610", "B611"},
    "cmdi": {"B602", "B604", "B605", "B609"},
    "code": {"B102", "B307"},
    "xss": {"B308", "B703", "B704"},
    "deser": {"B301", "B302", "B506"},
    "path": set(),
}


def expected(file: Path) -> set[tuple[int, str]]:
    lines = file.read_text(encoding="utf-8").splitlines()
    marks = ((i, re.search(r"# BUG: (\w+)", line)) for i, line in enumerate(lines, 1))
    return {(i, m.group(1)) for i, m in marks if m}


def run_webtaint(options: Options) -> dict[str, bool]:
    """用例名 -> 是否报警。报警位置或类别不对时直接判为错误结果。"""
    alarms = {}
    for file in sorted(CASES.glob("*.py")):
        findings, _ = analyze([str(file)], options=options)
        found = {(f.line, f.kind) for f in findings}
        want = expected(file)
        alarms[file.stem] = found == want if want else bool(found)
    return alarms


def run_bandit() -> dict[str, bool]:
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-q", "-r", str(CASES), "-f", "json"],
        capture_output=True, text=True,
    )
    alarms = {file.stem: False for file in sorted(CASES.glob("*.py"))}
    relevant = set().union(*BANDIT_TESTS.values())
    for issue in json.loads(proc.stdout)["results"]:
        name = Path(issue["filename"]).stem
        want = {kind for _, kind in expected(CASES / f"{name}.py")}
        tests = set().union(*(BANDIT_TESTS[k] for k in want)) if want else relevant
        if issue["test_id"] in tests:
            alarms[name] = True
    return alarms


def score(alarms: dict[str, bool]) -> tuple[int, int, int, int]:
    tp = sum(a for n, a in alarms.items() if n.endswith("_bad"))
    fp = sum(a for n, a in alarms.items() if n.endswith("_ok"))
    bad = sum(n.endswith("_bad") for n in alarms)
    return tp, fp, bad - tp, len(alarms) - bad - fp


def main() -> None:
    tools = {
        "WebTaint": run_webtaint(Options()),
        "WebTaint，关闭函数摘要": run_webtaint(Options(summaries=False)),
        "WebTaint，关闭条件细化": run_webtaint(Options(guards=False)),
    }
    if "--no-bandit" not in sys.argv:
        tools["Bandit"] = run_bandit()

    total = len(next(iter(tools.values())))
    bad = sum(n.endswith("_bad") for n in next(iter(tools.values())))
    print(f"共 {total} 个用例：{bad} 个有漏洞，{total - bad} 个安全\n")
    print("| 工具 | 正确报警 | 误报 | 漏报 | 精确率 | 召回率 |")
    print("|---|---|---|---|---|---|")
    for name, alarms in tools.items():
        tp, fp, fn, _ = score(alarms)
        precision = tp / (tp + fp) if tp + fp else 0
        print(f"| {name} | {tp} | {fp} | {fn} | {precision:.0%} | {tp / (tp + fn):.0%} |")
    for name, alarms in tools.items():
        missed = [n for n, a in alarms.items() if n.endswith("_bad") and not a]
        wrong = [n for n, a in alarms.items() if n.endswith("_ok") and a]
        print(f"\n{name}")
        print("  漏报：" + ("、".join(missed) or "无"))
        print("  误报：" + ("、".join(wrong) or "无"))


if __name__ == "__main__":
    main()
