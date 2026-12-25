"""离线核对已归档 JSON 与 CSV，按分组和项目汇总。不下载或运行外部项目。"""

import csv
import json
from collections import Counter
from pathlib import Path

from .real import PROJECTS
from .run import BANDIT_TESTS

ROOT = Path(__file__).parent / "results"
ORDINARY = {"flaskbb/flaskbb", "getredash/redash"}


def verify(root: Path = ROOT) -> dict:
    kinds = {test: kind for kind, tests in BANDIT_TESTS.items() for test in tests}
    expected = Counter()
    counts = {}
    for group, projects in PROJECTS.items():
        for repo in projects:
            name = repo.split("/")[-1]
            web = json.loads((root / "webtaint" / f"{name}.json").read_text(encoding="utf-8"))
            bandit = json.loads((root / "bandit" / f"{name}.json").read_text(encoding="utf-8"))
            stats = web["stats"]
            if stats["skipped"] or stats["skipped_functions"] or bandit["errors"]:
                raise ValueError(f"{repo} 存在未处理的跳过项或错误")
            counts[repo] = {"WebTaint": Counter(), "Bandit": Counter()}
            for item in web["findings"]:
                file = Path(item["file"]).relative_to(name).as_posix()
                key = group, repo, "WebTaint", file, item["line"], item["kind"], ""
                expected[key] += 1
            for item in bandit["results"]:
                test = item["test_id"]
                if test in kinds:
                    file = Path(item["filename"]).relative_to(name).as_posix()
                    key = group, repo, "Bandit", file, item["line_number"], kinds[test], test
                    expected[key] += 1

    actual = Counter()
    with (root / "judgements.csv").open(encoding="utf-8-sig", newline="") as stream:
        for i, row in enumerate(csv.DictReader(stream), 2):
            repo, tool, verdict = row["项目"], row["工具"], row["判定"]
            if verdict not in {"正确", "误报", "未判定"} or not row["理由"].strip():
                raise ValueError(f"判定表第 {i} 行缺少有效判定或理由")
            if tool == "Bandit" and repo in ORDINARY and verdict != "未判定":
                raise ValueError(f"判定表第 {i} 行与归档的未判定范围不符")
            key = (row["分组"], repo, tool, row["文件"], int(row["行号"]),
                   row["类别"], row["Bandit检查项"])
            actual[key] += 1
            counts[repo][tool][verdict] += 1
    if actual != expected:
        raise ValueError(f"判定表缺少 {(expected - actual).total()} 条，"
                         f"多出 {(actual - expected).total()} 条")
    return counts


if __name__ == "__main__":
    counts = verify()
    for group, repos in PROJECTS.items():
        for tool in ("WebTaint", "Bandit"):
            total = sum((counts[repo][tool] for repo in repos), Counter())
            print(f"{group} {tool} 共 {total.total()} 条，{dict(total)}")
