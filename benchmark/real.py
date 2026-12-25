"""在真实开源项目的固定版本上运行 WebTaint。

用法：python benchmark/real.py

首次运行会把项目源码下载到 benchmark/projects/，只读取源码，不执行。
这些项目大多是故意留有漏洞的教学程序，请勿部署。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from webtaint.cli import analyze

PROJECTS = {
    "开发集": {
        "anxolerd/dvpwa": "4a8f4a43fafcc1b304f1b97d0f0a8dea755a7756",
        "we45/Vulnerable-Flask-App": "b6a4f97afd466e83e1f60781494252dec1c37039",
        "erev0s/VAmPI": "9d79f9dc3cdab2ed27028d52586bf2368cff3aa6",
        "adeyosemanputra/pygoat": "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
        "miguelgrinberg/microblog": "a975ef64864354867c88e0ed3a17ba7d17dca752",
        "pallets/flask": "49943b5a94413a530761350f04e896f76e8d620e",
    },
    "验证集": {
        "mpirnat/lets-be-bad-guys": "7cbf11014bfc6dc9e199dc0b8a64e4597bc2338f",
        "stephenbradshaw/breakableflask": "553e8b2f51c14f259f565d5df478339c366a9172",
        "red-and-black/DjangoGoat": "5e6aaa6d0497bf24abd179304e6ca51295a8091d",
        "nVisium/django.nV": "a48901f106da4888417339b7b44b8ed56b64c63f",
        "flaskbb/flaskbb": "e518ebc365615c0edc8c5f832ce57717ce9a3bfd",
        "getredash/redash": "4b6a2fad4c304960cc3a3c97d38184a86f6335fc",
    },
}


def fetch(repo: str, commit: str) -> Path:
    target = ROOT / "projects" / repo.split("/")[1]
    if not target.exists():
        print(f"下载 {repo} …", file=sys.stderr)
        url = f"https://github.com/{repo}.git"
        subprocess.run(["git", "init", "-q", str(target)], check=True)
        git = ["git", "-C", str(target)]
        subprocess.run([*git, "fetch", "-q", "--depth", "1", url, commit], check=True)
        subprocess.run([*git, "checkout", "-q", "FETCH_HEAD"], check=True)
    return target


def main() -> None:
    for group, repos in PROJECTS.items():
        print(f"\n## {group}\n")
        for repo, commit in repos.items():
            path = fetch(repo, commit)
            findings, stats = analyze([str(path)], exclude=("tests",))
            print(
                f"{repo}：{stats['files']} 个文件，{stats['functions']} 个函数，"
                f"{stats['seconds']:.2f} 秒，{len(findings)} 条报告"
            )
            for f in findings:
                print(f"  {f.title}  {Path(f.file).relative_to(path)}:{f.line}")


if __name__ == "__main__":
    main()
