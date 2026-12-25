"""命令行入口。退出码：0 没有发现问题，1 发现问题，2 参数或规则有误。"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__
from .analysis import Engine, Options
from .project import Project
from .report import Finding, Reporter, to_json, to_text
from .rules import RuleError, Rules


def analyze(
    paths: list[str],
    rules: Rules | None = None,
    options: Options = Options(),
    exclude: tuple[str, ...] = (),
) -> tuple[list[Finding], dict]:
    """分析若干文件或目录，返回 (漏洞列表, 统计信息)。"""
    start = time.perf_counter()
    project = Project.from_paths(paths, exclude)
    engine = Engine(project, rules or Rules.load(), options)
    engine.run()
    findings = Reporter(engine).findings()
    completed = [f for q, f in project.functions.items() if q not in engine.skipped]
    skipped_functions = [
        (project.functions[q].module.file, project.functions[q].display, reason)
        for q, reason in engine.skipped.items()
    ]
    stats = {
        "files": len({f.module for f in completed}),
        "functions": sum(f.node is not None for f in completed),
        "skipped_functions": skipped_functions,
        "seconds": round(time.perf_counter() - start, 3),
        "skipped": project.skipped,
    }
    return findings, stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="webtaint", description="Python Web 应用的静态污点分析工具"
    )
    parser.add_argument("paths", nargs="+", help="要分析的文件或目录")
    parser.add_argument("--rules", action="append", default=[], metavar="FILE",
                        help="追加自定义规则（TOML），可多次使用")
    parser.add_argument("--format", choices=["text", "json"], default="text", help="输出格式")
    parser.add_argument("--exclude", action="append", default=[], metavar="NAME",
                        help="跳过指定名字的目录或文件，可多次使用")
    parser.add_argument("--no-summary", action="store_true", help="关闭过程间分析（用于对比实验）")
    parser.add_argument("--no-guard", action="store_true", help="关闭条件细化（用于对比实验）")
    parser.add_argument("--version", action="version", version=f"webtaint {__version__}")
    args = parser.parse_args(argv)

    for path in args.paths:
        if not Path(path).exists():
            print(f"错误：找不到 {path}", file=sys.stderr)
            return 2
    try:
        rules = Rules.load(*args.rules)
    except RuleError as e:
        print(f"错误：{e}", file=sys.stderr)
        return 2
    options = Options(summaries=not args.no_summary, guards=not args.no_guard)
    findings, stats = analyze(args.paths, rules, options, tuple(args.exclude))
    print((to_json if args.format == "json" else to_text)(findings, stats))
    if not stats["files"]:
        if stats["skipped"] or stats["skipped_functions"]:
            reason = "所有输入均无法解析或分析"
        else:
            reason = "目录为空、没有 Python 文件或文件已被排除"
        print(f"错误：没有成功分析任何文件（{reason}）", file=sys.stderr)
        return 2
    return 1 if findings else 0
