"""把分析结果整理成漏洞报告，并还原传播路径。"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import asdict, dataclass

from .analysis import Engine, SinkSite, Via
from .cfg import CFG
from .domain import Fact, Source

IGNORE_MARK = "webtaint: ignore"
MAX_CALL_DEPTH = 8


@dataclass(frozen=True)
class Step:
    file: str
    line: int
    code: str


@dataclass
class Finding:
    kind: str
    title: str
    cwe: str
    advice: str
    file: str
    line: int
    sink: str
    source: Source
    trace: list[Step]
    other_sources: list[Source]


class Reporter:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.modules = {m.file: m for m in engine.project.modules.values()}

    def findings(self) -> list[Finding]:
        """同一危险操作、同一类别只报一次；有多个来源时展示路径最短的一个。"""
        groups: dict[SinkSite, dict[Source, list[Step]]] = {}
        for qual, result in self.engine.results.items():
            for (fact, site), (node, via) in result.hits.items():
                if not isinstance(fact.origin, Source) or self._ignored(site):
                    continue
                trace = self._trace(qual, node, fact, 0, via)
                if via is not None:
                    trace += self._inside_sink(via, site, 1)
                trace = _dedupe(trace)
                paths = groups.setdefault(site, {})
                old = paths.get(fact.origin)
                if old is None or len(trace) < len(old):
                    paths[fact.origin] = trace
        found = []
        for site in sorted(groups):
            paths = groups[site]
            best, *rest = sorted(paths, key=lambda s: (len(paths[s]), s))
            kind = self.engine.rules.kinds[site.kind]
            found.append(
                Finding(
                    site.kind, kind.title, kind.cwe, kind.advice,
                    site.file, site.line, site.desc, best, paths[best], rest,
                )
            )
        return found

    def _ignored(self, site: SinkSite) -> bool:
        module = self.modules[site.file]
        return 0 < site.line <= len(module.lines) and IGNORE_MARK in module.lines[site.line - 1]

    # ---- 传播路径 ----

    def _trace(
        self, qual: str, node: int, fact: Fact, depth: int, entering: Via | None = None
    ) -> list[Step]:
        """沿定义-使用边从 node 反向做广度优先搜索，找到来源的最短路径。

        entering 不为空时，node 处的数据正要传进该函数，危险操作就在函数内部。
        这时不能再展开“穿过该函数并返回”的步骤，否则同一段路径会出现两次。
        """
        result = self.engine.results[qual]
        previous: dict[int, int | None] = {node: None}
        queue = deque([node])
        origin = None
        while queue:
            current = queue.popleft()
            if (current, fact) in result.origins:
                origin = current
                break
            for pred in sorted(result.edges.get((current, fact), ())):
                if pred not in previous:
                    previous[pred] = current
                    queue.append(pred)
        steps: list[Step] = []
        current = origin
        while current is not None:
            source_via = result.origins.get((current, fact)) if current == origin else None
            # 来源与传参可在同一语句上，仍须展开经过的被调函数。
            through = result.passes.get((current, fact))
            if source_via is not None:  # 来源在被调函数里
                steps += self._inside_return(source_via, depth + 1)
            steps.append(self._step(qual, current))
            leaving = current == node and entering and through and entering.callee == through.callee
            if through is not None and not leaving:  # 穿过了一次函数调用
                steps += self._inside_return(through, depth + 1)
            current = previous[current]
        return steps

    def _omission(self, via: Via) -> list[Step]:
        # 指向首个未展开的函数定义，文本和 JSON 共用同一条提示。
        func = self.engine.project.functions[via.callee]
        line = func.node.lineno if func.node else 1
        return [Step(func.module.file, line, f"调用超过 {MAX_CALL_DEPTH} 层，已省略")]

    def _inside_return(self, via: Via, depth: int) -> list[Step]:
        """被调函数内部，从形参或来源到返回语句的路径。"""
        if depth > MAX_CALL_DEPTH:
            return self._omission(via)
        nodes = self.engine.results[via.callee].returns.get(via.fact)
        if not nodes:
            return []
        return min((self._trace(via.callee, n, via.fact, depth) for n in sorted(nodes)), key=len)

    def _inside_sink(self, via: Via, site: SinkSite, depth: int) -> list[Step]:
        """被调函数内部，从形参到危险操作的路径。"""
        if depth > MAX_CALL_DEPTH:
            return self._omission(via)
        hit = self.engine.results[via.callee].hits.get((via.fact, site))
        if hit is None:
            return []
        node, deeper = hit
        steps = self._trace(via.callee, node, via.fact, depth, deeper)
        return steps + (self._inside_sink(deeper, site, depth + 1) if deeper else [])

    def _step(self, qual: str, node_id: int) -> Step:
        func = self.engine.project.functions[qual]
        node = self.engine.cfgs[qual].nodes[node_id]
        line = func.node.lineno if node_id == CFG.ENTRY and func.node else node.line
        return Step(func.module.file, line, func.module.line_text(line))


def _dedupe(steps: list[Step]) -> list[Step]:
    """去掉相邻的重复步骤。"""
    return [s for i, s in enumerate(steps) if i == 0 or s != steps[i - 1]]


def to_text(findings: list[Finding], stats: dict) -> str:
    out = []
    for f in findings:
        out.append(f"[{f.title}] {f.file}:{f.line}  {f.sink}  ({f.cwe})")
        out.append(f"  来源：{f.source.desc}（{f.source.file}:{f.source.line}）")
        if f.other_sources:
            out.append(f"  另有 {len(f.other_sources)} 个来源也会流到这里")
        out.append("  传播路径：")
        out += [f"    {i}. {s.file}:{s.line}  {s.code}" for i, s in enumerate(f.trace, 1)]
        out.append(f"  建议：{f.advice}")
        out.append("")
    out.append(
        f"分析了 {stats['files']} 个文件、{stats['functions']} 个函数，"
        f"用时 {stats['seconds']:.2f} 秒，发现 {len(findings)} 个问题。"
    )
    if stats["skipped"]:
        names = "、".join(f"{file}（{why}）" for file, why in stats["skipped"][:5])
        more = " 等" if len(stats["skipped"]) > 5 else ""
        out.append(f"跳过 {len(stats['skipped'])} 个无法解析的文件：{names}{more}")
    for file, name, reason in stats.get("skipped_functions", []):
        out.append(f"跳过函数 {file}::{name}（{reason}）")
    return "\n".join(out)


def to_json(findings: list[Finding], stats: dict) -> str:
    data = {"stats": stats, "findings": [asdict(f) for f in findings]}
    return json.dumps(data, ensure_ascii=False, indent=2)
