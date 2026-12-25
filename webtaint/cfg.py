"""由 Python 语法树构建语句级控制流图。

每个结点对应一条简单语句，或复合语句的“头部”（如 if 的条件、for 的迭代赋值）。
从条件结点出发的边带有 ``(条件表达式, 真假)`` 标记，分析时用它做条件细化。
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field

Cond = tuple[ast.expr, bool] | None


@dataclass
class Node:
    id: int
    kind: str  # entry / exit / stmt / test / for / with / match / handler
    ast: ast.AST | None = None
    succs: list[tuple[int, Cond]] = field(default_factory=list)

    @property
    def line(self) -> int:
        return getattr(self.ast, "lineno", 0)


# 尚未接到后继的边：(起点结点, 边上的条件)
Dangling = list[tuple[int, Cond]]


class CFG:
    ENTRY = 0
    EXIT = 1

    def __init__(self, owner: ast.AST | None = None):
        self.nodes: list[Node] = [Node(0, "entry", owner), Node(1, "exit")]

    def reverse_postorder(self) -> dict[int, int]:
        """结点 -> 逆后序编号。只包含从入口可达的结点。"""
        order: list[int] = []
        seen = {self.ENTRY}
        stack = [(self.ENTRY, iter(self.nodes[self.ENTRY].succs))]
        while stack:
            node, it = stack[-1]
            for succ, _ in it:
                if succ not in seen:
                    seen.add(succ)
                    stack.append((succ, iter(self.nodes[succ].succs)))
                    break
            else:
                order.append(node)
                stack.pop()
        return {n: i for i, n in enumerate(reversed(order))}


@dataclass
class _Loop:
    head: int
    breaks: Dangling = field(default_factory=list)


class CFGBuilder:
    """逐条语句构图。``build`` 接收一组悬空边，返回语句块执行完后的悬空边。"""

    def __init__(self, is_noreturn: Callable[[ast.stmt], bool] = lambda s: False):
        self.is_noreturn = is_noreturn
        self.cfg = CFG()
        self.loops: list[_Loop] = []

    def build_function(self, owner: ast.AST | None, body: list[ast.stmt]) -> CFG:
        self.cfg = CFG(owner)
        out = self._block(body, [(CFG.ENTRY, None)])
        self._connect(out, CFG.EXIT)
        return self.cfg

    # ---- 基本操作 ----

    def _new(self, kind: str, node: ast.AST, preds: Dangling) -> int:
        n = Node(len(self.cfg.nodes), kind, node)
        self.cfg.nodes.append(n)
        self._connect(preds, n.id)
        return n.id

    def _connect(self, preds: Dangling, target: int) -> None:
        for source, cond in preds:
            edge = (target, cond)
            if edge not in self.cfg.nodes[source].succs:
                self.cfg.nodes[source].succs.append(edge)

    def _block(self, stmts: list[ast.stmt], preds: Dangling) -> Dangling:
        for stmt in stmts:
            preds = self._stmt(stmt, preds)
        return preds

    # ---- 各类语句 ----

    def _stmt(self, stmt: ast.stmt, preds: Dangling) -> Dangling:
        match stmt:
            case ast.If():
                test = self._new("test", stmt, preds)
                return self._block(stmt.body, [(test, (stmt.test, True))]) + self._block(
                    stmt.orelse, [(test, (stmt.test, False))]
                )
            case ast.While():
                return self._while(stmt, preds)
            case ast.For() | ast.AsyncFor():
                return self._loop("for", stmt, preds, enter=None, leave=None)
            case ast.With() | ast.AsyncWith():
                return self._block(stmt.body, [(self._new("with", stmt, preds), None)])
            case ast.Try() | ast.TryStar():
                return self._try(stmt, preds)
            case ast.Match():
                return self._match(stmt, preds)
            case ast.Return() | ast.Raise():
                self._connect([(self._new("stmt", stmt, preds), None)], CFG.EXIT)
                return []
            case ast.Break():
                node = self._new("stmt", stmt, preds)
                if self.loops:
                    self.loops[-1].breaks.append((node, None))
                return []
            case ast.Continue():
                node = self._new("stmt", stmt, preds)
                if self.loops:
                    self._connect([(node, None)], self.loops[-1].head)
                return []
            case ast.Assert():
                return [(self._new("stmt", stmt, preds), (stmt.test, True))]
            case _:
                node = self._new("stmt", stmt, preds)
                if self.is_noreturn(stmt):  # 例如 flask.abort(404)
                    self._connect([(node, None)], CFG.EXIT)
                    return []
                return [(node, None)]

    def _while(self, stmt: ast.While, preds: Dangling) -> Dangling:
        endless = isinstance(stmt.test, ast.Constant) and bool(stmt.test.value)
        return self._loop(
            "test", stmt, preds, enter=(stmt.test, True), leave=(stmt.test, False), endless=endless
        )

    def _loop(
        self, kind: str, stmt, preds: Dangling, enter: Cond, leave: Cond, endless: bool = False
    ) -> Dangling:
        head = self._new(kind, stmt, preds)
        self.loops.append(_Loop(head))
        self._connect(self._block(stmt.body, [(head, enter)]), head)
        loop = self.loops.pop()
        normal_exit = [] if endless else self._block(stmt.orelse, [(head, leave)])
        return normal_exit + loop.breaks

    def _try(self, stmt, preds: Dangling) -> Dangling:
        first = len(self.cfg.nodes)
        body_out = self._block(stmt.body, preds)
        # 异常可能在 try 体内任何位置抛出：执行前的状态和每条语句之后的状态都流向处理分支。
        raising = preds + [(n, None) for n in range(first, len(self.cfg.nodes))]
        out = self._block(stmt.orelse, body_out)
        for handler in stmt.handlers:
            node = self._new("handler", handler, raising)
            out = out + self._block(handler.body, [(node, None)])
        if not stmt.finalbody:
            return out
        # finally 总会执行，包括 try 体中 return 或再次抛出异常的情况。
        inside = [(n, None) for n in range(first, len(self.cfg.nodes))]
        out = self._block(stmt.finalbody, out + preds + inside)
        self._connect(out, CFG.EXIT)
        return out

    def _match(self, stmt: ast.Match, preds: Dangling) -> Dangling:
        head = self._new("match", stmt, preds)
        out: Dangling = [(head, None)]  # 可能没有任何分支匹配
        for case in stmt.cases:
            out = out + self._block(case.body, [(head, None)])
        return out
