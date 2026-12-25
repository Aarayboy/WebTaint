"""污点分析的抽象域。

一条污点事实 ``Fact`` 是二元组 (来源, 漏洞类别)，读作“来自该来源的数据，
对该类漏洞仍然危险”。把类别放进事实里，净化函数就可以只消除自己负责的那一类：
``shlex.quote`` 能防命令注入，但不能防 SQL 注入。

抽象域是事实集合的幂集格：序关系是子集关系，合并操作是并集，最小元是空集。
程序中的来源位置、形参、漏洞类别都是有限的，所以格的高度有限。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import NamedTuple

# 访问路径最多保留 3 段，例如 a.b.c；更深的部分截断，保证路径数量有限。
MAX_PATH = 3

Path = tuple[str, ...]


@dataclass(frozen=True, order=True)
class Source:
    """真正的污点源，例如第 8 行的 ``flask.request.args``。"""

    file: str
    line: int
    desc: str


@dataclass(frozen=True, order=True)
class Param:
    """符号来源：当前函数的第 index 个形参。只用于计算函数摘要。"""

    index: int


Origin = Source | Param


class Fact(NamedTuple):
    origin: Origin
    kind: str


# 抽象值：事实 -> 该事实由哪些控制流图结点定义。
# 键的集合是污点信息本身，值是“定义-使用”关系，用来还原传播路径。
Value = dict[Fact, frozenset[int]]


def join_values(*values: Value) -> Value:
    """合并操作：事实集合取并集，相同事实的定义点也取并集。"""
    result: Value = {}
    for value in values:
        for fact, defs in value.items():
            old = result.get(fact)
            result[fact] = defs if old is None else old | defs
    return result


def drop_kinds(value: Value, kinds: frozenset[str]) -> Value:
    """净化：删除指定类别的事实。"""
    return {f: d for f, d in value.items() if f.kind not in kinds}


def _related(p: Path, q: Path) -> bool:
    """两条访问路径是否一条是另一条的前缀，即可能指向重叠的数据。"""
    n = min(len(p), len(q))
    return p[:n] == q[:n]


class Env:
    """抽象状态：访问路径 -> 抽象值。没有出现的路径表示无污点。"""

    __slots__ = ("table",)

    def __init__(self, table: dict[Path, Value] | None = None):
        self.table: dict[Path, Value] = table if table is not None else {}

    def copy(self) -> Env:
        return Env(dict(self.table))

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Env) and self.table == other.table

    def read(self, path: Path) -> Value:
        """读取路径。读 ``a`` 会包含 ``a.b`` 的污点，读 ``a.b`` 也会包含 ``a`` 的。"""
        path = path[:MAX_PATH]
        return join_values(*(v for q, v in self.table.items() if _related(path, q)))

    def assign(self, path: Path, value: Value) -> None:
        """赋值。能精确表示的路径做强更新，被截断的路径只能做弱更新。"""
        if len(path) > MAX_PATH:
            self.weak_update(path, value)
            return
        self.kill(path)
        if value:
            self.table[path] = value

    def weak_update(self, path: Path, value: Value) -> None:
        """弱更新：保留旧值，再并入新值。用于 ``xs.append(v)``、``d[k] = v`` 等。"""
        path = path[:MAX_PATH]
        if value:
            self.table[path] = join_values(self.table.get(path, {}), value)

    def kill(self, path: Path) -> None:
        """删除 path 及其下属路径上的全部污点。"""
        n = len(path)
        for q in [q for q in self.table if q[:n] == path]:
            del self.table[q]

    def join(self, other: Env) -> Env:
        table = dict(self.table)
        for path, value in other.table.items():
            table[path] = join_values(table[path], value) if path in table else value
        return Env(table)
