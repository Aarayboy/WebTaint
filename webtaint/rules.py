"""规则的加载与匹配。规则文件格式见 default_rules.toml。"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

DEFAULT_RULES = Path(__file__).with_name("default_rules.toml")


class RuleError(ValueError):
    """规则文件内容有误。"""


@dataclass(frozen=True)
class Kind:
    name: str
    title: str
    cwe: str
    advice: str


@dataclass(frozen=True)
class Condition:
    """对某个实参取值的要求，例如 shell=True。"""

    name: str
    pos: int | None
    values: frozenset[str]


@dataclass(frozen=True)
class SinkRule:
    kind: str
    names: tuple[str, ...]
    args: tuple[int | str, ...]
    when: Condition | None = None
    unless: Condition | None = None
    returns_taint: bool = False


@dataclass(frozen=True)
class SanitizerRule:
    kinds: frozenset[str]
    names: tuple[str, ...]
    when: Condition | None = None


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    return any(name == p or ("*" in p and fnmatchcase(name, p)) for p in patterns)


class Rules:
    def __init__(self) -> None:
        self.kinds: dict[str, Kind] = {}
        self.sources: set[str] = set()
        self.sinks: list[SinkRule] = []
        self.sanitizers: list[SanitizerRule] = []
        self.guards: set[str] = set()
        self.mutators: set[str] = set()
        self.noreturn: set[str] = set()
        self.safe_converters: set[str] = set()
        # 同一个名字会被反复查询，缓存匹配结果。
        self.sinks_for = lru_cache(maxsize=None)(self._sinks_for)
        self.sanitizers_for = lru_cache(maxsize=None)(self._sanitizers_for)

    @classmethod
    def load(cls, *extra: str | Path) -> Rules:
        rules = cls()
        for path in (DEFAULT_RULES, *extra):
            rules._merge(Path(path))
        return rules

    def _merge(self, path: Path) -> None:
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except OSError as e:
            raise RuleError(f"无法读取规则文件 {path}：{e.strerror}") from e
        except tomllib.TOMLDecodeError as e:
            raise RuleError(f"规则文件 {path} 格式错误：{e}") from e
        try:
            for name, k in data.get("kinds", {}).items():
                self.kinds[name] = Kind(name, k["title"], k["cwe"], k.get("advice", ""))
            src = data.get("sources", {})
            for obj in src.get("request_objects", []):
                self.sources |= {f"{obj}.{a}" for a in src.get("request_attributes", [])}
            self.sources |= set(src.get("names", []))
            for s in data.get("sinks", []):
                self._check_kinds([s["kind"]], path)
                self.sinks.append(
                    SinkRule(
                        s["kind"], tuple(s["names"]), tuple(s["args"]),
                        _condition(s.get("when")), _condition(s.get("unless")),
                        s.get("returns_taint", False),
                    )
                )
            for s in data.get("sanitizers", []):
                kinds = set(self.kinds) if "*" in s["kinds"] else set(s["kinds"])
                self._check_kinds(kinds, path)
                # "*" 要在匹配时展开，这样后加载的自定义类别也能被消除。
                stored = frozenset({"*"}) if "*" in s["kinds"] else frozenset(kinds)
                self.sanitizers.append(
                    SanitizerRule(stored, tuple(s["names"]), _condition(s.get("when")))
                )
        except KeyError as e:
            raise RuleError(f"规则文件 {path} 缺少字段 {e}") from e
        misc = data.get("misc", {})
        for key in ("guards", "mutators", "noreturn", "safe_converters"):
            getattr(self, key).update(misc.get(key, []))

    def _check_kinds(self, kinds, path: Path) -> None:
        unknown = sorted(set(kinds) - set(self.kinds))
        if unknown:
            raise RuleError(f"规则文件 {path} 使用了未定义的漏洞类别：{', '.join(unknown)}")

    def _sinks_for(self, name: str) -> tuple[SinkRule, ...]:
        return tuple(r for r in self.sinks if _matches(name, r.names))

    def _sanitizers_for(self, name: str) -> tuple[SanitizerRule, ...]:
        return tuple(r for r in self.sanitizers if _matches(name, r.names))

    def expand(self, kinds: frozenset[str]) -> frozenset[str]:
        return frozenset(self.kinds) if "*" in kinds else kinds


def _condition(data: dict | None) -> Condition | None:
    if data is None:
        return None
    return Condition(data["name"], data.get("pos"), frozenset(data["values"]))
