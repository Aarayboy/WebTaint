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


def _validate(data: dict, path: Path) -> None:
    """在合并之前校验 TOML 结构，避免把字符串当成名字列表。"""
    def require(ok: bool, field: str, expected: str) -> None:
        if not ok:
            raise RuleError(f"规则文件 {path} 的 {field} 应为{expected}")

    def table(value, field: str) -> dict:
        require(isinstance(value, dict), field, "表")
        return value

    def strings(value, field: str) -> None:
        require(isinstance(value, list) and all(isinstance(v, str) for v in value),
                field, "字符串数组")

    def position(value) -> bool:
        return type(value) is int and value >= 0  # TOML 布尔值不能用作参数位置

    for name, kind in table(data.get("kinds", {}), "kinds").items():
        table(kind, f"kinds.{name}")
        for key in ("title", "cwe", "advice"):
            if key != "advice" or key in kind:
                require(isinstance(kind.get(key), str), f"kinds.{name}.{key}", "字符串")

    for section, fields in (
        ("sources", ("request_objects", "request_attributes", "names")),
        ("misc", ("guards", "mutators", "noreturn", "safe_converters")),
    ):
        values = table(data.get(section, {}), section)
        for key in fields:
            strings(values.get(key, []), f"{section}.{key}")

    for section in ("sinks", "sanitizers"):
        entries = data.get(section, [])
        require(isinstance(entries, list), section, "表数组")
        for index, entry in enumerate(entries):
            field = f"{section}[{index}]"
            table(entry, field)
            strings(entry.get("names"), f"{field}.names")
            if section == "sinks":
                require(isinstance(entry.get("kind"), str), f"{field}.kind", "字符串")
                args = entry.get("args")
                require(isinstance(args, list) and all(
                    isinstance(a, str) or position(a) for a in args
                ), f"{field}.args", "由非负整数或字符串组成的数组")
                require(isinstance(entry.get("returns_taint", False), bool),
                        f"{field}.returns_taint", "布尔值")
            else:
                strings(entry.get("kinds"), f"{field}.kinds")
            for key in ("when", "unless"):
                if key not in entry:
                    continue
                label = f"{field}.{key}"
                cond = table(entry[key], label)
                require(isinstance(cond.get("name"), str), f"{label}.name", "字符串")
                strings(cond.get("values"), f"{label}.values")
                if "pos" in cond:
                    require(position(cond["pos"]), f"{label}.pos", "非负整数")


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
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            raise RuleError(f"规则文件 {path} 格式错误：{e}") from e
        _validate(data, path)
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
