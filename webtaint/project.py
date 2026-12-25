"""加载待分析的源码，并提供名字解析和调用目标解析。"""

from __future__ import annotations

import ast
import os
import re
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {
    ".git", ".hg", ".tox", ".venv", "venv", "env", "node_modules", "__pycache__",
    "site-packages", "build", "dist",
}
ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch"}
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass
class ClassInfo:
    name: str
    module: Module
    bases: list[str]
    methods: dict[str, Function] = field(default_factory=dict)


@dataclass
class Function:
    """一个待分析的函数。模块顶层代码也当作名为 <module> 的函数。"""

    qual: str
    module: Module
    node: FunctionNode | None
    body: list[ast.stmt]
    cls: ClassInfo | None = None
    parent: Function | None = None
    nested: dict[str, Function] = field(default_factory=dict)
    params: list[str] = field(default_factory=list)
    positional: int = 0  # params 中前多少个可以按位置传参
    vararg: int | None = None
    kwarg: int | None = None
    local_names: set[str] = field(default_factory=set)
    local_types: dict[str, ClassInfo] = field(default_factory=dict)
    # Flask 视图：路由参数名 -> 转换器名。不是视图时为 None。
    route_params: dict[str, str] | None = None

    @property
    def display(self) -> str:
        return self.qual.rsplit(":", 1)[1]

    @property
    def has_self(self) -> bool:
        """第一个形参是否为 self 或 cls。"""
        return self.cls is not None and bool(self.params) and not self.is_static

    @property
    def is_static(self) -> bool:
        return self._decorated_by("staticmethod")

    @property
    def is_classmethod(self) -> bool:
        return self._decorated_by("classmethod")

    def _decorated_by(self, name: str) -> bool:
        return self.node is not None and any(
            isinstance(d, ast.Name) and d.id == name for d in self.node.decorator_list
        )


class Module:
    def __init__(
        self, name: str, file: str, source: str, is_package: bool, root: Path | None = None
    ):
        self.root = root
        # 文件路径标识模块，导入名只用于查找。内存样例沿用短名称。
        self.key = Path(file).resolve().as_posix() if root is not None else name
        self.name = name
        self.file = file
        self.lines = source.splitlines()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # 被分析代码里的转义序列警告与用户无关
            self.tree = ast.parse(source)
        self.package = name if is_package else name.rpartition(".")[0]
        self.aliases = self._collect_aliases()
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, ClassInfo] = {}
        self.constants = self._collect_constants()

    def line_text(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""

    def _collect_aliases(self) -> dict[str, str]:
        """导入的名字 -> 完整限定名。"""
        aliases: dict[str, str] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        aliases[a.asname] = a.name
                    else:
                        top = a.name.split(".")[0]
                        aliases[top] = top
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = self.package.split(".") if self.package else []
                    parts = parts[: len(parts) - (node.level - 1)]
                    base = ".".join(parts + ([base] if base else []))
                for a in node.names:
                    if a.name != "*":
                        aliases[a.asname or a.name] = f"{base}.{a.name}" if base else a.name
        return aliases

    def _collect_constants(self) -> set[str]:
        """只赋值一次、且元素全为常量的模块级集合，可以当作白名单。"""
        counts: dict[str, int] = {}
        constant: set[str] = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                counts[node.id] = counts.get(node.id, 0) + 1
        for stmt in self.tree.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = stmt.targets[0]
                if isinstance(target, ast.Name) and is_constant_collection(stmt.value):
                    constant.add(target.id)
        return {name for name in constant if counts.get(name) == 1}

    @property
    def uses_flask(self) -> bool:
        return any(v.split(".")[0] in {"flask", "quart"} for v in self.aliases.values())


def is_constant_collection(node: ast.expr) -> bool:
    match node:
        case ast.List(elts=items) | ast.Tuple(elts=items) | ast.Set(elts=items):
            return bool(items) and all(isinstance(e, ast.Constant) for e in items)
        case ast.Dict(keys=keys):
            return bool(keys) and all(isinstance(k, ast.Constant) for k in keys)
        case ast.Call(func=ast.Name(id="set" | "frozenset" | "tuple" | "list"), args=[arg]):
            return is_constant_collection(arg)
    return False


class Project:
    def __init__(self) -> None:
        self.modules: dict[Path, Module] = {}
        self.by_name: dict[str, list[Module]] = {}
        self.functions: dict[str, Function] = {}
        self.skipped: list[tuple[str, str]] = []

    # ---- 加载 ----

    @classmethod
    def from_paths(cls, paths: list[str], exclude: tuple[str, ...] = ()) -> Project:
        project = cls()
        # 重叠输入按固定顺序去重，输出仍使用用户提供的路径。
        for raw in sorted(paths):
            root = Path(raw)
            files = [root] if root.is_file() else sorted(_python_files(root, exclude))
            base = root.parent if root.is_file() else root
            for file in files:
                project._load(file, base)
        project._index()
        return project

    @classmethod
    def from_source(cls, source: str, name: str = "app") -> Project:
        """直接分析一段代码，供测试使用。"""
        project = cls()
        module = Module(name, f"{name}.py", source, False)
        project.modules[Path(module.file).resolve()] = module
        project._index()
        return project

    def _load(self, file: Path, base: Path) -> None:
        key = file.resolve()
        if key in self.modules:
            return
        parts = list(file.relative_to(base).with_suffix("").parts)
        is_package = parts[-1] == "__init__"
        if is_package:
            parts = parts[:-1] or [base.resolve().name]
        name = ".".join(parts)
        try:
            source = file.read_text(encoding="utf-8-sig")
            module = Module(name, file.as_posix(), source, is_package, base.resolve())
        except (OSError, SyntaxError, ValueError, RecursionError) as e:
            self.skipped.append((file.as_posix(), type(e).__name__))
            return
        self.modules[key] = module

    def _index(self) -> None:
        for module in self.modules.values():
            self.by_name.setdefault(module.name, []).append(module)
            top = Function(f"{module.key}:<module>", module, None, module.tree.body)
            self.functions[top.qual] = top
            self._collect(module, module.tree.body, "", None, None)
        for func in self.functions.values():
            self._infer_local_types(func)

    def _collect(self, module, stmts, prefix, cls, parent) -> None:
        for stmt in stmts:
            if isinstance(stmt, FunctionNode):
                func = self._make_function(module, stmt, prefix, cls, parent)
                self.functions[func.qual] = func
                if cls is not None:
                    cls.methods[stmt.name] = func
                elif parent is not None:
                    parent.nested[stmt.name] = func
                else:
                    module.functions[stmt.name] = func
                self._collect(module, stmt.body, f"{prefix}{stmt.name}.", None, func)
            elif isinstance(stmt, ast.ClassDef):
                info = ClassInfo(stmt.name, module, [ast.unparse(b) for b in stmt.bases])
                if cls is None and parent is None:
                    module.classes[stmt.name] = info
                self._collect(module, stmt.body, f"{prefix}{stmt.name}.", info, parent)
            else:
                # if / try / with 等语句里也可能定义函数
                for name in ("body", "orelse", "finalbody"):
                    self._collect(module, getattr(stmt, name, []) or [], prefix, cls, parent)
                for handler in getattr(stmt, "handlers", []):
                    self._collect(module, handler.body, prefix, cls, parent)

    def _make_function(self, module, node, prefix, cls, parent) -> Function:
        qual = f"{module.key}:{prefix}{node.name}"
        while qual in self.functions:  # 同名重复定义
            qual += "'"
        func = Function(qual, module, node, node.body, cls, parent)
        a = node.args
        func.params = [p.arg for p in a.posonlyargs + a.args]
        func.positional = len(func.params)
        func.params += [p.arg for p in a.kwonlyargs]
        if a.vararg:
            func.vararg = len(func.params)
            func.params.append(a.vararg.arg)
        if a.kwarg:
            func.kwarg = len(func.params)
            func.params.append(a.kwarg.arg)
        func.local_names = set(func.params) | _stored_names(node)
        func.route_params = _route_params(node) if module.uses_flask else None
        return func

    def _infer_local_types(self, func: Function) -> None:
        """流非敏感的局部类型推断：变量的所有赋值都是同一个类的构造时，记下它的类型。"""
        types: dict[str, ClassInfo | None] = {}
        for node in _walk_own(func.body):
            if not isinstance(node, ast.Name) or not isinstance(node.ctx, ast.Store):
                continue
            types.setdefault(node.id, None)
        for node in _walk_own(func.body):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                cls = self._class_of(node.value.func, func)
                for t in node.targets:
                    if cls and isinstance(t, ast.Name) and _store_count(func.body, t.id) == 1:
                        types[t.id] = cls
        func.local_types = {n: c for n, c in types.items() if c is not None}

    # ---- 名字解析 ----

    def dotted_name(self, expr: ast.expr, func: Function) -> str | None:
        """把 ``req.args`` 这样的表达式还原为 ``flask.request.args``；无法还原时返回 None。

        局部变量和形参加上 ``local:`` 前缀，避免把名为 os 的局部变量当成标准库。
        """
        match expr:
            case ast.Name(id=name):
                scope: Function | None = func
                while scope is not None:
                    if name in scope.local_names:
                        return f"local:{name}"
                    scope = scope.parent
                if name in func.module.aliases:
                    return func.module.aliases[name]
                if name in func.module.functions or name in func.module.classes:
                    return f"{func.module.name}.{name}"
                return name
            case ast.Attribute(value=value, attr=attr):
                base = self.dotted_name(value, func)
                return f"{base}.{attr}" if base else None
        return None

    def _candidates(self, name: str, source: Module) -> list[Module]:
        """同根优先。在同一范围内，精确模块名优先于 src 布局的后缀匹配。"""
        exact = self.by_name.get(name, [])
        local = [m for m in exact if m.root == source.root]
        if local:
            return local
        suffix = [
            m for n, modules in self.by_name.items() if n.endswith("." + name)
            for m in modules
        ]
        return [m for m in suffix if m.root == source.root] or exact or suffix

    def _lookup(
        self, dotted: str, source: Module, depth: int = 0
    ) -> Function | ClassInfo | None:
        """按完整限定名查找项目内的函数、类或 ``类.方法``。"""
        parts = dotted.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            candidates = self._candidates(".".join(parts[:cut]), source)
            if not candidates:
                continue
            if len(candidates) > 1:
                return None
            module = candidates[0]
            head, rest = parts[cut], parts[cut + 1 :]
            if not rest and head in module.functions:
                return module.functions[head]
            if head in module.classes:
                cls = module.classes[head]
                if not rest:
                    return cls
                return self.find_method(cls, rest[0]) if len(rest) == 1 else None
            if head in module.aliases and depth < 5:  # 包的 __init__ 里转导出
                return self._lookup(
                    ".".join([module.aliases[head], *rest]), module, depth + 1
                )
            return None
        return None

    def find_method(self, cls: ClassInfo, name: str, depth: int = 0) -> Function | None:
        if name in cls.methods:
            return cls.methods[name]
        if depth < 5:
            for base in cls.bases:
                target = self._resolve_class(base, cls.module)
                found = self.find_method(target, name, depth + 1) if target else None
                if found:
                    return found
        return None

    def _resolve_class(self, name: str, module: Module) -> ClassInfo | None:
        if name in module.classes:
            return module.classes[name]
        head, _, rest = name.partition(".")
        if head in module.aliases:
            hit = self._lookup(module.aliases[head] + ("." + rest if rest else ""), module)
            return hit if isinstance(hit, ClassInfo) else None
        return None

    def _target(self, callee: ast.expr, func: Function) -> Function | ClassInfo | None:
        dotted = self.dotted_name(callee, func)
        if not dotted or "." not in dotted:
            return None
        # 同模块直接引用不需要通过可能有歧义的导入名反查。
        if isinstance(callee, ast.Name) and dotted == f"{func.module.name}.{callee.id}":
            return func.module.functions.get(callee.id) or func.module.classes.get(callee.id)
        return self._lookup(dotted, func.module)

    def _class_of(self, callee: ast.expr, func: Function) -> ClassInfo | None:
        hit = self._target(callee, func)
        return hit if isinstance(hit, ClassInfo) else None

    def resolve_call(self, callee: ast.expr, func: Function) -> tuple[Function, int] | None:
        """返回 (被调函数, 第一个实参对应的形参下标)；不是项目内函数时返回 None。"""
        if isinstance(callee, ast.Name):
            scope: Function | None = func
            while scope is not None:
                if callee.id in scope.nested:
                    return scope.nested[callee.id], 0
                scope = scope.parent
        if isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name):
            name = callee.value.id
            cls = func.local_types.get(name)
            if func.has_self and name == func.params[0]:
                cls = func.cls
            if cls is not None:
                method = self.find_method(cls, callee.attr)
                return (method, 1 if method.has_self else 0) if method else None
        hit = self._target(callee, func)
        if isinstance(hit, ClassInfo):
            init = self.find_method(hit, "__init__")
            return (init, 1) if init else None
        if isinstance(hit, Function):
            return hit, 1 if hit.is_classmethod else 0
        return None


# ---- 辅助函数 ----


def _python_files(root: Path, exclude: tuple[str, ...]) -> Iterator[Path]:
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and d not in exclude]
        for name in files:
            if name.endswith(".py") and name not in exclude:
                yield Path(folder, name)


def _walk_own(body: list[ast.stmt]) -> Iterator[ast.AST]:
    """遍历函数自身的语法树，不进入嵌套的函数和类。"""
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _stored_names(node: FunctionNode) -> set[str]:
    names: set[str] = set()
    declared_global: set[str] = set()
    for child in _walk_own(node.body):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
            names.add(child.id)
        elif isinstance(child, (ast.Global, ast.Nonlocal)):
            declared_global.update(child.names)
    return names - declared_global


def _store_count(body: list[ast.stmt], name: str) -> int:
    return sum(
        isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == name
        for n in _walk_own(body)
    )


def _route_params(node: FunctionNode) -> dict[str, str] | None:
    """从 ``@app.route("/user/<int:uid>")`` 提取 {"uid": "int"}。"""
    found: dict[str, str] | None = None
    for deco in node.decorator_list:
        match deco:
            case ast.Call(func=ast.Attribute(attr=attr), args=[ast.Constant(value=str(rule)), *_]):
                if attr not in ROUTE_METHODS or not rule.startswith("/"):
                    continue
                found = found or {}
                for conv, name in re.findall(r"<(?:([^:<>]+):)?([^<>]+)>", rule):
                    found[name] = conv.split("(")[0] or "string"
    return found
