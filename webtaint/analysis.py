"""污点分析的核心：过程内的转移函数，以及基于函数摘要的过程间分析。"""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field
from typing import NamedTuple

from .cfg import CFG, CFGBuilder, Cond, Node
from .domain import MAX_PATH, Env, Fact, Param, Path, Source, Value, drop_kinds, join_values
from .project import Function, Project, is_constant_collection
from .rules import Condition, Rules
from .solver import solve


@dataclass(frozen=True, order=True)
class SinkSite:
    """一处危险操作。"""

    file: str
    line: int
    kind: str
    desc: str


class Via(NamedTuple):
    """事实经过了一次函数调用。fact 是它在被调函数内部对应的事实。"""

    callee: str
    fact: Fact


@dataclass(frozen=True)
class Summary:
    """函数摘要：调用者只需要知道的信息。

    returns  可能流到返回值的事实。来源是 Param(i) 表示第 i 个实参会流到返回值，
             来源是 Source 表示函数内部自己读取了用户输入并返回。
    sinks    (i, 位置)：第 i 个实参会流到该危险操作。
    """

    returns: frozenset[Fact] = frozenset()
    sinks: frozenset[tuple[int, SinkSite]] = frozenset()


@dataclass
class FunctionResult:
    """单个函数的分析结果。后四张表只用于还原传播路径。"""

    returns: dict[Fact, set[int]] = field(default_factory=dict)
    hits: dict[tuple[Fact, SinkSite], tuple[int, Via | None]] = field(default_factory=dict)
    # (结点, 事实) -> 该结点使用的值来自哪些定义点
    edges: dict[tuple[int, Fact], set[int]] = field(default_factory=dict)
    # 事实首次出现的结点；Via 不为空时表示来源在被调函数内部
    origins: dict[tuple[int, Fact], Via | None] = field(default_factory=dict)
    # 事实在该结点穿过了哪个函数
    passes: dict[tuple[int, Fact], Via] = field(default_factory=dict)

    def summary(self) -> Summary:
        return Summary(
            frozenset(self.returns),
            frozenset((f.origin.index, s) for f, s in self.hits if isinstance(f.origin, Param)),
        )


@dataclass(frozen=True)
class Options:
    summaries: bool = True  # 关闭后，项目内函数按未知函数处理
    guards: bool = True  # 关闭后，不做条件细化


class Engine:
    """过程间分析：在函数上再做一层工单算法，直到所有摘要不再变化。"""

    def __init__(self, project: Project, rules: Rules, options: Options = Options()):
        self.project = project
        self.rules = rules
        self.options = options
        self.summaries: dict[str, Summary] = {q: Summary() for q in project.functions}
        self.results: dict[str, FunctionResult] = {}
        self.callers: dict[str, set[str]] = {q: set() for q in project.functions}
        self.cfgs: dict[str, CFG] = {}
        self.skipped: dict[str, str] = {}

    def run(self) -> None:
        work = deque(self.project.functions)
        queued = set(work)
        while work:
            qual = work.popleft()
            queued.discard(qual)
            if qual in self.skipped:
                continue
            func = self.project.functions[qual]
            try:
                result = FunctionAnalyzer(func, self).run()
            except RecursionError:
                # 放弃本次函数的部分结果。空摘要仍走正常更新，通知依赖它的调用者。
                self.skipped[qual] = "RecursionError"
                result = FunctionResult()
            self.results[qual] = result
            summary = result.summary()
            if summary != self.summaries[qual]:
                self.summaries[qual] = summary
                for caller in sorted(self.callers[qual] - queued):
                    work.append(caller)
                    queued.add(caller)

    def cfg_of(self, func: Function) -> CFG:
        if func.qual not in self.cfgs:

            def is_noreturn(stmt: ast.stmt) -> bool:
                if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                    return self.project.dotted_name(stmt.value.func, func) in self.rules.noreturn
                return False

            self.cfgs[func.qual] = CFGBuilder(is_noreturn).build_function(func.node, func.body)
        return self.cfgs[func.qual]


def access_path(expr: ast.expr) -> Path | None:
    """``a.b["k"]`` -> ("a", ".b", "['k']")；不是访问路径时返回 None。"""
    match expr:
        case ast.Name(id=name):
            return (name,)
        case ast.Attribute(value=value, attr=attr):
            base = access_path(value)
            return base + (f".{attr}",) if base else None
        case ast.Subscript(value=value, slice=ast.Constant(value=key)):
            base = access_path(value)
            return base + (f"[{key!r}]",) if base else None
    return None


class FunctionAnalyzer:
    def __init__(self, func: Function, engine: Engine):
        self.func = func
        self.engine = engine
        self.project = engine.project
        self.rules = engine.rules
        self.result = FunctionResult()
        self.node = CFG.ENTRY  # 当前正在处理的结点

    def run(self) -> FunctionResult:
        cfg = self.engine.cfg_of(self.func)
        solve(cfg, self._initial_env(), self._transfer, self._refine)
        return self.result

    def _initial_env(self) -> Env:
        """入口状态：每个形参带上符号来源；Flask 路由参数还带上真实来源。"""
        env = Env()
        first = 1 if self.func.has_self else 0
        for i, name in enumerate(self.func.params[first:], start=first):
            value = {Fact(Param(i), k): frozenset({CFG.ENTRY}) for k in self.rules.kinds}
            converter = (self.func.route_params or {}).get(name)
            if converter and converter not in self.rules.safe_converters:
                value |= self._new_source(self.func.node, f"路由参数 {name}")
            for fact in value:
                self.result.origins[(CFG.ENTRY, fact)] = None
            env.assign((name,), value)
        return env

    def _new_source(self, node: ast.AST, desc: str) -> Value:
        origin = Source(self.func.module.file, node.lineno, desc)
        value = {Fact(origin, k): frozenset({self.node}) for k in self.rules.kinds}
        for fact in value:
            self.result.origins.setdefault((self.node, fact), None)
        return value

    # ---- 语句的转移函数 ----

    def _transfer(self, node: Node, in_env: Env) -> Env:
        self.node = node.id
        env = in_env.copy()
        stmt = node.ast
        if node.kind in ("entry", "exit"):
            return env
        match stmt:
            case ast.Assign(targets=targets, value=value):
                result = self._eval(value, env)
                for target in targets:
                    self._assign(target, value, result, env)
            case ast.AnnAssign(target=target, value=value) if value is not None:
                self._assign(target, value, self._eval(value, env), env)
            case ast.AugAssign(target=target, value=value):
                both = join_values(self._eval(target, env), self._eval(value, env))
                self._assign(target, None, both, env)
            case ast.Expr(value=value):
                self._eval(value, env)
            case ast.Return(value=value) if value is not None:
                self._return(value, env)
            case ast.If(test=test) | ast.While(test=test) | ast.Assert(test=test):
                self._eval(test, env)
            case ast.For(target=target, iter=it) | ast.AsyncFor(target=target, iter=it):
                self._assign(target, None, self._eval(it, env), env)
            case ast.With(items=items) | ast.AsyncWith(items=items):
                for item in items:
                    value = self._eval(item.context_expr, env)
                    if item.optional_vars is not None:
                        self._assign(item.optional_vars, None, value, env)
            case ast.Match(subject=subject, cases=cases):
                value = self._eval(subject, env)
                for case in cases:
                    for p in ast.walk(case.pattern):
                        name = getattr(p, "name", None) or getattr(p, "rest", None)
                        if name:
                            env.weak_update((name,), self._define(value))
            case ast.Raise(exc=exc) if exc is not None:
                self._eval(exc, env)
            case ast.ExceptHandler(name=name) if name:
                env.kill((name,))
            case ast.Delete(targets=targets):
                for target in targets:
                    path = access_path(target)
                    if path:
                        env.kill(path)
        return env

    def _define(self, value: Value) -> Value:
        """当前结点用 value 定义了一个变量：记录定义-使用边，并把定义点换成当前结点。"""
        self._use(value)
        return {fact: frozenset({self.node}) for fact in value}

    def _use(self, value: Value) -> None:
        for fact, defs in value.items():
            self.result.edges.setdefault((self.node, fact), set()).update(defs - {self.node})

    def _assign(
        self, target: ast.expr, source: ast.expr | None, value: Value, env: Env
    ) -> None:
        """source 是右侧表达式；已知时可以按元素或按键赋值，精度更高。"""
        match target:
            case ast.Tuple(elts=targets) | ast.List(elts=targets):
                parts = source.elts if isinstance(source, (ast.Tuple, ast.List)) else []
                starred = any(isinstance(t, ast.Starred) for t in [*targets, *parts])
                if len(parts) == len(targets) and not starred:
                    values = [self._eval(p, env) for p in parts]  # 先全部求值，a, b = b, a 才正确
                    for t, p, v in zip(targets, parts, values, strict=True):
                        self._assign(t, p, v, env)
                else:
                    for t in targets:
                        self._assign(t, None, value, env)
            case ast.Starred(value=inner):
                self._assign(inner, None, value, env)
            case _:
                path = access_path(target)
                if path is None:  # d[k] = v：键未知，对整个容器做弱更新
                    base = access_path(getattr(target, "value", target))
                    if base:
                        env.weak_update(base, self._define(value))
                elif isinstance(source, ast.Dict) and len(path) < MAX_PATH:
                    pairs = zip(source.keys, source.values, strict=True)
                    items = [(k, self._eval(v, env)) for k, v in pairs]
                    env.kill(path)
                    for key, v in items:
                        known = isinstance(key, ast.Constant)
                        sub = path + (f"[{key.value!r}]",) if known else path
                        env.weak_update(sub, self._define(v))
                else:
                    env.assign(path, self._define(value))

    def _return(self, expr: ast.expr, env: Env) -> None:
        value = self._eval(expr, env)
        self._record_return(value)
        if self.func.route_params is None:
            return
        # Flask 视图返回字符串时，内容会作为 text/html 发给浏览器。
        is_tuple = isinstance(expr, ast.Tuple) and expr.elts
        body = expr.elts[0] if is_tuple else expr  # return body, status
        if not isinstance(body, (ast.Dict, ast.List, ast.ListComp, ast.DictComp)):
            site = self._site("xss", expr, "视图返回 HTML")
            self._hit(site, self._eval(body, env) if is_tuple else value)

    def _record_return(self, value: Value) -> None:
        self._use(value)
        for fact in value:
            self.result.returns.setdefault(fact, set()).add(self.node)

    # ---- 条件细化 ----

    def _refine(self, env: Env, cond: Cond) -> Env:
        if cond is None or not self.engine.options.guards:
            return env
        safe = self._validated_paths(*cond)
        if not safe:
            return env
        env = env.copy()
        for path in safe:
            env.kill(path)
        return env

    def _validated_paths(self, test: ast.expr, truth: bool) -> list[Path]:
        """test 的结果为 truth 时，哪些变量可以确认是安全的。"""
        checked: ast.expr | None = None
        match test:
            case ast.UnaryOp(op=ast.Not(), operand=operand):
                return self._validated_paths(operand, not truth)
            case ast.BoolOp(op=op, values=values) if isinstance(op, ast.And) == truth:
                # a and b 为真，或 a or b 为假：每个子条件的结果都是确定的
                return [p for v in values for p in self._validated_paths(v, truth)]
            case ast.Call(func=ast.Attribute(value=obj, attr=attr)) if truth:
                checked = obj if attr in self.rules.guards else None
            case ast.Compare(left=left, ops=[ast.In()], comparators=[allowed]) if truth:
                checked = left if self._is_allowlist(allowed) else None
            case ast.Compare(left=left, ops=[ast.NotIn()], comparators=[allowed]) if not truth:
                checked = left if self._is_allowlist(allowed) else None
            case ast.Compare(left=left, ops=[op], comparators=[ast.Constant()]) if (
                isinstance(op, ast.Eq if truth else ast.NotEq)
            ):
                checked = left
        path = access_path(checked) if checked is not None else None
        return [path] if path else []

    def _is_allowlist(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name):
            module = self.func.module
            return expr.id in module.constants and expr.id not in self.func.local_names
        return is_constant_collection(expr)

    # ---- 表达式求值 ----

    def _eval(self, expr: ast.AST | None, env: Env) -> Value:
        """计算表达式的抽象值，同时检查其中的函数调用。"""
        match expr:
            case None | ast.Constant():
                return {}
            case ast.Name():
                return env.read((expr.id,))
            case ast.Attribute(value=value) | ast.Subscript(value=value):
                if isinstance(expr, ast.Subscript):
                    self._eval(expr.slice, env)  # 下标只决定取哪个元素，本身不进入结果
                source = self._source_within(expr)
                if source is not None:
                    return self._new_source(source, ast.unparse(source))
                path = access_path(expr)
                return env.read(path) if path else self._eval(value, env)
            case ast.Call():
                return self._call(expr, env)
            case ast.Compare(left=left, comparators=others):
                for e in (left, *others):
                    self._eval(e, env)
                return {}
            case ast.UnaryOp(op=op, operand=operand):
                value = self._eval(operand, env)
                return {} if isinstance(op, ast.Not) else value
            case ast.IfExp(test=test, body=body, orelse=orelse):
                self._eval(test, env)
                return join_values(
                    self._eval(body, self._refine(env, (test, True))),
                    self._eval(orelse, self._refine(env, (test, False))),
                )
            case ast.NamedExpr(target=target, value=value):
                result = self._eval(value, env)
                self._assign(target, value, result, env)
                return result
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp() | ast.DictComp():
                return self._comprehension(expr, env)
            case ast.Lambda(body=body):
                return self._eval(body, env)
            case ast.Yield(value=value) | ast.YieldFrom(value=value):
                self._record_return(self._eval(value, env))
                return {}
            case _:
                # 拼接、f-string、列表、布尔运算、await 等：结果包含所有子表达式的污点
                children = ast.iter_child_nodes(expr)
                return join_values(*[self._eval(c, env) for c in children if _is_value(c)])

    def _source_within(self, expr: ast.expr) -> ast.expr | None:
        """在 ``request.files["f"].filename`` 这样的访问链中找出来源 ``request.files``。"""
        while isinstance(expr, (ast.Attribute, ast.Subscript)):
            if self.project.dotted_name(expr, self.func) in self.rules.sources:
                return expr
            expr = expr.value
        return None

    def _comprehension(self, expr, env: Env) -> Value:
        inner = env.copy()
        for gen in expr.generators:
            self._assign(gen.target, None, self._eval(gen.iter, inner), inner)
            for test in gen.ifs:
                self._eval(test, inner)
                inner = self._refine(inner, (test, True))
        if isinstance(expr, ast.DictComp):
            return join_values(self._eval(expr.key, inner), self._eval(expr.value, inner))
        return self._eval(expr.elt, inner)

    # ---- 函数调用 ----

    def _call(self, call: ast.Call, env: Env) -> Value:
        callee = call.func
        is_method = isinstance(callee, ast.Attribute)
        name = self.project.dotted_name(callee, self.func)
        if name is None:  # 例如 get_db().execute：对象未知，只保留方法名供通配符匹配
            name = f"?.{callee.attr}" if is_method else "?"
        if name in self.rules.sources:  # request.get_json()
            return self._new_source(call, ast.unparse(callee))

        receiver = self._eval(callee.value if is_method else callee, env)
        args = [self._eval(a, env) for a in call.args]
        kwargs = [(k.arg, self._eval(k.value, env)) for k in call.keywords]
        everything = join_values(receiver, *args, *(v for _, v in kwargs))

        sinks = self.rules.sinks_for(name)
        for rule in sinks:
            if rule.when and not self._holds(rule.when, call):
                continue
            if rule.unless and self._holds(rule.unless, call):
                continue
            checked = [v for i, v in enumerate(args) if i in rule.args]
            checked += [v for k, v in kwargs if k in rule.args]
            self._hit(self._site(rule.kind, call, _short(callee)), join_values(*checked))
        if sinks:
            return everything if any(r.returns_taint for r in sinks) else {}

        sanitizers = [
            r for r in self.rules.sanitizers_for(name)
            if r.when is None or self._holds(r.when, call)
        ]
        if sanitizers:
            for rule in sanitizers:
                everything = drop_kinds(everything, self.rules.expand(rule.kinds))
            return everything

        if self.engine.options.summaries:
            target = self.project.resolve_call(callee, self.func)
            if target is not None:
                func, offset = target
                result = self._apply_summary(func, offset, call, args, kwargs)
                # 构造函数没有返回值，把实参的污点算到新对象上
                return everything if func.node.name == "__init__" else result

        if is_method and callee.attr in self.rules.mutators:
            path = access_path(callee.value)
            stored = join_values(*args, *(v for _, v in kwargs))
            if path and stored:
                env.weak_update(path, self._define(stored))
        # 没有模型的库函数：保守地认为所有输入都会流到返回值
        return everything

    def _apply_summary(self, func: Function, offset: int, call, args, kwargs) -> Value:
        callee = func.qual
        self.engine.callers[callee].add(self.func.qual)
        summary = self.engine.summaries[callee]
        bound = self._bind(func, offset, call, args, kwargs)

        result: Value = {}
        for inner in summary.returns:
            if isinstance(inner.origin, Source):
                result = join_values(result, {inner: frozenset({self.node})})
                self.result.origins.setdefault((self.node, inner), Via(callee, inner))
                continue
            for fact, defs in bound.get(inner.origin.index, {}).items():
                if fact.kind == inner.kind:
                    result = join_values(result, {fact: defs})
                    self.result.passes.setdefault((self.node, fact), Via(callee, inner))
        for index, site in summary.sinks:
            self._hit(site, bound.get(index, {}), Via(callee, Fact(Param(index), site.kind)))
        return result

    def _bind(self, func: Function, offset: int, call, args, kwargs) -> dict[int, Value]:
        """实参与形参的对应关系：形参下标 -> 抽象值。"""
        bound: dict[int, Value] = {}

        def give(index: int | None, value: Value) -> None:
            if index is not None:
                bound[index] = join_values(bound.get(index, {}), value)

        everywhere = [i for i in range(offset, len(func.params))]
        unpacked = False
        for i, (node, value) in enumerate(zip(call.args, args, strict=True), offset):
            unpacked = unpacked or isinstance(node, ast.Starred)
            if unpacked:  # f(*xs)：不知道对应哪个形参，全部加上
                for index in everywhere:
                    give(index, value)
            else:
                give(i if i < func.positional else func.vararg, value)
        for key, value in kwargs:
            if key is None:  # f(**options)
                for index in everywhere:
                    give(index, value)
            else:
                give(func.params.index(key) if key in func.params else func.kwarg, value)
        return bound

    def _holds(self, cond: Condition, call: ast.Call) -> bool:
        """某个实参是否取条件中列出的值。"""
        actual = next((k.value for k in call.keywords if k.arg == cond.name), None)
        if actual is None and cond.pos is not None and cond.pos < len(call.args):
            actual = call.args[cond.pos]
        if actual is None:
            return False
        if isinstance(actual, ast.Constant):
            return str(actual.value).split(";")[0].strip() in cond.values
        return self.project.dotted_name(actual, self.func) in cond.values

    def _site(self, kind: str, node: ast.AST, desc: str) -> SinkSite:
        return SinkSite(self.func.module.file, node.lineno, kind, desc)

    def _hit(self, site: SinkSite, value: Value, via: Via | None = None) -> None:
        dangerous = {f: d for f, d in value.items() if f.kind == site.kind}
        self._use(dangerous)
        for fact in dangerous:
            self.result.hits.setdefault((fact, site), (self.node, via))


def _is_value(node: ast.AST) -> bool:
    return isinstance(node, (ast.expr, ast.keyword))


def _short(expr: ast.expr, limit: int = 40) -> str:
    text = " ".join(ast.unparse(expr).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"
