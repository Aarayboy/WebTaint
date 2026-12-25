import tempfile
import unittest
from pathlib import Path
from textwrap import dedent

from benchmark.run import CASES, expected
from webtaint.analysis import FunctionAnalyzer
from webtaint.cli import analyze
from webtaint.domain import Fact, Param
from webtaint.solver import solve

from .helpers import RULES, build, kinds, scan


class BenchmarkTest(unittest.TestCase):
    def test_cases(self):
        """除 limit_ 开头的已知局限外，每个用例的报告都应与标注完全一致。"""
        for file in sorted(CASES.glob("*.py")):
            if file.stem.startswith("limit_"):
                continue
            with self.subTest(file.stem):
                findings, _ = analyze([str(file)], RULES)
                self.assertEqual({(f.line, f.kind) for f in findings}, expected(file))


class FixpointTest(unittest.TestCase):
    def test_solution_satisfies_all_equations(self):
        """求出的解应满足每条边上的数据流约束：细化后的输出 ⊑ 后继的输入。"""
        for file in sorted(CASES.glob("*.py")):
            engine = build(file.read_text(encoding="utf-8"))
            for func in engine.project.functions.values():
                a = FunctionAnalyzer(func, engine)
                cfg = engine.cfg_of(func)
                states = solve(cfg, a._initial_env(), a._transfer, a._refine)
                for node_id, state in states.items():
                    out = a._transfer(cfg.nodes[node_id], state)
                    for succ, cond in cfg.nodes[node_id].succs:
                        with self.subTest(file=file.stem, func=func.qual, edge=(node_id, succ)):
                            self.assertEqual(states[succ].join(a._refine(out, cond)), states[succ])


class SummaryTest(unittest.TestCase):
    def test_summary_separates_kinds(self):
        engine = build(
            """
            import shlex
            def f(a, b):
                return shlex.quote(a)
            """
        )
        returns = engine.summaries["app:f"].returns
        self.assertNotIn(Fact(Param(0), "cmdi"), returns)
        self.assertIn(Fact(Param(0), "sqli"), returns)
        self.assertFalse(any(f.origin == Param(1) for f in returns))

    def test_mutual_recursion_terminates(self):
        found = scan(
            """
            import os
            from flask import request
            def ping(x, n):
                return x if n == 0 else pong(x, n - 1)
            def pong(x, n):
                return ping(x + "!", n)
            def view():
                os.system(pong(request.args["x"], 5))
            """
        )
        self.assertEqual([f.line for f in found], [9])

    def test_argument_binding(self):
        template = """
            import os
            from flask import request
            def run(cmd, *rest, label="", **extra):
                os.system({used})
            def view():
                t = request.args["x"]
                run({args})
            """
        for used, args, expect in [
            ("cmd", "t", True),
            ("cmd", "'ls', t", False),
            ("rest[0]", "'ls', t", True),
            ("label", "'ls', label=t", True),
            ("label", "'ls', other=t", False),
            ("extra['other']", "'ls', other=t", True),
            ("cmd", "*[t]", True),
            ("label", "'ls', **{'label': t}", True),
        ]:
            with self.subTest(used=used, args=args):
                source = template.replace("{used}", used).replace("{args}", args)
                self.assertEqual(kinds(source), ["cmdi"] if expect else [])

    def test_inherited_and_class_methods(self):
        self.assertEqual(
            kinds(
                """
                import os
                from flask import request
                class Base:
                    def run(self, cmd):
                        os.system(cmd)
                class Job(Base):
                    @classmethod
                    def start(cls, cmd):
                        cls().run(cmd)
                    def go(self, cmd):
                        self.run(cmd)
                def view():
                    job = Job()
                    job.go(request.args["x"])
                """
            ),
            ["cmdi"],
        )


class PrecisionTest(unittest.TestCase):
    def snippet(self, body: str) -> list[str]:
        head = "import os\nfrom flask import request\ndef view():\n"
        return kinds(head + "".join(f"    {line}\n" for line in dedent(body).splitlines()))

    def test_typed_query_parameter(self):
        self.assertEqual(self.snippet("os.system(str(request.args.get('n', 1, type=int)))"), [])
        self.assertEqual(self.snippet("os.system(request.args.get('n', type=str))"), ["cmdi"])

    def test_nested_source_access(self):
        self.assertEqual(self.snippet("os.system(request.files['f'].filename)"), ["cmdi"])

    def test_tainted_index_does_not_taint_element(self):
        self.assertEqual(self.snippet("os.system({'a': 'ls'}[request.args['k']])"), [])

    def test_swap(self):
        self.assertEqual(
            self.snippet("a, b = request.args['x'], 'ls'\na, b = b, a\nos.system(a)"), []
        )

    def test_comprehension_filter(self):
        body = "xs = [x for x in request.args.values() if {test}]\nos.system(' '.join(xs))"
        self.assertEqual(self.snippet(body.replace("{test}", "x.isdigit()")), [])
        self.assertEqual(self.snippet(body.replace("{test}", "x")), ["cmdi"])

    def test_local_variable_shadows_import(self):
        self.assertEqual(self.snippet("os = Fake()\nos.system(request.args['x'])"), [])

    def test_match_statement(self):
        body = "match request.json:\n    case {'cmd': cmd}:\n        os.system(cmd)"
        self.assertEqual(self.snippet(body), ["cmdi"])


class PackageTest(unittest.TestCase):
    def test_cross_module_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp, "site")
            pkg.mkdir()
            (pkg / "__init__.py").write_text("from .shell import run\n")
            (pkg / "shell.py").write_text("import os\n\ndef run(cmd):\n    os.system(cmd)\n")
            (pkg / "views.py").write_text(
                "from flask import request\nfrom . import run\n\n"
                "def view():\n    c = request.args['c']\n    run('ping ' + c)\n"
            )
            findings, _ = analyze([tmp], RULES)
        self.assertEqual(len(findings), 1)
        steps = [(Path(s.file).name, s.line) for s in findings[0].trace]
        self.assertEqual(
            steps, [("views.py", 5), ("views.py", 6), ("shell.py", 3), ("shell.py", 4)]
        )

    def test_trace_has_no_repeated_section(self):
        """函数既返回参数又在内部使用参数时，路径里只应进入一次。"""
        found = scan(
            """
            import os
            from flask import request
            def run(cmd):
                os.system(cmd)
                return cmd
            def view():
                run(request.args["c"])
            """
        )
        self.assertEqual([s.line for s in found[0].trace], [8, 4, 5])


if __name__ == "__main__":
    unittest.main()
