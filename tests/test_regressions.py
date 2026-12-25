import ast
import json
from pathlib import Path

from webtaint.cli import analyze
from webtaint.project import Project
from webtaint.report import MAX_CALL_DEPTH

from .test_cli import VULNERABLE, CLIFixture


class RegressionTest(CLIFixture):
    def test_same_module_in_two_roots(self):
        roots = [self.dir / name for name in ("left", "right")]
        for root in roots:
            root.mkdir()
            (root / "app.py").write_text(VULNERABLE.format(mark=""))
        a, b = map(str, roots)
        first, stats = analyze([a, b])
        second, other = analyze([b, a])
        self.assertEqual((stats["files"], other["files"]), (2, 2))
        self.assertEqual(first, second)
        self.assertEqual({f.file for f in first}, {(r / "app.py").as_posix() for r in roots})
        _, overlap = analyze([a, str(roots[0] / "app.py"), a])
        self.assertEqual(overlap["files"], 1)

    def test_local_imports_and_ambiguous_fallback(self):
        for root in ("left", "right", "third"):
            base = self.dir / root
            base.mkdir()
            (base / "app.py").write_text("import helper\ndef f(): return helper.run()\n")
            if root != "third":
                (base / "helper.py").write_text("def run(): pass\n")
        project = Project.from_paths([str(p) for p in self.dir.iterdir()])
        self.assertEqual(len(project.functions), 10)
        for module in project.by_name["app"]:
            caller = module.functions["f"]
            call = ast.parse("helper.run()", mode="eval").body
            target = project.resolve_call(call.func, caller)
            if module.root.name == "third":
                self.assertIsNone(target)
            else:
                self.assertEqual(target[0].module.root, module.root)

    def test_package_and_module_share_name(self):
        self.write("m.py", "def f(): pass\n")
        (self.dir / "m").mkdir()
        self.write("m/__init__.py", "def f(): pass\n")
        self.write("client.py", "import m\ndef call(): return m.f()\n")
        project = Project.from_paths([str(self.dir)])
        self.assertEqual(len(project.modules), 3)
        self.assertEqual(len(project.by_name["m"]), 2)
        self.assertEqual(len(project.functions), 6)
        caller = project.by_name["client"][0].functions["call"]
        self.assertIsNone(project.resolve_call(ast.parse("m.f()", mode="eval").body.func, caller))
        for module in project.by_name["m"]:
            local = module.functions["f"]
            self.assertIs(project.resolve_call(ast.Name(id="f"), local)[0], local)

    def test_deep_expression_does_not_drop_neighbor(self):
        # 保持在解析器的深度上限以内，在函数求值时触发递归保护。
        expr = " + ".join(["'x'"] * 1200)
        file = self.write("deep.py", f"def deep(): return {expr}\ndef normal(): return 1\n")
        code, out, _ = self.run_cli(file, "--format", "json")
        self.assertEqual(code, 0)
        stats = json.loads(out)["stats"]
        self.assertEqual((stats["files"], stats["functions"]), (1, 1))
        self.assertEqual(stats["skipped_functions"], [
            [Path(file).as_posix(), "deep", "RecursionError"]
        ])
        self.assertIn("跳过函数", self.run_cli(file)[1])

    def test_bad_rule_types(self):
        file = self.write("ok.py", "pass\n")
        sink = '[[sinks]]\nkind = "code"\nnames = ["eval"]\nargs = [0]\n'
        for text in (
            "kinds = 1", '[kinds.demo]\ntitle = 1\ncwe = "x"', "sinks = 1",
            '[sources]\nnames = "request"', '[[sanitizers]]\nnames = ["f"]\nkinds = "*"',
            sink.replace('["eval"]', '"eval"'), sink.replace("[0]", "[true]"),
            sink.replace("[0]", "[-1]"), sink + 'returns_taint = "yes"',
            sink + 'when = {name="x", values="v"}',
            sink + 'unless = {name="x", pos=false, values=["v"]}',
            '[misc]\nguards = [1]', '[sources]\nrequest_attributes = 1',
        ):
            with self.subTest(rule=text):
                rules = self.write("bad.toml", text)
                code, _, err = self.run_cli(file, "--rules", rules)
                self.assertEqual(code, 2)
                self.assertIn("bad.toml", err)

    def test_empty_invalid_and_excluded_inputs(self):
        code, _, err = self.run_cli(str(self.dir))
        self.assertEqual(code, 2)
        self.assertIn("目录为空", err)
        self.write("broken.py", "def f(")
        code, out, err = self.run_cli(str(self.dir), "--format", "json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["stats"]["files"], 0)
        self.assertIn("无法解析", err)
        self.assertEqual(self.run_cli(str(self.dir), "--exclude", "broken.py")[0], 2)

    def test_call_depth_boundary(self):
        marker = f"调用超过 {MAX_CALL_DEPTH} 层，已省略"
        for depth in (MAX_CALL_DEPTH, MAX_CALL_DEPTH + 1):
            for returns in (False, True):
                with self.subTest(depth=depth, returns=returns):
                    lines = ["import os", "from flask import request"]
                    for i in range(depth - 1):
                        lines.append(f"def f{i}(x): return f{i+1}(x)")
                    end = "x" if returns else "os.system(x)"
                    lines.append(f"def f{depth-1}(x): return {end}")
                    start = "f0(request.args['x'])"
                    lines.append(f"os.system({start})" if returns else start)
                    file = self.write("chain.py", "\n".join(lines))
                    for fmt in ("text", "json"):
                        code, out, _ = self.run_cli(file, "--format", fmt)
                        self.assertEqual(code, 1)
                        self.assertEqual(out.count(marker), int(depth > MAX_CALL_DEPTH))
