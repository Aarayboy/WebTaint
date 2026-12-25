import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from webtaint.cli import main
from webtaint.rules import RuleError, Rules

ROOT = Path(__file__).resolve().parent.parent
VULNERABLE = "import os\nfrom flask import request\nos.system(request.args['x']){mark}\n"


class CLIFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def write(self, name: str, text: str) -> str:
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()


class CLITest(CLIFixture):
    def test_exit_codes(self):
        bad = self.write("bad.py", VULNERABLE.format(mark=""))
        good = self.write("good.py", "print(1)\n")
        self.assertEqual(self.run_cli(bad)[0], 1)
        self.assertEqual(self.run_cli(good)[0], 0)
        code, _, err = self.run_cli(str(self.dir / "missing"))
        self.assertEqual(code, 2)
        self.assertIn("找不到", err)

    def test_json_output(self):
        file = self.write("bad.py", VULNERABLE.format(mark=""))
        data = json.loads(self.run_cli(file, "--format", "json")[1])
        self.assertEqual(data["findings"][0]["cwe"], "CWE-78")
        self.assertEqual(data["findings"][0]["line"], 3)

    def test_ignore_comment(self):
        file = self.write("bad.py", VULNERABLE.format(mark="  # webtaint: ignore"))
        self.assertEqual(self.run_cli(file)[0], 0)

    def test_unparsable_file_is_reported_and_skipped(self):
        self.write("py2.py", "print 'hello'\n")
        self.write("bad.py", VULNERABLE.format(mark=""))
        code, out, _ = self.run_cli(str(self.dir))
        self.assertEqual(code, 1)
        self.assertIn("跳过 1 个无法解析的文件", out)

    def test_custom_rules(self):
        file = self.write(
            "app.py",
            "import requests\nfrom flask import request\n"
            "requests.get(request.args['url'])\nrequests.get(str(int(request.args['id'])))\n",
        )
        self.assertEqual(self.run_cli(file)[0], 0)
        rules = str(ROOT / "examples" / "ssrf_rules.toml")
        code, out, _ = self.run_cli(file, "--rules", rules)
        self.assertEqual(code, 1)
        self.assertEqual(out.count("[服务端请求伪造]"), 1)

    def test_invalid_rules(self):
        for text in ("[[sinks", '[[sinks]]\nkind = "nope"\nnames = []\nargs = []\n',
                     '[[sinks]]\nkind = "sqli"\n'):
            with self.subTest(text), self.assertRaises(RuleError):
                Rules.load(self.write("rules.toml", text))


if __name__ == "__main__":
    unittest.main()
