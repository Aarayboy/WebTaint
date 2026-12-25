import ast
import unittest
from textwrap import dedent

from webtaint.cfg import CFG, CFGBuilder


def lines_reaching(source: str) -> dict[int, set[int]]:
    """行号 -> 直接后继的行号；0 表示函数出口。"""
    cfg = CFGBuilder().build_function(None, ast.parse(dedent(source)).body)
    line = {n.id: n.line for n in cfg.nodes}
    line[CFG.EXIT] = 0
    line[CFG.ENTRY] = -1
    result: dict[int, set[int]] = {}
    for node in cfg.nodes:
        result.setdefault(line[node.id], set()).update(line[s] for s, _ in node.succs)
    return result


class CFGTest(unittest.TestCase):
    def test_if_without_else(self):
        g = lines_reaching("if a:\n    b\nc")
        self.assertEqual(g[1], {2, 3})
        self.assertEqual(g[2], {3})

    def test_loop_with_break_continue_else(self):
        g = lines_reaching(
            """\
            while a:
                if b:
                    break
                if c:
                    continue
                d
            else:
                e
            f"""
        )
        self.assertEqual(g[1], {2, 8})
        self.assertEqual(g[3], {9})  # break 跳过 else
        self.assertEqual(g[5], {1})
        self.assertEqual(g[6], {1})
        self.assertEqual(g[8], {9})

    def test_endless_loop_only_leaves_by_break(self):
        g = lines_reaching("while True:\n    if a:\n        break\nb")
        self.assertEqual(g[1], {2})
        self.assertEqual(g[3], {4})

    def test_exception_edges(self):
        g = lines_reaching("a\ntry:\n    b\n    c\nexcept E:\n    d\ne")
        self.assertEqual(g[1], {3, 5})  # 第一条语句执行前的状态也会到达处理分支
        self.assertEqual(g[3], {4, 5})
        self.assertEqual(g[4], {5, 7})
        self.assertEqual(g[6], {7})

    def test_finally_runs_after_return(self):
        g = lines_reaching("try:\n    return a\nfinally:\n    b\nc")
        self.assertIn(4, g[2])
        self.assertIn(0, g[4])

    def test_condition_labels(self):
        cfg = CFGBuilder().build_function(None, ast.parse("if a:\n    b\nelse:\n    c").body)
        test = next(n for n in cfg.nodes if n.kind == "test")
        self.assertEqual([cond[1] for _, cond in test.succs], [True, False])


if __name__ == "__main__":
    unittest.main()
