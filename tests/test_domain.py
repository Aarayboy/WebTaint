import unittest

from webtaint.domain import Env, Fact, Param, drop_kinds, join_values

A = {Fact(Param(0), "sqli"): frozenset({1})}
B = {Fact(Param(1), "cmdi"): frozenset({2})}
C = {Fact(Param(0), "sqli"): frozenset({3})}


class JoinTest(unittest.TestCase):
    def test_join_is_a_semilattice(self):
        self.assertEqual(join_values(A, A), A)
        self.assertEqual(join_values(A, B), join_values(B, A))
        self.assertEqual(join_values(join_values(A, B), C), join_values(A, join_values(B, C)))
        self.assertEqual(join_values(A, {}), A)

    def test_same_fact_merges_definitions(self):
        self.assertEqual(join_values(A, C), {Fact(Param(0), "sqli"): frozenset({1, 3})})

    def test_drop_kinds_removes_only_given_kinds(self):
        self.assertEqual(drop_kinds(join_values(A, B), frozenset({"sqli"})), B)


class EnvTest(unittest.TestCase):
    def test_strong_update_replaces_sub_paths(self):
        env = Env({("a", ".b"): A})
        env.assign(("a",), B)
        self.assertEqual(env.read(("a", ".b")), B)

    def test_reading_parent_includes_children_but_not_siblings(self):
        env = Env({("a", ".b"): A})
        self.assertEqual(env.read(("a",)), A)
        self.assertEqual(env.read(("a", ".c")), {})

    def test_weak_update_keeps_old_value(self):
        env = Env({("a",): A})
        env.weak_update(("a",), B)
        self.assertEqual(env.read(("a",)), join_values(A, B))

    def test_too_deep_path_is_truncated_and_weak(self):
        env = Env()
        env.assign(("a", ".b", ".c", ".d"), A)
        env.assign(("a", ".b", ".c", ".e"), {})
        self.assertEqual(env.read(("a", ".b", ".c", ".d")), A)

    def test_join_does_not_change_operands(self):
        left, right = Env({("x",): A}), Env({("x",): B})
        self.assertEqual(left.join(right).read(("x",)), join_values(A, B))
        self.assertEqual(left.read(("x",)), A)


if __name__ == "__main__":
    unittest.main()
