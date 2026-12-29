import unittest

from check_flow import violations


class TestFlow(unittest.TestCase):
    def test_nested_and_multiline(self):
        source = "if (a &&\n    (b || check(c, d))) {}\nwhile (x || y || z) {}"
        self.assertEqual(list(violations(source)), [1, 3])

    def test_comments_literals_and_operators(self):
        source = """// if (a && b && c)
        if (tag == ')' && test("&& ||")) {}
        if (mask & ready /* || */ && limit > 1'000) {}
        while (a || b) {}
        """
        self.assertEqual(list(violations(source)), [])

    def test_loop_condition_and_assert(self):
        source = """for (auto i=0; i<n && b && c; ++i) {}
        for (auto&& item : items) {}
        KASSERT(probe(x, y) && b && c, "message");
        KASSERT(a && b, "text && text");
        """
        self.assertEqual(list(violations(source)), [1, 3])
