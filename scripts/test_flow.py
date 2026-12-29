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

    def test_short_circuit_writes(self):
        source = """if (s && s->refs.fetch_sub(1) == 1) {}
        if (argc < 2 || !fs::mkdir(path)) {}
        if (argc < 2 || !fs::unlink(path)) {}
        if (address && !copy_to_user(address, buffer, bytes)) {}
        if (requested && !table->set_limit(value)) {}
        if ((value = next()) && value > 0) {}
        if (limit && --count) {}
        while (done < budget && evict_one(target)) {}
        KASSERT(journal::replay() == 0 && stats().ok, "invalid replay");
        """
        self.assertEqual(list(violations(source)), list(range(1, 10)))

    def test_prerequisite_and_single_effect(self):
        source = """if (s && s->refs.load() == 1) {}
        if (a == b || a >= b) {}
        if (value != 0 && value <= 3) {}
        if (!fs::mkdir(path)) {}
        if (a && same("copy_to_user(", text)) {}
        for (auto i = 0; i < count && ready; ++i) {}
        """
        self.assertEqual(list(violations(source)), [])
