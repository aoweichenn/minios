"""Regression tests for the WAL contention serial report."""

import unittest

from test_sqlite_stress import MINIOS_TEST_SQLITE_STRESS_ROUNDS as ROUNDS, summarize


class StressReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = "".join(f"[sqlite-stress] round={i} acquire_us={ROUNDS - i}\n" for i in range(ROUNDS))
        cls.verified = f"[sqlite-stress] verify value={2 * ROUNDS} ok\n"
        cls.writers = "".join(
            f"[sqlite-fair] writer={i} commits={count} busy={i} max_gap=10 max_wait_us={i + 1}\n"
            for i, count in enumerate((2048, 4096, 2048))
        )
        cls.fair = "[sqlite-fair] verify value=8192 ok\n"
        cls.exited = "[sqlite-stress] exit=0\n"
        cls.complete = cls.samples + cls.verified + cls.writers + cls.fair + cls.exited

    def test_nearest_rank(self):
        result = summarize(self.complete)
        self.assertEqual((result["p50_us"], result["p99_us"], result["max_us"]), (4096, 8111, 8192))
        self.assertEqual(result["commits"], [2048, 4096, 2048])
        self.assertAlmostEqual(result["jain"], 8 / 9)
        self.assertEqual(result["busy"], [0, 1, 2])
        self.assertEqual(result["max_gap"], [10, 10, 10])
        self.assertEqual(result["max_wait_us"], [1, 2, 3])

    def test_missing_duplicate_and_malformed_sample(self):
        for replacement in ("round=3", "round=1", "round=-2"):
            with self.subTest(replacement=replacement), self.assertRaises(RuntimeError):
                summarize(self.complete.replace("round=2 ", replacement + " ", 1))

    def test_writer_identity_progress_totals_and_contention(self):
        for old, new in (("writer=1", "writer=0"), ("writer=2", "writer=3"), ("commits=4096", "commits=4095"),
                         ("max_gap=10", "max_gap=8192"), ("busy=1", "busy=-1"),
                         ("[sqlite-fair] verify value=8192", "[sqlite-fair] verify value=8191")):
            with self.subTest(field=old), self.assertRaises(RuntimeError):
                summarize(self.complete.replace(old, new))
        with self.assertRaises(RuntimeError):
            summarize(self.complete.replace("commits=2048", "commits=0", 1).replace("commits=4096", "commits=6144"))
        with self.assertRaises(RuntimeError):
            summarize(self.complete.replace("busy=1", "busy=0").replace("busy=2", "busy=0"))

    def test_requires_exact_final_value_then_clean_exit(self):
        valid = self.verified + self.writers + self.fair
        for suffix in (self.exited, self.verified, self.exited + valid, self.verified + self.exited,
                       self.writers + self.verified + self.fair + self.exited,
                       valid.replace("value=", "value=1") + self.exited, valid + self.exited + "PANIC\n",
                       valid + self.exited * 2, valid + self.exited + self.writers):
            with self.subTest(suffix=suffix), self.assertRaises(RuntimeError):
                summarize(self.samples + suffix)
