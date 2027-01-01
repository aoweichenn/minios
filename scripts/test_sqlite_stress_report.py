"""Regression tests for the WAL contention serial report."""

import unittest

from test_sqlite_stress import MINIOS_TEST_SQLITE_STRESS_ROUNDS as ROUNDS, summarize


class StressReportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = "".join(f"[sqlite-stress] round={i} acquire_us={ROUNDS - i}\n" for i in range(ROUNDS))
        cls.verified = f"[sqlite-stress] verify value={2 * ROUNDS} ok\n"
        cls.exited = "[sqlite-stress] exit=0\n"

    def test_nearest_rank(self):
        result = summarize(self.samples + self.verified + self.exited)
        self.assertEqual(result, {"p50_us": 4096, "p99_us": 8111, "max_us": 8192})

    def test_missing_duplicate_and_malformed_sample(self):
        for replacement in ("round=3", "round=1", "round=-2"):
            with self.subTest(replacement=replacement), self.assertRaises(RuntimeError):
                summarize(self.samples.replace("round=2 ", replacement + " ", 1) + self.verified + self.exited)

    def test_requires_exact_final_value_then_clean_exit(self):
        for suffix in (self.exited, self.verified, self.exited + self.verified,
                       self.verified.replace("value=", "value=1") + self.exited,
                       self.verified + self.exited + "PANIC\n", self.verified + self.exited * 2):
            with self.subTest(suffix=suffix), self.assertRaises(RuntimeError):
                summarize(self.samples + suffix)
