"""Python 构造输入，在宿主机编译真实区间表和元数据规划器，无须仿真或分配大块内存。"""
import os
from pathlib import Path
import random
import subprocess
import tempfile
import unittest

MINIOS_TEST_LAYOUT_DRIVER_SOURCE = r"""
#include <iostream>
#include <mm/detail/page_plan.hpp>

namespace {
bool read_map(mm::MemoryMap& map) {
    usize count{};
    std::cin >> count;
    for (usize i = 0; i < count; ++i) {
        mm::Range range{};
        std::cin >> range.start >> range.end;
        if (!map.add(range.start, range.end)) {
            return false;
        }
    }
    return std::cin.good();
}

void print_map(const mm::MemoryMap& map) {
    for (usize i = 0; i < map.count; ++i) {
        std::cout << ' ' << map.ranges[i].start << ' ' << map.ranges[i].end;
    }
    std::cout << '\n';
}

void exercise_map() {
    mm::MemoryMap map{};
    char operation{};
    mm::Range input{};
    while (std::cin >> operation >> input.start >> input.end) {
        bool changed = false;
        if (operation == '+') {
            changed = map.add(input.start, input.end);
        } else {
            changed = map.exclude(input.start, input.end);
        }
        std::cout << changed;
        print_map(map);
    }
}

void exercise_plan(paddr_t kernel_end) {
    mm::MemoryLayout layout{};
    if (!read_map(layout.ram)) {
        return;
    }
    if (!read_map(layout.usable)) {
        return;
    }
    mm::detail::PagePlan plan{};
    const auto error = mm::detail::plan_pages(layout, kernel_end, plan);
    using mm::detail::PlanError;
    switch (error) {
        case PlanError::MINIOS_MM_PLAN_BUILD_SUCCESS: { break; }
        case PlanError::MINIOS_MM_PLAN_INVALID_KERNEL: { std::cout << "kernel"; return; }
        case PlanError::MINIOS_MM_PLAN_INVALID_RANGE: { std::cout << "range"; return; }
        case PlanError::MINIOS_MM_PLAN_MISSING_STORAGE: { std::cout << "storage"; return; }
        case PlanError::MINIOS_MM_PLAN_NO_FREE_PAGES: { std::cout << "empty"; return; }
    }
    std::cout << plan.metadata_bytes;
    print_map(plan.available);
    std::cout << layout.usable.size_bytes();
    print_map(layout.usable);
}
}  // namespace

int main() {
    paddr_t kernel_end{};
    std::cin >> kernel_end;
    if (kernel_end == 0) {
        exercise_map();
    } else {
        exercise_plan(kernel_end);
    }
}
"""


class TestMemoryLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.driver = Path(directory.name) / "layout"
        root = Path(__file__).resolve().parents[1]
        compile_driver = [
            os.getenv("HOST_CXX", "clang++"), "-std=c++20", "-Werror", "-Wall", "-Wextra",
            "-Wpedantic", "-Ikernel/include", "kernel/src/mm/memory_map.cpp", "kernel/src/mm/page_plan.cpp",
            "-x", "c++", "-", "-o", cls.driver,
        ]
        subprocess.run(compile_driver, cwd=root, input=MINIOS_TEST_LAYOUT_DRIVER_SOURCE, text=True, check=True)

    def run_driver(self, data):
        return subprocess.check_output([self.driver], input=data, text=True, timeout=5).splitlines()

    def plan(self, ram, usable, kernel_end):
        words = [kernel_end]
        for intervals in (ram, usable):
            words.append(len(intervals))
            for start, end in intervals:
                words.extend((start, end))
        return self.run_driver(" ".join(map(str, words)) + "\n")

    def test_two_banks_separated_by_124_gib(self):
        gib = 1 << 30
        mib = 1 << 20
        ram = [(2*gib, 3*gib), (127*gib, 128*gib)]
        kernel_end = 2*gib + 4*mib
        # 每段 1 GiB RAM 需要 12 MiB 描述符。任何一个候选区间都放不下整张 24 MiB 表。
        available = [(kernel_end, kernel_end + 16*mib), (127*gib, 127*gib + 16*mib)]
        plan, original = self.plan(ram, available, kernel_end)
        self.assertEqual(list(map(int, plan.split())), [
            24*mib, kernel_end + 12*mib, kernel_end + 16*mib, 127*gib + 12*mib, 127*gib + 16*mib,
        ])
        self.assertEqual(list(map(int, original.split())), [32*mib, *available[0], *available[1]])

    def test_reject_bad_kernel_and_inconsistent_candidates(self):
        ram = [(0x1000, 0x4000), (0x8000, 0xC000)]
        self.assertEqual(self.plan(ram, ram, 0x5000), ["kernel"])
        self.assertEqual(self.plan(ram, ram, 0x2001), ["kernel"])
        self.assertEqual(self.plan(ram, [(0x3000, 0x9000)], 0x2000), ["range"])

    def test_missing_storage_and_no_remaining_page(self):
        self.assertEqual(self.plan([(0x1000, 0x200000)], [(0x1000, 0x3000)], 0x2000), ["storage"])
        self.assertEqual(self.plan([(0x1000, 0x3000)], [(0x1000, 0x3000)], 0x2000), ["empty"])

    def test_all_failures_preserve_the_original_map(self):
        commands = [f"+ {i*16384} {i*16384+12288}" for i in range(32)]
        # 第 33 段、拆分溢出、非对齐及空区间。
        invalid = ["+ 524288 528384", "- 4096 8192", "+ 1 4096", "- 8192 8192"]
        rows = self.run_driver("0\n" + "\n".join(commands + invalid))
        self.assertEqual(len(rows), len(commands) + len(invalid))
        self.assertEqual(rows[31][0], "1")
        for row in rows[32:]:
            self.assertEqual(row, "0" + rows[31][1:])

    def test_intervals_match_independent_page_set(self):
        rng = random.Random(20261229)
        present = set()
        operations = []
        expected = []
        page = 4096
        for _ in range(400):
            start, end = sorted(rng.sample(range(65), 2))
            operation = rng.choice("+-")
            operations.append(f"{operation} {start*page} {end*page}")
            if operation == "+":
                present.update(range(start, end))
            else:
                present.difference_update(range(start, end))
            # 用相邻页的存在性变化重建边界，独立于被测实现的区间合并算法。
            edges = [i*page for i in range(65) if (i in present) != (i-1 in present)]
            expected.append([1, *edges])
        rows = self.run_driver("0\n" + "\n".join(operations))
        self.assertEqual([list(map(int, row.split())) for row in rows], expected)
