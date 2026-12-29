#!/usr/bin/env python3
"""Chapter 5. Control interleavings in a temporary lesson-03 guest."""
import argparse
import shutil

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import replace, snapshot


def experiment(harts, repeat):
    with snapshot("03") as d:
        for name in ("cores.hpp", "probes.hpp"):
            shutil.copy(MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/smp" / name, d / "kernel/lib/include" / name)
        main = d / "kernel/init/kmain.cpp"
        main.write_text('#include "probes.hpp"\n' + main.read_text())
        replace(main, "    arch::smp::run_selftests();",
                "    probe::run(sys_info.cpu_count);\n    arch::smp::run_selftests();")
        counter = d / "kernel/sync/include/sync/percpu_counter.hpp"
        replace(counter, "namespace sync {", "void observe_scan();\nnamespace sync {")
        replace(counter, "i64 total = global_.load(lib::MemoryOrder::Acquire);",
                "i64 total = global_.load(lib::MemoryOrder::Acquire);\n        ::observe_scan();")
        rcu = d / "kernel/sync/rcu.cpp"
        replace(rcu, "namespace sync::rcu {",
                "void observe_reader(u32, u32, u64, u64);\nnamespace sync::rcu {")
        replace(rcu, "            arch::cpu_relax();",
                "            ::observe_reader(cpu, nest, obs, target_epoch);\n            arch::cpu_relax();")
        run(d, "make", "-j4", "build")
        for _ in range(repeat):
            for n in harts:
                log = run(d, "make", "run", f"SMP={n}")
                check(log, rf"\[start\] boot=\d+ cpus={n} ")
                check(log, r"\[scan\] approx=0 before=31 mixed=0 after=32")
                check(log, r"\[sequence\] mixed=1,6 retry=1 final=2,6")
                check(log, r"\[grace\] nesting=1 observed=1 target=2 old=7 new=9")
                check(log, "Self-checks complete")
                print("\n".join(line for line in log.splitlines() if line.startswith(
                    ("[minios] DTB physical", "[minios] DTB magic", "[start]", "[cpu]", "[ipi]", "[remote]", "[scan]", "[sequence]", "[grace]"))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harts", type=int, choices=(2, 4))
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    experiment([args.harts] if args.harts else [2, 4], args.repeat)
