#!/usr/bin/env python3
"""Chapter 6. Observe switches, timer preemption and wakeup batches in lesson-04."""
import argparse
import re

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool

MINIOS_BOOK_SCHED_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/sched"


def prepare(d):
    kernel = d / "kernel"
    sched = kernel / "sched/sched.cpp"
    replace(sched, 'namespace sched {', 'void book_landing(sched::Task*);\nnamespace sched {')
    replace(sched, "Task* prev = rq.prev_to_finish;",
            "Task* prev = rq.prev_to_finish;\n    ::book_landing(prev);")
    with sched.open("a") as out:
        for name in ("dispatch", "batch"):
            out.write("\n" + (MINIOS_BOOK_SCHED_LAB_DIR / (name + ".hpp")).read_text())
    replace(kernel / "arch/riscv64/trap/trap.cpp", "        sched::preempt_schedule();",
            "        extern void book_trap(arch::trap::TrapFrame*);\n"
            "        book_trap(tf);\n        sched::preempt_schedule();")
    replace(kernel / "init/kmain.cpp", "    sched::run_selftests();",
            "    extern void book_schedule();\n    book_schedule();")
    run(d, "make", "-j4", "build")


def observe(d, asm):
    log = run(d, "make", "run", "SMP=1")
    for expected in (
        "1 CPUs, 100 Hz", "switches=4 code=73 again=-1 tasks=1",
        "ticks=2 dv=2048 wall=2 a3=135 t2=246",
        "registered=0 runnable=1 busy=1 current_in_queue=1",
        "n=33 wait=0 rq=32 sleeping=1 returned=0",
        "pass=1 wait=17 rq=16", "pass=2 wait=1 rq=32", "pass=3 wait=0 rq=33",
        "timer=0 returned=33 tasks=1", "timer=1 returned=33 tasks=1", "Self-checks complete"
    ):
        check(log, expected)
    print("\n".join(line for line in log.splitlines() if re.match(
        r"^\[(fresh|land|local|join|freeze|back|early|all|due|drain)\]", line)))
    check(asm, r"(?m)^0*" + check(log, r"\[fresh\].*ra=(\w+)").group(1) + " <kthread_trampoline>:")
    for field in ("sepc", "ra"):
        addr = check(log, r"\[freeze\].* " + field + r"=([0-9a-f]+)").group(1)
        row = check(asm, r"(?m)^ *0*" + addr + r":.*")
        print(f"[{field}] " + row.group().strip())
        if field == "ra":
            lines = asm[row.start():].splitlines()
            print("\n".join(lines[1:15]))


def compare(d):
    replace(d / "kernel/init/kmain.cpp", "    sched::run_selftests();",
            "    extern void book_compare();\n    book_compare();")
    with (d / "kernel/sched/sched.cpp").open("a") as out:
        out.write("\n" + (MINIOS_BOOK_SCHED_LAB_DIR / "compare.hpp").read_text())
    run(d, "make", "-j4", "build")
    log = run(d, "make", "run", "SMP=1")
    check(log, "Self-checks complete")
    for n in (1, 31, 32, 33, 65):
        for grouped in (0, 1):
            count = n if grouped else min(32, n)
            rounds = (n + 31) // 32 if grouped else 1
            print(check(log, rf"\[group\] n={n} grouped={grouped} rounds={rounds} "
                             rf"rq={count} rescue={n-count} done={n}\b").group())
    print(check(log, r"\[hooks\] first=2 last=0 calls=2").group())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    with snapshot("04") as directory:
        prepare(directory)
        disassembly = run(directory, tool("llvm-objdump"), "-d", "-C", MINIOS_BOOK_MACHINE_ELF_PATH)
        for _ in range(args.repeat):
            observe(directory, disassembly)
    with snapshot("04") as directory:
        compare(directory)
