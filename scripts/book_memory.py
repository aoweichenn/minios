#!/usr/bin/env python3
"""Run chapter 4 probes in isolated single-hart snapshots of lesson-02."""
import argparse
import re
import shutil

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import replace, snapshot, tool

MINIOS_BOOK_MEMORY_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/memory"
MINIOS_BOOK_MEMORY_TEST_MODES = ("layout", "blocks", "objects", "tables", "access", "fault", "rollback")


def probe(name):
    with snapshot("02") as d:
        include = d / "kernel/lib/include"
        for file in ("common.hpp", name + ".hpp"):
            shutil.copy(MINIOS_BOOK_MEMORY_LAB_DIR / file, include / file)
        header = f'#include "{name}.hpp"\n'
        main = d / "kernel/init/kmain.cpp"
        main.write_text(header + main.read_text())
        replace(main, "    mm::run_selftests();",
                '    lab::run(dtb_pa);\n    kprintf("[memory] probe complete\\n");\n'
                '    mm::run_selftests();')
        if name == "fault":
            trap = d / "kernel/arch/riscv64/trap/trap.cpp"
            trap.write_text(header + trap.read_text())
            replace(trap, "            case EXC_BREAKPOINT: {",
                    "            case EXC_STORE_PAGE_FAULT: lab::resolve(tf); break;\n"
                    "            case EXC_BREAKPOINT: {")
        if name == "rollback":
            sv = d / "kernel/mm/sv39.cpp"
            sv.write_text(header + sv.read_text())
            replace(sv, "paddr_t next_pa = buddy::alloc_page(",
                    "paddr_t next_pa = ::lab::deny_table() ? 0 : buddy::alloc_page(")
        run(d, "make", "-j4", "build")
        for size in ((128, 256) if name == "layout" else (128,)):
            print(f"--- {name} {size} MiB ---", flush=True)
            log = run(d, "make", "run", "SMP=1", f"MEM={size}M")
            check(log, r"\[memory\] probe complete")
            check(log, r"Per-CPU SLUB & C\+\+ new/delete: PASS")
            check(log, "Self-checks complete")
            print(log.split("[mm] Per-CPU SLUB initialized", 1)[1].split("\n", 1)[1]
                  .split("[memory] probe complete", 1)[0].strip())
            if name == "fault":
                for result in ["keep=1 setup=8 peak=10 faults=2 copies=2",
                               "keep=0 setup=5 peak=5 faults=2 copies=0"]:
                    check(log, result + " count=0 bytes=1024")
        if name == "objects":
            text = run(d, tool("llvm-objdump"), "-d", "-C", "build/kernel.elf")
            for fn in ("kmalloc", "kfree"):
                start = check(text, rf"(?m)^[a-f0-9]+ <mm::slub::{fn}\([^>]*\)>:")
                body = re.split(r"(?m)^[0-9a-f]+ <[^.]", text[start.end():], maxsplit=1)[0]
                print(f"{fn} atomic updates in this build:")
                lines = body.splitlines()
                for i, line in enumerate(lines):
                    if re.search(r"\bamoadd", line):
                        print("\n".join(lines[max(i-3, 0):i+1]))
            symbols = run(d, tool("llvm-nm"), "-nC", "build/kernel.elf")
            print("\n".join(line for line in symbols.splitlines() if
                            re.search(r"::g_(total_allocs|total_frees|active_slabs)$", line)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=(*MINIOS_BOOK_MEMORY_TEST_MODES, "all"), nargs="?", default="all")
    selected = parser.parse_args().mode
    for mode in MINIOS_BOOK_MEMORY_TEST_MODES:
        if selected in (mode, "all"):
            probe(mode)
