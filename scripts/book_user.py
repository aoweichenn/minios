#!/usr/bin/env python3
"""Chapter 7. Inspect a running RV64 user image in temporary lesson-05 snapshots."""
import argparse
import re
import struct

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool

MINIOS_BOOK_USER_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/user"


def image_rows(path):
    """Decode only the little-endian ELF64 emitted by this lab's own linker."""
    image = path.read_bytes()
    if image[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Expected little-endian ELF64")
    entry, table = struct.unpack_from("<QQ", image, 24)
    size, count = struct.unpack_from("<HH", image, 54)
    print(f"[elf] size={len(image)} entry={entry:x} phoff={table} stride={size} count={count}")
    for index in range(count):
        fields = struct.unpack_from("<II6Q", image, table + index*size)
        kind, flags, offset, va, _, file_size, mem_size, _ = fields
        if kind == 1 and mem_size:
            yield (f"off={offset:x} va={va:x} flags={flags:x} copied={file_size} "
                   f"zeros={mem_size-file_size}")


def instrument(d, case):
    k = d / "kernel"
    source = {"balanced": "family", "boundary": "entry"}.get(case, case)
    target = d / "user/phase5_test.cpp"
    target.write_text((MINIOS_BOOK_USER_LAB_DIR / f"{source}.cpp").read_text())
    if case == "boundary":
        replace(target, "li t0, 8192", "li t0, 8176")
    sched = k / "sched/sched.cpp"
    replace(sched, "        arch::write_satp(target_satp);",
            '        kprintf("[root] %u>%u %lx>%lx\\n", prev->pid, next->pid, '
            'arch::read_satp(), target_satp);\n        arch::write_satp(target_satp);')
    elf = k / "proc/elf.cpp"
    replace(elf, "LoadResult load(", "void verify_segment(mm::MmStruct*, const u8*, "
            "const Elf64Phdr*);\nLoadResult load(")
    replace(elf, '        if (seg_end > max_end)', '        verify_segment(mm, elf_data, ph);\n'
            '        if (seg_end > max_end)')
    elf.write_text('#include "lib/panic.hpp"\n' + elf.read_text() + '\n' +
                   (MINIOS_BOOK_USER_LAB_DIR / 'verify.hpp').read_text())
    trap = k / "arch/riscv64/trap/trap.cpp"
    replace(trap, 'extern "C" void trap_dispatch(',
            'extern "C" void trace_trap(arch::trap::TrapFrame*, bool);\n'
            'extern "C" void trap_dispatch(')
    replace(trap, '    ++cpu.irq_depth;', '    ++cpu.irq_depth;\n    trace_trap(tf, true);')
    replace(trap, '    --cpu.irq_depth;', '    trace_trap(tf, false);\n    --cpu.irq_depth;')
    if case == "balanced":
        # Only the accounting rule changes. No second hart, no timer in the syscall.
        replace(trap, "    ++cpu.irq_depth;",
                "    const bool counted = tf->scause != EXC_ECALL_U;\n"
                "    if (counted) ++cpu.irq_depth;")
        replace(trap, "    --cpu.irq_depth;", "    if (counted) --cpu.irq_depth;")
    sc = k / "proc/syscall.cpp"
    replace(sc, "namespace proc::syscall {", (MINIOS_BOOK_USER_LAB_DIR / "observe.hpp").read_text() +
            "\nnamespace proc::syscall {")
    replace(sc, "    sched::Task* user_task =", "    trace::inspect(mm);\n    sched::Task* user_task =")
    replace(sc, "    u64 demand_before", "    trace::initial(user_task);\n    u64 demand_before")
    replace(sc, "            ret = child ?", "            trace::forked(tf, child);\n            ret = child ?")
    replace(sc, "                    for (usize i = 0; i < chunk; ++i) {",
            '                    kprintf("[chunk] va=%lx len=%lu sum_after=%u\\n", cur_va, chunk, '
            'static_cast<u32>(!!(arch::read_sstatus() & arch::SSTATUS_SUM)));\n'
            '                    for (usize i = 0; i < chunk; ++i) {')
    text = sc.read_text()
    sc.write_text(text[:text.index('    KASSERT(exit_code == 0, "Phase 5')] + r'''
    kprintf("[done] code=%d demand=%lu cow=%lu depth=%lu\n",
            exit_code,parent_demand,parent_cow,arch::current_cpu().irq_depth);
    KASSERT(exit_code == 0, "user result");
    auto& cpu = arch::current_cpu();
    auto* init = sched::current();
    init->slice_remaining = 2;
    cpu.need_resched = false;
    u64 start = arch::timer::ticks();
    u64 billed = init->runtime_ticks;
    sbi::set_timer(arch::read_time() + arch::timer::TICK_INTERVAL);
    arch::write_sie(arch::read_sie() | arch::SIE_STIE);
    while (arch::timer::ticks()-start < 3) arch::cpu_relax();
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    kprintf("[clock] charged=%lu left=%lu need=%u depth=%lu\n",
            init->runtime_ticks-billed,init->slice_remaining,
            static_cast<u32>(cpu.need_resched),cpu.irq_depth);
}
}  // namespace proc::syscall
''')


def observe(d, case):
    rows = list(image_rows(d / "build/user_phase5.elf"))
    log = run(d, "make", "run", "SMP=1")
    check(log, "Self-checks complete")
    events = re.findall(r"\[(?:load|vma|image|launch|root|in|out|swap|chunk|fork|pf[01]|done|clock)\][^\n]*", log)
    print("\n".join(events))
    actual = [line[7:] for line in events if line.startswith("[load] ")]
    if actual != rows:
        raise ValueError((rows, actual))
    if case in ("entry", "boundary"):
        check(log, r"\[swap\] tp=\w+ saved=345 scratch=0 usp=7fffeff0")
        if case == "entry":
            check(log, r"cause=15 s=0 sum=0 depth=1 pc=\w+ va=7fffcff0")
        elif re.search(r"\[pf0\].*va=7fff", log):
            raise ValueError("Fault on a pre-mapped stack page")
        check(log, r"cause=13 s=1 sum=1 depth=2 pc=\w+ va=50001000")
        expected = 3 if case == "entry" else 2
        check(log, rf"\[done\] code=0 demand={expected} cow=0 depth=1")
        check(log, r"\[clock\] charged=3 left=0 need=1 depth=1")
        if log.count("[chunk]") != 3:
            raise ValueError("Unexpected chunk count")
        data = "".join(chr(97+i%26) for i in range(300)) + "\x00"*213
        offset = 0
        for va, length in ((0x50000ed4, 256), (0x50000fd4, 256), (0x500010d4, 1)):
            chunk = f"[chunk] va={va:x} len={length} sum_after=0\n"
            check(log, re.escape(chunk + data[offset:offset+length]))
            offset += length
    else:
        depth = 0 if case == "balanced" else 3
        check(log, rf"\[done\] code=0 demand=2 cow=1 depth={depth}")
        left, need = (0, 1) if depth else (1, 0)
        check(log, rf"\[clock\] charged=3 left={left} need={need} depth={depth}")
        for n in (2, 3):
            check(log, rf"\[fork\].*refs={n} second=0")
        second = re.findall(r"\[pf0\] pid=(\d+) cause=13 .*va=50001000 .*pte=0 refs=0", log)
        if len(set(second)) != 3 or len(second) != 3:
            raise ValueError(second)
        before = re.findall(r"\[pf0\].*va=50000000 .*refs=(\d+)", log)
        if before != ["0", "3", "2", "1"]:
            raise ValueError(before)
    starts = [line.split() for line in events if line.startswith("[pf0]")]
    ends = [line.split() for line in events if line.startswith("[pf1]")]
    if len(starts) != len(ends):
        raise ValueError("Unpaired fault events")
    for first, last in zip(starts, ends):
        if first[1:-2] != last[1:-2] or last[-1] != "refs=1":
            raise ValueError((first, last))
        if first[-2] != "pte=0":
            old, new = (int(row[-2][4:], 16) for row in (first, last))
            if (old & 1023, new & 1023) != (0x1d3, 0xd7):
                raise ValueError("Unexpected leaf flags")
            if (old >> 10 == new >> 10) != (first[-1] == "refs=1"):
                raise ValueError("COW decision disagrees with physical page")
    for src, target in (("0", "build/user_phase5.elf"), ("1", MINIOS_BOOK_MACHINE_ELF_PATH)):
        pc_set = set(re.findall(rf"\[pf0\].*? s={src} .*? pc=(\w+)", log))
        if not pc_set:
            continue
        asm = run(d, tool("llvm-objdump"), "-d", target)
        for pc in sorted(pc_set):
            print("[insn]", check(asm, r"(?m)^ *0*" + pc + r":.*").group().strip())


def regions(d):
    k = d / "kernel"
    main = k / "init/kmain.cpp"
    replace(main, '    proc::syscall::run_phase5_selftest();',
            '    extern void regions();\n    regions();')
    vma = k / "mm/vma.cpp"
    vma.write_text(vma.read_text() + '\n' + (MINIOS_BOOK_USER_LAB_DIR / "regions.hpp").read_text())
    sv39 = k / "mm/sv39.cpp"
    text = sv39.read_text()
    i = text.index("bool clone_user_cow(")
    j = text.index("void init_kernel_mapping", i)
    core = text[i:j]
    for level in (2, 1, 0):
        line = f"for (usize i{level} = 0; i{level} < 512; ++i{level}) {{"
        if core.count(line) != 1:
            raise ValueError(line)
        core = core.replace(line, line + "\n            ++scanned_slots;")
    sv39.write_text(text[:i]+'extern "C" { u64 scanned_slots = 0; }\n'+core+text[j:])
    run(d, "make", "-j4", "build")
    log = run(d, "make", "run", "SMP=1")
    check(log, "Self-checks complete")
    for n, stride, tables in [(0,1,1), (1,1,3), (50,1,3), (50,512,52), (25600,1,52)]:
        check(log, rf"n={n} stride={stride} used={tables+n-1} child_tables={tables} "
                   rf"scanned={tables*512} paired={n} kept={tables-1}\b")
    check(log, "trim=0 covered=1 resolved=1 value=0 faults=4")
    check(log, "trim=1 covered=0 resolved=0 value=-1 faults=3")
    check(log, "masks=64 cuts=21 cases=1344")
    print("\n".join(x for x in log.splitlines() if x.startswith(("[geometry]", "[matrix]", "[hole]"))))


def experiment(case):
    print(f"--- {case} ---", flush=True)
    with snapshot("05") as d:
        replace(d / "kernel/init/kmain.cpp", "    sched::run_selftests();",
                "    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);")
        if case == "regions":
            return regions(d)
        instrument(d, case)
        run(d, "make", "-j4", "build")
        observe(d, case)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cases = ("entry", "boundary", "family", "balanced", "regions")
    parser.add_argument("case", nargs="?", choices=cases)
    args = parser.parse_args()
    for name in (args.case,) if args.case else cases:
        experiment(name)
