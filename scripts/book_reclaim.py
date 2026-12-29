#!/usr/bin/env python3
"""Chapter 15. Inspect lesson-16 reclaim in independent QEMU guests."""
import argparse
import re

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, run, check
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build

MINIOS_BOOK_RECLAIM_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/reclaim"
MINIOS_BOOK_RECLAIM_VMSCAN_PATH = "kernel/mm/vmscan.cpp"


def baseline():
    with snapshot("16") as d:
        log = run(d, "make", "-j4", "test-all")
        for prefix in ("[mm] Buddy ready", "[mm] vmscan ready", "[deep-mm] B", "[ALL PASS]"):
            lines = list(dict.fromkeys(s for s in log.splitlines() if s.startswith(prefix)))
            if not lines:
                raise SystemExit("Missing " + prefix)
            print("\n".join(lines))
        check(log, r"\[ALL PASS\].*0 \.\. 9")
        for group in ("B1 rmap", "B1 OOM", "B2 File", "B2 2 MiB", "B3 Mini"):
            check(log, re.escape("[deep-mm] " + group) + r".*PASS")


def history():
    with snapshot("16") as d:
        replace(d / "kernel/arch/riscv64/smp.cpp",
                "    if (target_mask != 0) {", r'''    kprintf("[scope] self=%lu loaded=%lx addr=%lx size=%lx peers=%lu targets=%lu skipped=%lu\n",
            self, cpu_mask, start_va, size, all_peers, targets, all_peers-targets);
    if (target_mask != 0) {''')
        log = run(d, "make", "-j4", "test-p9")
        cap = check(log, r"saved_ipis=(\d+)").group(1)
        rows = re.findall(r"\[scope\] .*?peers=(\d+) targets=(\d+) skipped=(\d+)",
                          log.split("saved_ipis=")[0])
        print("\n".join(s for s in log.splitlines() if s.startswith("[scope]")))
        if len(rows)!=8 or any(int(a)!=int(b)+int(c) for a,b,c in rows):
            raise SystemExit(f"unexpected target accounting: {rows}")
        if sum(int(r[2]) for r in rows) != int(cap):
            raise SystemExit("mismatched cumulative counter")
        print("calls=", len(rows), "saved=", cap)


def user_install(d, name):
    (d / "user/phase5_test.cpp").write_text((MINIOS_BOOK_RECLAIM_LAB_DIR / (name + ".cpp")).read_text())
    p = d / "kernel/proc/syscall.cpp"
    replace(p, '#include <proc/syscall.hpp>', '#include <proc/syscall.hpp>\nextern "C" void book_tick(u64);')
    replace(p, "case SYS_WRITE: {", "case 80: book_tick(a0); ret = 0; break;\n    case SYS_WRITE: {")
    if name == "delivery":
        replace(p, 'KASSERT(exit_code == 0, "Phase 5', 'KASSERT(exit_code == -9, "Phase 5')
    src = p.read_text()
    start = src.index("    KASSERT(parent_demand")
    end = src.index("\n}", start)
    p.write_text(src[:start] + r'''    kprintf("[vm] exit=%d demand=%lu cow=%lu\n", exit_code, parent_demand, parent_cow);''' + src[end:])
    trap = d / "kernel/arch/riscv64/trap/trap.cpp"
    replace(trap, "bool from_user = ", r'''if (tf->stval >= 0x50000000 && tf->stval < 0x50001000)
                kprintf("[vm] trap code=%lu addr=%lx pc=%lx spp=%lu\n",
                        tf->scause, tf->stval, tf->sepc, (tf->sstatus>>8)&1);
            bool from_user = ''')


def experiment(name):
    with snapshot("16") as d:
        main = d / "kernel/init/kmain.cpp"
        src = main.read_text()
        src = src[:src.index("    sched::run_selftests();")]
        devices = ["-nic", "none"]
        if name in ("access", "delivery"):
            user_install(d, name)
            src += "    proc::syscall::run_phase5_selftest();\n"
        else:
            src = 'extern "C" void book_probe();\n' + src
            if name in MINIOS_BOOK_RECLAIM_FILE_CASES:
                src += "    fs::init();\n"
                with (d / "fresh.img").open("xb") as disk:
                    disk.truncate(4 << 20)
                devices += ["-drive", "file=fresh.img,if=none,format=raw,id=hd",
                            "-device", "virtio-blk-device,drive=hd"]
            src += "    book_probe();\n"
        main.write_text(src + '    kprintf("[vm] finished\\n");\n    sbi::shutdown();\n}\n')
        if name == "rotate":
            replace(d / MINIOS_BOOK_RECLAIM_VMSCAN_PATH, "swap_free_slot(static_cast<u64>(slot));\n            break;",
                    "swap_free_slot(static_cast<u64>(slot));\n"
                    "            tp->lru_link.unlink();\n"
                    "            g_inactive_lru.push_front(&tp->lru_link);\n"
                    "            continue;")
            name_source = "capacity"
        else:
            name_source = name
        with (d / MINIOS_BOOK_RECLAIM_VMSCAN_PATH).open("a") as stream:
            stream.write("\n" + (MINIOS_BOOK_RECLAIM_LAB_DIR / "common.hpp").read_text() + "\n")
            stream.write((MINIOS_BOOK_RECLAIM_LAB_DIR / (name_source+".hpp")).read_text() + "\n}\n")
        build(d)
        log = run(d, *MINIOS_BOOK_TERMINAL_QEMU_ARGS, "-smp", "4" if name == "targets" else "1",
                  *devices, "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
        print("\n".join(line for line in log.splitlines() if line.startswith(("[vm]", "[oom-killer]"))))
        check(log, r"\[vm\] finished")
        if name == "proc":
            for block, expected in zip(("before", "during", "after"), (
                    (2, 0, 0, 0, 0), (0, 2, 2, 0, 68), (2, 2, 0, 2, 0))):
                body = log.split("[vm] " + block + " n=", 1)[1].split("[vm]", 1)[0]
                a, out, slots, ins, used = expected
                for key, n in (("nr_active_anon", a), ("nr_rmap_entries", a),
                               ("pswpin", ins), ("pswpout", out), ("swap_slots_used", slots)):
                    print(check(body, rf"(?m)^{key} +{n}\b.*").group())
                print(check(body, rf"zswap_compressed +.*?, {used} bytes.*").group())
                line = check(body, r"buddy_orders_0_10 .*").group()
                print(line)
                bins = list(map(int, line.split()[1:]))
                free = int(check(body, r"nr_free_pages +(\d+)")[1])
                if len(bins)!=11 or sum(n << i for i,n in enumerate(bins)) != free:
                    raise SystemExit("buddy histogram does not sum to free pages")
                print(f"weighted sum={free}")
        for part in MINIOS_BOOK_RECLAIM_TEST_CASES[name]:
            check(log, part)
        if name == "blocks":
            large = [int(x) for x in re.findall(r"large_units=(\d+)", log)]
            if len(large)!=3 or large[0]!=large[1] or large[2]!=large[0]+1:
                raise SystemExit("order-9 capacity did not return")
        if name == "access":
            if re.findall(r"\[vm\] trap code=(\d+)", log) != ["15", "13"]:
                raise SystemExit("expected exactly two faults in the probe page")
            asm = run(d, tool("llvm-objdump"), "-d", "build/user_phase5.elf")
            for addr in re.findall(r"\[vm\] trap .*pc=(\w+)", log):
                print(check(asm, rf"(?m)^{addr}:.*").group())


MINIOS_BOOK_RECLAIM_FILE_CASES = {"files", "cache", "order", "proc"}
MINIOS_BOOK_RECLAIM_TEST_CASES = {
    "access": ["trap code=15 .*spp=0", "clear bits=97", "read bits=d7",
               "demote bits=97 active=0 inactive=1", "read2 bits=d7", "promote .*up=1", "evict bits=600 .*bytes=38",
               "trap code=13 .*spp=0", "restored .*out=1 in=1 bytes=0", "exit=0 demand=1 cow=0"],
    "share": ["fork physical=1 rmap=2 refs=2", "second hit=1 active=1 A=0/0",
              "cold pte=600 slot_refs=2 out=1 swap=1/1", "third slot_refs=3 slots=1",
              "first slot_refs=1 rmap=1 rss=1/0",
              "both separate=1 first=36 second=35 out=1 in=2 slots=0 rmap=2"],
    "runs": ["width=4096 bytes=34 raw=-1", "width=256 bytes=64 raw=-1",
             "width=255 bytes=34 raw=-1", "width=9 bytes=912 raw=-1",
             "width=8 bytes=1024 raw=-1", "width=7 bytes=0 raw=0", "width=1 bytes=0 raw=0",
             "slots=128 live=128 bytes=4352 cumulative=133 next=-1"],
    "capacity": ["full reclaimed=32 rss=2 cold=2 used=32 compressed=0 tail_swap=0/0",
                 "again reclaimed=0 rss=2 cold=2 used=32 compressed=0 tail_swap=0/0",
                 "after_read reclaimed=2 rss=1 cold=0 used=33 compressed=1 tail_swap=1/1"],
    "budget": ["before n=0 active=5 cold=0 hit=0 A=1f swap=0", "one n=0 active=5 cold=0 hit=4 A=10 swap=0",
               "two n=1 active=4 cold=0 hit=5 A=0 swap=1", "three n=1 active=2 cold=1 hit=5 A=0 swap=3",
               "four n=1 active=0 cold=2 hit=5 A=0 swap=7"],
    "targets": [f"calls=1 targets={n} skipped={3-n}" for n in range(4)],
    "files": ["i=0 pgoff=1 bits=d7 byte=B", "i=1 pgoff=2 bits=d3 byte=C",
              "i=2 pgoff=3 bits=d7 byte=D",
              "common private=1d3 cache_refs=0 frame_refs=3 dirty=0",
              "private file=C first=x second=y refs=2 file_faults=5 cow=1 rss=5 rmap=2"],
    "cache": ["held cache_refs=1 frame_refs=2 dirty_after_read=1",
              "evict removed=1 cached=0 frame_refs=1 mapped=1", "reload separate=1 mapped=R cache=R"],
    "order": ["target=8 returned=8 cached=20->12 dirty=20->12 wb=8 rss=1 swap=0",
              "target=8 returned=1 cached=12->12 dirty=12->12 wb=0 rss=0 swap=1"],
    "heap": ["grow result=48001001 end=48002000 rss=0", "same result=48001011 .*rss=2",
             "trim result=48001000 end=48001000 rss=1", "reject result=48001000",
             "empty result=48000000 end=0 rss=0 faults=2"],
    "huge": ["level=1 bits=d7 offset=123456 rss=512 rmap=0", "all bits=d3 splits=0",
             "same=512 write=1 bits=d3/d7/d3 rss=512 splits=1 rmap=0",
             "hole mapped=0 vma=0 rss=511 prev_same=1 next_same=1"],
    "fallback": ["levels=0/0/0/1 bits=d7/d3/d7/d7 hint=1 demand=3 huge=1 splits=0 rss=515 rmap=3"],
    "cow": ["before refs=2 bits=1d3/1d3 writable_vma=1", "child copied=1 old_refs=1 new_refs=1 active=2 rmap=2",
            "parent original=1 first=39 bits=d7/d7 faults=1/1"],
    "quarantine": ["n=64 q=64 checks=128", "n=65 q=64 checks=131", "audited checks=195",
                   "flush q=0 checks=259 allocated=65 retired=65 errors=0"],
    "score": ["fresh rss=3 swap=0 adj=0 score=3", "paged rss=1 swap=2 adj=0 score=3",
              "floor .*score=1", "immune .*score=0", "higher .*score=10", "zombie .*score=0"],
    "busy": ["start done=0 A=1/1", "held done=0 A=0/1 active=1 cold=0 refreshed=0",
             "retry done=0 A=0/0 active=1 cold=0 refreshed=1", "next done=1 A=0/0 active=0 cold=1"],
    "proc": ["before n=", "during n=", "after n="],
    "blocks": ["original free_delta=0 .*rss=512", "one_left .*rss=1", "complete .*rss=0"],
    "rotate": ["full reclaimed=33 rss=1 cold=1 used=33 compressed=1 tail_swap=0/1",
               "again reclaimed=0 rss=1 cold=1", "after_read reclaimed=1 rss=1 cold=0 used=33"],
    "water": ["delta=0 below=0 out=0 rss=1", "delta=-1 below=1 out=0 rss=1", "returned=.*below=0 out=0"],
    "delivery": ["selected_self=1 score=1 marked=1 count=1 return_pending=1", "Terminating pid=",
                 "exit=-9 demand=1 cow=0"],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?",
        choices=["all", "baseline", "history", *MINIOS_BOOK_RECLAIM_TEST_CASES], default="all")
    selected = parser.parse_args().case
    for case in ["baseline", "history", *MINIOS_BOOK_RECLAIM_TEST_CASES] if selected == "all" else [selected]:
        print("---", case, "---", flush=True)
        if case == "baseline":
            baseline()
        elif case == "history":
            history()
        else:
            experiment(case)


if __name__ == "__main__":
    main()
