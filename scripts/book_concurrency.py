#!/usr/bin/env python3
"""Chapter 17. Reconstruct scheduling and publication in private RISC-V guests."""
import argparse
import itertools
import re
from statistics import median

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build

MINIOS_BOOK_CONCURRENCY_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/concurrency"
MINIOS_BOOK_CONCURRENCY_SCHED_PATH = "kernel/sched/sched.cpp"
MINIOS_BOOK_CONCURRENCY_SMP_PATH = "kernel/arch/riscv64/smp.cpp"
MINIOS_BOOK_CONCURRENCY_CONTAINER_PATH = "kernel/proc/container.cpp"
MINIOS_BOOK_CONCURRENCY_SCHED_CASES = {"selection", "floor", "pair", "long", "trio", "nested", "chain",
               "donate", "broadcast", "early", "before", "wrap", "batch"}
MINIOS_BOOK_CONCURRENCY_CONTAINER_CASES = {"quota", "demo", "charged", "registry", "observe", "split"}


def baseline():
    with snapshot("18") as d:
        log = run(d, "make", "-j4", "test-all")
        for pat in (r"\[topic-c\] C1 .*PASS", r"\[topic-c\] C2 .*1024 items.*PASS",
                    r"\[topic-c\] C3 .*PASS", r"\[ALL PASS\].*0 \.\. 9.*"):
            print(check(log, pat).group())


def select_check(log, lesson):
    # Independent, unbounded arithmetic. Chronological concatenation, not a checksum.
    actual = "".join(re.findall(r"\[wins\] ([ABC]+)", log))
    choices = list(itertools.product((1000, 2200, 4000), (512, 2048), (1, 4)))
    result = []
    for tasks in itertools.product(choices, repeat=3):
        if lesson == "04":
            cutoff = min(t[0] for t in tasks) + 2048
        else:
            cutoff = sum(v*w for v,w,_ in tasks) // sum(w for _,w,_ in tasks)
        _, i = min((v + n*1048576//w, i) for i,(v,w,n) in enumerate(tasks) if v <= cutoff)
        result.append("ABC"[i])
    if "".join(result) != actual:
        raise SystemExit(f"selection differs on lesson-{lesson}: {actual}")
    print(f"[con] lesson={lesson} selections={len(actual)} counts=" +
          "/".join(str(actual.count(i)) for i in "ABC"))
    return actual


def experiment(case, lesson="18"):
    with snapshot(lesson) as d:
        main = d / "kernel/init/kmain.cpp"
        target = (
            MINIOS_BOOK_CONCURRENCY_SCHED_PATH if case in MINIOS_BOOK_CONCURRENCY_SCHED_CASES
            else MINIOS_BOOK_CONCURRENCY_CONTAINER_PATH if case in MINIOS_BOOK_CONCURRENCY_CONTAINER_CASES
            else MINIOS_BOOK_CONCURRENCY_SMP_PATH
        )
        stop = (
            "    arch::smp::run_selftests();" if target == MINIOS_BOOK_CONCURRENCY_SMP_PATH
            else "    sched::run_selftests();"
        )
        source = main.read_text()
        prefix = source[:source.index(stop)]
        devices = ["-nic", "none"]
        if target == MINIOS_BOOK_CONCURRENCY_CONTAINER_PATH:
            prefix += "    fs::init();\n    proc::container::init();\n"
            with (d / "book.img").open("xb") as f:
                f.truncate(4 << 20)
            devices += ["-drive", "file=book.img,if=none,format=raw,id=hd",
                        "-device", "virtio-blk-device,drive=hd"]
        main.write_text('extern "C" void book_probe();\n' + prefix + r'''
    book_probe();
    kprintf("[con] done\n");
    sbi::shutdown();
}
''')
        names = prepare(d, case)
        with (d / target).open("a") as unit:
            for name in names:
                unit.write("\n" + (MINIOS_BOOK_CONCURRENCY_LAB_DIR / (name + ".hpp")).read_text() + "\n")
        build(d)
        harts = 4 if target == MINIOS_BOOK_CONCURRENCY_SMP_PATH else 1
        log = run(d, *MINIOS_BOOK_TERMINAL_QEMU_ARGS, "-smp", str(harts), *devices,
            "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
        check(log, r"\[con\] done")
        print("\n".join(line for line in log.splitlines()
                        if line.startswith(("[con]", "[container:", "[proc]"))))
        for pattern in MINIOS_BOOK_CONCURRENCY_TEST_CASES[case]:
            check(log, pattern)
        if case == "selection":
            check(log, r"pick=" + ("B" if lesson == "04" else "A"))
            return select_check(log, lesson)
        verify(d, case, log)


def prepare(d, case):
    if case == "observe":
        replace(d / MINIOS_BOOK_CONCURRENCY_CONTAINER_PATH, "        fs::unlink(cfile);",
            "        // Retain until parent read.")
    if case == "before":
        mutex = d / "kernel/sync/pi_mutex.cpp"
        replace(mutex, "namespace sync {", """static u64 stamp = 0;
extern "C" u64 book_recheck() { return stamp; }
namespace sync {""")
        replace(mutex, "        sched::WaitEntry entry{};", """        stamp = 1;
        sched::yield();
        sched::WaitEntry entry{};""")
        replace(mutex, "        if (acquired) {", "        if (acquired) {\n            stamp = 2;")
    if case in ("nested", "chain", "before", "broadcast", "donate"):
        return ["pi", case]
    if case in ("pair", "long", "trio"):
        path = d / MINIOS_BOOK_CONCURRENCY_SCHED_PATH
        replace(path, "namespace sched {",
            (MINIOS_BOOK_CONCURRENCY_LAB_DIR / "trace.hpp").read_text() + "\nnamespace sched {")
        replace(path, "void enqueue_locked(RunQueue &rq, Task *task) {",
                "void enqueue_locked(RunQueue &rq, Task *task) {\n    record_enqueue(task,rq.min_vruntime);")
        return ["shares_" + case, "shares"]
    if case == "fold":
        path = d / "kernel/sync/include/sync/percpu_counter.hpp"
        replace(path, "namespace sync {", 'extern "C" void book_fold();\nnamespace sync {')
        replace(path, "global_.fetch_add(cur,", "book_fold();\n            global_.fetch_add(cur,")
        return ["parallel", case]
    if case == "link":
        path = d / "kernel/sync/include/sync/mcs_lock.hpp"
        replace(path, "class McsSpinLock {", """extern "C" void book_between(McsNode *, McsNode *);
extern "C" void book_after(McsNode *);
extern "C" void book_lost(McsNode *);
class McsSpinLock {""")
        replace(path, "prev->next.store(&node, lib::MemoryOrder::Release);",
                "book_between(&node,prev);\n            prev->next.store(&node, lib::MemoryOrder::Release);\n            book_after(&node);")
        replace(path, "            while ((succ =", "            book_lost(expected);\n            while ((succ =")
    if case in ("matched", "link", "relay"):
        return ["parallel", case]
    path = d / "kernel/sync/include/sync/mpmc_ring.hpp"
    if case == "slots":
        replace(path, "  private:", r'''    void dump() {
        kprintf("[con] e=%lu d=%lu seq=%lu/%lu/%lu/%lu\n",
            enqueue_pos_.load(),dequeue_pos_.load(),cells_[0].seq.load(),
            cells_[1].seq.load(),cells_[2].seq.load(),cells_[3].seq.load());
    }
  private:''')
    if case in ("publish", "retire"):
        op = "out = cell->data;" if case == "retire" else "cell->data = val;"
        replace(path, "namespace sync {", 'extern "C" void book_gap();\nnamespace sync {')
        replace(path, op, "if(pos==0) book_gap();\n        " + op)
        return ["parallel", case, "gap"]
    if case == "identity":
        return ["parallel", case]
    return [case]


def verify(d, case, log):
    if case in ("pair", "long", "trio"):
        a, b, c = map(int, check(log, r"ticks=(\d+)/(\d+)/(\d+)").groups())
        if not 197 <= a+b+c <= 203:
            raise SystemExit("unexpected timer window")
        if case != "trio" and abs(a - b * (4 if case == "long" else 1)) > 10:
            raise SystemExit("unexpected two-runner ratio")
    if case == "matched":
        rows = re.findall(r"round=(\d+) first=([TM]) ticket=(\d+) mcs=(\d+) .*final=20000", log)
        if len(rows) != 10 or any(int(j) != i or order != "TM"[i%2] for i,(j,order,*_) in enumerate(rows)):
            raise SystemExit("incomplete lock pairs")
        rows = rows[2:]
        t = [int(r[2]) for r in rows]
        m = [int(r[3]) for r in rows]
        print(f"[con] pairs=8 ticket_median={median(t)} mcs_median={median(m)} "
              f"mcs_faster={sum(a>b for a,b in zip(t,m))}")

    if case == "assembly":
        asm = run(d, tool("llvm-objdump"), "-d",
            "--disassemble-symbols=book_push,book_pop", MINIOS_BOOK_MACHINE_ELF_PATH)
        print(asm)
        for op in ("book_push", "book_pop", r"lr\.d", r"sc\.d", r"fence\s+r, rw", r"fence\s+rw, w"):
            check(asm, op)
    if case == "observe":
        pids = re.findall(r"ns=([ab]) local=(\d+) global=(\d+) left=0 lower_absent=1 parent=isolated-container-rootfs", log)
        if [(n,i) for n,i,_ in pids]!=[("a","1"),("a","2"),("b","1")] or len({p for _,_,p in pids})!=3:
            raise SystemExit("namespace observations differ")
    if case == "wrap":
        v = ((1 << 52) + 1024) // 3
        print(f"[con] exact={v} exact_pick=B truncated={4194304//12288}")


MINIOS_BOOK_CONCURRENCY_TEST_CASES = {
    "selection": ["deadlines=3048/2712/6296"],
    "floor": ["clipped=8000/8100 deadlines=10048/8612 min_after=8100",
              "real=3 per_tick=2046 together=2048",
              "high single=0 slice=1"],
    "pair": [],
    "long": [],
    "trio": [],
    "nested": ["peak=4096 after_y=256 owns_x=1 h_asleep=1 boosts=1",
               "end=256 completed=1"],
    "chain": ["weights=1024/4096/4096 owners=1/1 boosts=1/1",
              "chain end=256 completed=1"],
    "broadcast": ["peak=4096 boosts=2 awake=1/1/1 owner=0 completed=0",
                  "reacquired=1 weight=256 waiting_to_run=3",
                  "completed=3"],
    "donate": ["boosted_tick=256 normal_tick=4096 base=256"],
    "early": ["registered=1 wake_state=0 on_cpu=1 on_rq=0 detached=1",
              "running=1 switches=0"],
    "before": ["gap weight=4096 high_queued=1 completed=0",
               "recheck=2 completed=1"],
    "matched": [],
    "relay": ["serial=16384 mirror=606208"],
    "link": ["a_next_empty=1 b_next_c=1 cas_saw_c=1 order=123 flags=1/0"],
    "slots": ["e=4 d=0 seq=1/2/3/4",
              "e=4 d=1 seq=4/2/3/4",
              "e=5 d=1 seq=5/2/3/4",
              "e=5 d=5 seq=8/5/6/7",
              "bytes=384/4224"],
    "publish": ["consumer=0 done=1 blocked=1 values=10/20/30"],
    "retire": ["consumer=1 done=1 blocked=1 values=10/20/30"],
    "identity": ["cap=2 ids=16384 bad=0",
                 "cap=64 ids=16384 bad=0"],
    "assembly": [],
    "quota": ["mem=1/1/0 peak=16 rejects=1 end=0",
              "cpu=1/0/0 used=101 period=100 throttles=2 free=1/1"],
    "demo": ["pass=1/0/0/0 groups=5",
             "regular tasks=0 current=0 rejects=1 cpu=25 hit=1",
             "narrow tasks=0 current=0 rejects=2 cpu=25 hit=1",
             "equal tasks=0 current=0 rejects=1 cpu=10 hit=2",
             "free tasks=0 current=4 rejects=0 cpu=5 hit=0"],
    "registry": ["number=16 end=item15 new=item16 found=0 charged=1"],
    "observe": [],
    "charged": ["faults=2 runtime=[6-9] auto=0/0",
                "manual=1/0/0 now=1/7 rejects=1 throttles=1"],
    "batch": ["ready=32 detached=1 empty=1 last_asleep=1"],
    "wrap": ["picked_a=1 da=2048 db=1280 dc=4503599627370752"],
    "fold": ["at31=31 approx=0 during=0 after=32"],
    "split": ["tail=9 prefix=1 suffix=1 is_old=0 is_new=0"],
}


def model():
    """SC transitions for a ring with no more than two writers and two readers in flight."""
    from collections import deque
    for capacity in (2, 4, 8):
        limit = 3 * capacity
        # A slot owns one logical position at a time. F free, W writing, P published, R reading.
        start = (0, 0, tuple(("F", i) for i in range(capacity)))
        paths = {start: ()}
        queue = deque([start])
        holes = {}
        edges = 0
        while queue:
            state = queue.popleft()
            e, d, cells = state
            path = paths[state]
            if not 0 <= e-d <= capacity:
                raise SystemExit("cursor distance")
            writer = cells[e % capacity] == ("F", e)
            reader = cells[d % capacity] == ("P", d)
            if not reader and any(s == "P" for s,_ in cells):
                holes.setdefault("read", path)
            if not writer and any(s == "F" for s,_ in cells):
                holes.setdefault("write", path)
            actions = []
            if e < limit and writer and sum(s == "W" for s,_ in cells) < 2:
                actions.append(("W", e))
            if reader and sum(s == "R" for s,_ in cells) < 2:
                actions.append(("R", d))
            for s, p in cells:
                if s in ("W", "R"):
                    actions.append(("P" if s == "W" else "F", p))
            if not actions and (e != limit or d != limit or any(s != "F" for s,_ in cells)):
                raise SystemExit(f"unfinished dead end {path}")
            for action, p in actions:
                edges += 1
                after = list(cells)
                after[p % capacity] = (action, p + capacity if action == "F" else p)
                dest = (e + (action == "W"), d + (action == "R"), tuple(after))
                if dest not in paths:
                    paths[dest] = path + (action+str(p),)
                    queue.append(dest)
        print(f"[con] N={capacity} states={len(paths)} edges={edges} "
              f"read={' '.join(holes['read'])} write={' '.join(holes['write'])}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cases = ["baseline", *MINIOS_BOOK_CONCURRENCY_TEST_CASES, "model"]
    parser.add_argument("case", nargs="?", choices=["all", *cases], default="all")
    chosen = parser.parse_args().case
    for name in cases if chosen == "all" else [chosen]:
        print("---", name, "---", flush=True)
        if name == "baseline":
            baseline()
        elif name == "model":
            model()
        elif name == "selection":
            old = experiment(name, "04")
            new = experiment(name)
            print("[con] different=", sum(a != b for a,b in zip(old,new)))
        else:
            experiment(name)


if __name__ == "__main__":
    main()
