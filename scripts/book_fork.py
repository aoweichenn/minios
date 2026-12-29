#!/usr/bin/env python3
"""Compare fork, private stores and fixed-buffer registration on private RV64 guests."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import re
import subprocess
import tempfile

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build
from book_touch import initrd
from book_touch_walk import channel, monitor, physical_word, registers, remote, walk

MINIOS_BOOK_FORK_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/fork"
MINIOS_BOOK_FORK_STOP_LABELS = ("before_fork", "child_write", "child_done", "parent_write", "parent_done")
MINIOS_BOOK_FORK_TEST_MODES = {"plain": [], "ring": ["RING"], "released": ["RING", "REGISTER", "RELEASE"],
         "held": ["RING", "REGISTER"]}


def program(d, mini, mode, read):
    macros = (["MINI"] if mini else MINIOS_BOOK_FORK_TEST_MODES[mode]) + (["READ_ONLY"] if read else [])
    run(d, tool("clang"), "--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d",
        *["-D"+x for x in macros], "-c", MINIOS_BOOK_FORK_LAB_DIR/"fork.S", "-o", "user.o")
    binary = "build/user_phase5.elf" if mini else "init"
    (d/"build").mkdir(exist_ok=True)
    run(d, tool("ld.lld"), "-T", MINIOS_BOOK_LABS_ROOT_DIR/"user/user.ld", "-o", binary, "user.o")
    sym = run(d, tool("llvm-nm"), "-n", binary)
    return {k: int(check(sym, r"([0-9a-f]+) T "+k+r"\b")[1], 16)
            for k in ("seed", "seed_b", *MINIOS_BOOK_FORK_STOP_LABELS)}


def instrument(d):
    main = d/"kernel/init/kmain.cpp"
    s = main.read_text()
    main.write_text(s[:s.index("    // Phase 6:")] + "    sbi::shutdown();\n}\n")
    path = d/"kernel/mm/vma.cpp"
    replace(path, "                if (refs > 1) {", r'''
                kprintf("[cow] va=%lx old=%lx refs=%u\n", page_va, old_pa, refs);
                if (refs > 1) {''')
    replace(path, "                    *pte = sv39::pa_to_pte(new_pa, new_flags);", r'''
                    kprintf("[cow] copied=%lx\n", new_pa);
                    *pte = sv39::pa_to_pte(new_pa, new_flags);''')
    build(d)


def require(ok, message):
    if not ok:
        raise SystemExit("fork observation: "+message)


def inspect(send, root, a):
    left, la = walk(send, root, a, False, raw=True)
    right, lb = walk(send, root, a+4096, False, raw=True)
    words = tuple(physical_word(send, p) for p in (left, left+8, right))
    print(f" A={left:#x}/{la:#x} B={right:#x}/{lb:#x} data={words}")
    require(words[1:] == (85, 34), "witness changed")
    return left, bool(la & 4), right, bool(lb & 4), words[0]


@contextmanager
def guest(d, cmd):
    debug = ["-S", "-chardev", "socket,path=debug,id=db,server=on,wait=off",
             "-gdb", "chardev:db", "-qmp", "unix:monitor,server=on,wait=off"]
    with (d/"console").open("wb") as out:
        vm = subprocess.Popen(cmd+debug, cwd=d, stdout=out, stderr=subprocess.STDOUT)
        try:
            with channel(d/"debug", vm) as dbg, channel(d/"monitor", vm) as qmp:
                send = monitor(qmp)
                yield dbg, send
                require(remote(dbg, "D") == "OK", "detach")
                vm.wait(timeout=25)
                require(vm.returncode == 0, "guest terminated")
        except BaseException:
            print((d/"console").read_text()[-900:])
            raise
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait()


def observe(d, cmd, symbols):
    rows = {}
    with guest(d, cmd) as (dbg, send):
        for name in MINIOS_BOOK_FORK_STOP_LABELS:
            bp = f"1,{symbols[name]:x},4"
            require(remote(dbg, "Z"+bp) == "OK", "breakpoint")
            require(remote(dbg, "c")[:3] in ("T05", "S05"), "no breakpoint stop")
            pc, a, b, satp = registers(send, False)
            require(pc == symbols[name] and satp >> 60 == 8 and b == a+4096
                    and a % 4096 == 0, "wrong stop or architecture")
            if name == "before_fork":
                parent, base = satp, a
            if name == "child_write":
                child = satp
                require((parent ^ child) & ((1 << 44)-1), "shared root")
            is_child = name.startswith("child")
            require(a == base and satp == (child if is_child else parent), "root changed")
            print(f"{name} pc={pc:#x} va={a:#x} satp={satp:#x}")
            rows[name] = inspect(send, satp, a)
            if is_child:
                print(" parent", end="")
                rows[name+"_other"] = inspect(send, parent, a)
            require(remote(dbg, "z"+bp) == "OK", "remove breakpoint")
    return base, rows


def validate(d, symbols, base, rows, mini, held, read):
    log = (d/"console").read_text()
    for line in log.splitlines():
        if any(x in line for x in ("[cow]", "[fork]", "[phase5]", "Linux version")):
            print(line)
    check(log, r"\[fork\] OK")
    if mini:
        refs = [int(x) for x in re.findall(r"\[cow\].*refs=(\d+)", log)]
        require(refs == ([1] if read else [2, 1]), "unexpected reference count")
        require(log.count("[cow] copied=") == int(not read), "copy count")
        check(log, r"Demand Paging \(faults=2\) \+ COW fork \(cow=1\): PASS")
    p, w, q, v, n = rows["before_fork"]
    require(p != q and w and v and n == 17, "seeding")
    c = rows["child_write"][0]
    require((p != c) == held and c != q, "unexpected initial sharing")
    require(rows["child_write"] == (c, held, q, False, 17), "child before operation")
    end = rows["child_done"][0]
    require((end != c) == (not read and not held) and end != q, "unexpected split")
    require((end == p) == (read and not held), "unexpected parent alias")
    require(rows["child_done"] == (end, held or not read, q, False, 17 if read else 51),
            "child after operation")
    for key in ("child_write_other", "child_done_other", "parent_write"):
        require(rows[key] == (p, held, q, False, 17), key)
    require(rows["parent_done"] == (p, True, q, False, 68), "parent final")
    expected = {"seed": [base], "seed_b": [base+4096],
                "child_write": [] if read or held else [base],
                "parent_write": [] if held else [base]}
    seen = {key: [] for key in expected}
    for line in (d/"traps").read_text().splitlines():
        m = re.search(r"cause:(?:0x)?0*([df]), epc:(?:0x)?([0-9a-f]+), tval:(?:0x)?([0-9a-f]+)", line)
        if m:
            cause, pc, va = (int(s, 16) for s in m.groups())
            for key in seen:
                if pc == symbols[key]:
                    require(cause == 15, "unexpected load fault")
                    seen[key].append(va)
    print("faults", *(f"{k}={len(v)}" for k, v in seen.items()))
    require(seen == expected, f"faults {seen}, expected {expected}")


def experiment(d, image, mode, read):
    mini = image is None
    print("---", "miniOS" if mini else "Linux", mode, "read" if read else "write", flush=True)
    symbols = program(d, mini, mode, read)
    if mini:
        instrument(d)
        args = ["-kernel", MINIOS_BOOK_MACHINE_ELF_PATH]
    else:
        (d/"ram.cpio").write_bytes(initrd((d/"init").read_bytes()))
        args = ["-kernel", image, "-initrd", "ram.cpio", "-append",
                "console=ttyS0 nokaslr rdinit=/init panic=1 transparent_hugepage=never"]
    qemu = list(MINIOS_BOOK_TERMINAL_QEMU_ARGS)
    qemu[qemu.index("-m")+1] = "512M"
    cmd = qemu + ["-smp", "1", "-cpu", "rv64,sv48=false,sv57=false",
                  "-nic", "none", "-d", "int", "-D", "traps"] + args
    base, rows = observe(d, cmd, symbols)
    validate(d, symbols, base, rows, mini, mode == "held", read)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux", type=Path, help="also run on a local RV64 Linux Image")
    parser.add_argument("--mode", choices=["all", *MINIOS_BOOK_FORK_TEST_MODES], default="all", help="Linux variants")
    parser.add_argument("--child", choices=["both", "read", "write"], default="both")
    opts = parser.parse_args()
    if not opts.linux and opts.mode not in ("plain", "all"):
        parser.error("the ring variants need --linux IMAGE")
    for read in (False, True):
        if opts.child not in ("both", "read" if read else "write"):
            continue
        with snapshot("20") as directory:
            experiment(directory, None, "plain", read)
        if opts.linux:
            for mode in MINIOS_BOOK_FORK_TEST_MODES if opts.mode == "all" else [opts.mode]:
                with tempfile.TemporaryDirectory(prefix="minios-fork-") as tmp:
                    experiment(Path(tmp), opts.linux.resolve(strict=True), mode, read)
