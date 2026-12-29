#!/usr/bin/env python3
"""Chapter 14. Follow a user program from its compile command to wait_pid."""
import argparse
import json
from pathlib import Path
import re
import shlex
import struct

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, replace, snapshot, tool
from book_net import equal
from book_terminal import MINIOS_BOOK_TERMINAL_NIC_ARGS, MINIOS_BOOK_TERMINAL_QEMU_ARGS, build, interactive

MINIOS_BOOK_EXEC_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/exec"
MINIOS_BOOK_EXEC_SYSCALL_PATH = "kernel/proc/syscall.cpp"
MINIOS_BOOK_EXEC_SHELL_FLAG = "-DMINIOS_INTERACTIVE_SHELL=1"


def baseline():
    for tag in ("14", "15"):
        with snapshot(tag) as d:
            log = run(d, "make", "-j4", "test-p9")
            print(tag, check(log, r"\[OK\] Phase 9 .*").group())
            if tag == "15":
                for pattern in (r"\[init\] Installed .*", r"Hello from standalone .*argc=0\)",
                                r"\[sigsegv\].*Store Page Fault.*", r"\[phase9\] U-Mode .*PASS"):
                    print(check(log, pattern).group())


def flags(args):
    return [x for x in args[:args.index("-c")] if x not in ("-MMD", "-MP")]


def database():
    for tag, n in (("14", 38), ("15", 41)):
        with snapshot(tag) as d:
            root = d.resolve()
            run(d, "make", "compdb")
            entries = json.loads((d / "compile_commands.json").read_text())
            actual = {}
            make_lines = run(d, "make", "-n", "build").replace("\\\n", " ")
            for line in make_lines.splitlines():
                if "-c" not in line.split() or ".cpp" not in line:
                    continue
                args = shlex.split(line)
                actual[args[args.index("-c")+1]] = args
            equal(len(actual), n, "actual C++ compilations")
            equal(len(entries), n, "database size")
            changed, paths = [], set()
            for e in entries:
                key = str(Path(e["file"]).relative_to(root))
                paths.add(key)
                args, compiler = e["arguments"], actual[key]
                expected = flags(compiler)
                if key.startswith("kernel/"):
                    expected.append(MINIOS_BOOK_EXEC_SHELL_FLAG)
                equal(flags(args), expected, key)
                if Path(args[-1]).resolve() != (d / compiler[-1]).resolve():
                    changed.append(key)
            equal(paths, set(actual), "database coverage")
            equal(changed, [] if tag == "14" else ["user/phase5_test.cpp"], "output names")
            print(f"lesson-{tag} total={n} extra_shell_define=37 different_output={changed}")
            for key in ("kernel/init/kmain.cpp", "user/hello.cpp"):
                if key not in paths:
                    continue
                out = run(d, tool("clangd"), "--check=" + key, "--background-index=false",
                          "--compile-commands-dir=" + str(root))
                check(out, "Compile command from CDB")
                print(key, check(out, r"All checks completed, 0 errors").group())


def rebuild():
    with snapshot("15") as d:
        build(d)
        obj = d / "build/kernel/init/kmain.o"
        first = obj.read_bytes()
        build(d, "INTERACTIVE=1")
        equal(obj.read_bytes(), first, "incremental switch")
        equal(b"All Phases" in first, True, "noninteractive shutdown")
        print("changing only INTERACTIVE: same kmain.o")
        build(d, "-B", "INTERACTIVE=1")
        equal(b"All Phases" in obj.read_bytes(), False, "forced rebuild")
        print("forcing rebuild: shutdown banner gone")
        # Simulate QEMU with a file-existence check, entirely inside the snapshot.
        disk = d / "build/disk.img"
        disk.write_bytes(b"scratch")
        shell = run(d, "make", "-j4", "shell", "QEMU=test ! -f build/disk.img && echo missing")
        check(shell, r"(?m)^missing -machine virt")
        equal(disk.exists(), False, "clean removes scratch disk")
        print("make shell: temporary disk missing before guest launch")


def segments():
    with snapshot("15") as d:
        build(d)
        buf = (d / MINIOS_BOOK_MACHINE_ELF_PATH).read_bytes()
        syms = run(d, tool("llvm-nm"), MINIOS_BOOK_MACHINE_ELF_PATH)
        for prog in ("ush", "hello"):
            data = (d / f"build/user_{prog}.elf").read_bytes()
            start, end = [int(check(syms, rf"(?m)^([0-9a-f]+) . _binary_user_{prog}_{tag}$")[1], 16)
                          for tag in ("start", "end")]
            equal(end-start, len(data), "embedded symbol range")
            equal(buf.count(data), 1, "unique exact ELF image inside kernel")
            pc, phoff = struct.unpack_from("<QQ", data, 24)
            entsize, count = struct.unpack_from("<HH", data, 54)
            equal(pc, 0x40000000, "entry")
            print(f"{prog} bytes={len(data)} entry={pc:x} phoff={phoff} n={count} stride={entsize}")
            for i in range(count):
                kind, flags, off, va, _, sz, mem, align = struct.unpack_from(
                    "<II6Q", data, phoff+i*entsize)
                if kind != 1:
                    continue
                equal(va % align, off % align, "congruence")
                pages = (va % 4096 + mem + 4095) // 4096
                print(f"  off={off:05x} va={va:x} file={sz:04x} mem={mem:04x} "
                      f"flags={flags} pages={pages} zero={mem-sz}")
        asm = run(d, tool("llvm-objdump"), "-d", "build/user_hello.elf")
        print("\n".join(asm.split("<_start>:", 1)[1].splitlines()[:27]))
        obj = run(d, tool("llvm-objdump"), "-dr", "build/user_hello.o")
        print("\n".join(line for line in obj.splitlines()
                        if "R_RISCV_PCREL" in line or "R_RISCV_CALL" in line)[:640])
        pos = data.index(b"\x1b[1;36m[hello.elf U-Mode]")
        print(f"format file offset={pos:x}, bytes={data[pos:pos+16].hex()}")
        crash = run(d, tool("llvm-objdump"), "-d", "build/user_crash.elf")
        print("\n".join(crash.split("<_start>:", 1)[1].splitlines()[:21]))
        print(run(d, tool("llvm-readelf"), "-S", "build/user_ush.elf").split("Key to Flags")[0])


def devices(d, cpus):
    build(d, "INTERACTIVE=1")
    with (d / "scratch.img").open("xb") as disk:
        disk.truncate(4 << 20)
    return ["-smp", cpus, "-drive", "file=scratch.img,if=none,format=raw,id=hd",
            "-device", "virtio-blk-device,drive=hd", *MINIOS_BOOK_TERMINAL_NIC_ARGS]


def play(d, commands, cpus="4"):
    results = []
    prompt = b"\x1b[0m# "
    with interactive(d, *devices(d, cpus)) as io:
        initial = io(prompt)
        check(initial.decode(), r"\[phase9\] U-Mode .*PASS")
        for cmd, expect in commands:
            raw = io(b"\r\n\x1b[1;32mroot@minios\x1b[0m:\x1b[1;34m/\x1b[0m# ",
                     cmd.encode() + b"\r")
            out = re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", raw.decode()).replace("\r", "")
            print(out.rstrip())
            results.append(out)
            for pattern in expect:
                check(out, pattern)
        io(b"Shutting down via OpenSBI SRST", b"exit\r")


    return results


def live():
    import subprocess
    with snapshot("15") as d:
        print("Private lesson-15 guest. Type exit to shut down. Scratch disk is temporary.")
        subprocess.run([*MINIOS_BOOK_TERMINAL_QEMU_ARGS, *devices(d, "4"), "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH],
            cwd=d, check=True)


def shell():
    with snapshot("15") as d:
        play(d, [
            ('hello "red blue" 42', [r"argc=3", r"argv\[1\] = 'red blue'", r"argv\[2\] = '42'"]),
            ('echo prior > /tmp/log', []),
            ('hello solo > /tmp/log', [r"argc=2", r"argv\[1\] = 'solo'"]),
            ('cat /tmp/log', [r"\nprior\n"]),
            ('/tmp/log', [r"execve\('/tmp/log'\) failed", r"exited with status 127"]),
            ('crash', [r"Store Page Fault", r"terminated by SIGSEGV \(-11\)"]),
            ('/bin/hello back', [r"argv\[0\] = '/bin/hello'", r"argv\[1\] = 'back'"]),
        ])


def trace(d):
    proc = d / MINIOS_BOOK_EXEC_SYSCALL_PATH
    sched = d / "kernel/sched/sched.cpp"
    replace(sched, "child->ctx.sp = reinterpret_cast<u64>(child_tf);", r'''child->ctx.sp = reinterpret_cast<u64>(child_tf);
    kprintf("[fork] p=%u c=%u pc=%lx child_a0=%lu roots_differ=%d\n",
            parent->pid, child->pid, child_tf->sepc, child_tf->regs[10],
            child_mm->page_table != parent->mm->page_table);''')
    replace(proc, "case SYS_EXECVE: {", r'''case SYS_EXECVE: {
        u64 book_old = arch::read_satp();
        kprintf("[exec] pid=%u pc=%lx next=%lx path=%lx argv=%lx n=%lu\n",
                cur->pid, tf->sepc - 4, tf->sepc, a0, a1, a2);''')
    replace(proc, "return; // TrapFrame already", r'''kprintf("[enter] pid=%u new_root=%d pc=%lx sp=%lx a0=%lu a1=%lx spp=%lu\n",
                    cur->pid, book_old != arch::read_satp(), tf->sepc,
                    tf->regs[2], tf->regs[10], tf->regs[11], (tf->sstatus >> 8) & 1);
            for (usize i = 0; i <= kargc; ++i) {
                u64 ptr = 0;
                copy_from_user(&ptr, tf->regs[11] + i * 8, 8);
                kprintf("[slot] %lu=%lx\n", i, ptr);
            }
            return; // TrapFrame already''')
    replace(proc, "delete[] kargs;\n        ret = -1;", r'''delete[] kargs;
        kprintf("[failed] pid=%u old_root=%d next=%lx\n",
                cur->pid, book_old == arch::read_satp(), tf->sepc);
        ret = -1;''')
    replace(proc, "case SYS_GETPID: {", r'''case SYS_GETPID: {
        kprintf("[getpid] pid=%u pc=%lx next=%lx\n", cur->pid, tf->sepc-4, tf->sepc);''')
    replace(proc, "ret = static_cast<i64>(sched::wait_pid(static_cast<u32>(a0)));", r'''ret = static_cast<i64>(sched::wait_pid(static_cast<u32>(a0)));
        kprintf("[wait] p=%u c=%lu status=%ld\n", cur->pid, a0, ret);''')


def layout(args):
    sp = 0x7ffff000 - 16
    pointers = []
    for arg in args:
        sp -= len(arg.encode()) + 1
        pointers.append(sp)
    pointers.append(0)
    sp = ((sp & ~15) - 8*len(pointers)) & ~15
    return [rf"new_root=1 pc=40000000 sp={sp:x} a0={len(args)} a1={sp:x} spp=0",
            *[rf"\[slot\] {i}={p:x}\n" for i, p in enumerate(pointers)],
            *[rf"argv\[{i}\] = '{re.escape(s)}'" for i, s in enumerate(args)],
            r"\[wait\] .*status=0"]


def stack():
    with snapshot("15") as d:
        trace(d)
        play(d, [
            ('hello "red blue" 42', [r"child_a0=0 roots_differ=1", *layout(["hello", "red blue", "42"])]),
            ('/bin/hello "red blue" 42', layout(["/bin/hello", "red blue", "42"])),
            ('hello ""', layout(["hello", ""])),
            ('hello ' + "a"*128, layout(["hello", "a"*127])),
            ('hello ' + " ".join(map(str, range(1, 17))), layout(["hello", *map(str, range(1, 16))])),
            ('echo prior > /tmp/log', []),
            ('/tmp/log', [r"old_root=1", r"\[wait\] .*status=127"]),
        ])

def pages():
    with snapshot("15") as d:
        replace(d / "kernel/proc/elf.cpp", "#include <proc/elf.hpp>",
                "#include <proc/elf.hpp>\n#include <lib/panic.hpp>")
        for src, anchor, probe in [(MINIOS_BOOK_EXEC_SYSCALL_PATH, "sched::Task *ush =", "pages"),
                                   ("kernel/proc/elf.cpp", "if (seg_end > max_end)", "compare")]:
            replace(d / src, anchor, (MINIOS_BOOK_EXEC_LAB_DIR / f"{probe}.hpp").read_text() + "\n" + anchor)
        with interactive(d, *devices(d, "4")) as io:
            out = io(b"\x1b[0m# ").decode().split("[phase9] U-Mode")[-1]
            print("\n".join(line for line in out.splitlines() if line.startswith(("[checked]", "[image]"))))
            check(out, r"stack_pages=2 sp=7fffeff0")
            expected = {}
            rights = iter(("1b", "13", "17"))
            for start, copied, zero in re.findall(r"\[checked\] va=(\w+) copied=(\d+) zero=(\d+)", out):
                addr = int(start, 16)
                flags = next(rights)
                for va in range(addr, addr+int(copied)+int(zero), 4096):
                    expected[va] = flags
            equal(set(expected.values()), {"1b", "13", "17"}, "three PT_LOAD types")
            equal({int(a, 16): f for a, f in re.findall(r"\[image\] va=(\w+) bits=(\w+)", out)},
                  expected, "per-page rights")
            io(b"Shutting down via OpenSBI SRST", b"exit\r")


def offset():
    with snapshot("15") as d:
        anchor = "int64_t pid = user::getpid();"
        replace(d / "user/hello.cpp", anchor, (MINIOS_BOOK_EXEC_LAB_DIR / "offset.hpp").read_text() + "\n" + anchor)
        proc = d / MINIOS_BOOK_EXEC_SYSCALL_PATH
        anchor = "isize n = fs::read(f, kbuf, chunk);"
        replace(proc, anchor, r'''kprintf("[fd] table=%p file=%p off=%lu refs=%u\n",
                        cur->fd_table, f, f->offset, f->refcount.load(lib::MemoryOrder::Acquire));
                ''' + anchor)
        runs = play(d, [
            ("hello shared", [r"off=1 refs=2", r"\[child\] inherited n=2 data=BC",
                              r"off=3 refs=1", r"mode=shared status=23 data=DE"]),
            ("hello reopen", [r"off=1 refs=1", r"\[child\] inherited n=2 data=BC",
                              r"mode=reopen status=23 data=BC"]),
        ])
        for out, shared in zip(runs, (True, False)):
            rows = re.findall(r"\[fd\] table=(\w+) file=(\w+) off=(\d+) refs=(\d+)", out)
            equal(len(rows), 3 if shared else 4, "reads")
            equal(rows[0][:2], rows[-1][:2], "same parent table and file")
            equal(rows[0][0] != rows[-2][0], True, "distinct tables")
            equal(rows[0][1] == rows[-2][1], shared, "inherited vs reopened file")


def abi():
    with snapshot("15") as d:
        run(d, "make", "compdb")
        db = json.loads((d / "compile_commands.json").read_text())
        kn = (d / "kernel/proc/include/proc/syscall.hpp").read_text()
        un = (d / "user/syscall_user.hpp").read_text()
        pattern = r"\b(SYS_\w+|SYSINFO_\w+)\s*=\s*(\d+);"
        equal(dict(re.findall(pattern, kn)), dict(re.findall(pattern, un)), "call numbers")
        equal(len(re.findall(pattern, kn)), 34, "21 calls plus 13 subcommands")
        table = [
            ("UserStat", 40, "ino size nlink type fs_type", [0, 8, 16, 20, 24]),
            ("UserDirEnt", 88, "ino size type pad name", [0, 8, 16, 20, 24]),
            ("UserUptime", 24, "ticks cpus pad tasks", [0, 8, 12, 16]),
            ("UserMiniFsStats", 64, "version num_groups inodes_per_group total_blocks "
             "free_blocks total_inodes free_inodes ext_coalesces ext_tree_splits",
             [0, 4, 8, 16, 24, 32, 40, 48, 56]),
        ]
        for label in ("kernel", "user"):
            src = MINIOS_BOOK_EXEC_SYSCALL_PATH if label == "kernel" else "user/hello.cpp"
            args = next(e["arguments"] for e in db if e["file"].endswith("/"+src))
            f = d / src
            with f.open("a") as stream:
                for t, size, members, offsets in table:
                    name = ("user::"+t if label == "user" else
                            "fs::MiniFsStats" if t == "UserMiniFsStats" else "proc::syscall::"+t)
                    print(f"static_assert(sizeof({name}) == {size});", file=stream)
                    for field, offset in zip(members.split(), offsets):
                        print(f"static_assert(__builtin_offsetof({name},{field}) == {offset});",
                              file=stream)
                    print(name, size, offsets)
            run(d, *args[:args.index("-c")], "-fsyntax-only", src)
        print("both RV64 translation units passed")


def lifetime():
    with snapshot("15") as d:
        # Check images in the temporary tree using the guest's own VFS and ELF loader.
        anchor = "bool do_execve(sched::Task *cur,"
        proc = d / MINIOS_BOOK_EXEC_SYSCALL_PATH
        replace(proc, anchor, (MINIOS_BOOK_EXEC_LAB_DIR / "lifetime.hpp").read_text()+"\n"+anchor)
        replace(proc, "mm::MmStruct *old_mm = cur->mm;", r'''mm::MmStruct *old_mm = cur->mm;
    book_images(old_mm, new_mm, kpath);''')
        replace(proc, "if (got != elf_sz) {", r'''kprintf("[read] bytes=%lu need=%lu\n", got, elf_sz);
    if (got != elf_sz) {''')
        replace(proc, "isize n = fs::read(ef, elf_buf + got, elf_sz - got);", r'''usize want = elf_sz - got;
        if (want > 4096) want = 4096;
        isize n = fs::read(ef, elf_buf + got, want);
        kprintf("[part] at=%lu want=%lu got=%ld\n", got, want, n);''')
        replace(proc, "if (old_mm) {", r'''kprintf("[switched] current_new=%d hardware_new=%d\n",
            cur->mm == new_mm, arch::read_satp() == mm::sv39::make_satp(new_mm->page_table));
    if (old_mm) {''')
        play(d, [("hello proof", [r"\[part\] at=4096 want=4096 got=4096",
                                  r"entry_diff=1 stack_diff=1 before_old=1",
                                  r"current_new=1 hardware_new=1", r"argv\[1\] = 'proof'"])])


def shortread():
    with snapshot("15") as d:
        trace(d)
        proc = d / MINIOS_BOOK_EXEC_SYSCALL_PATH
        replace(proc, "isize n = fs::read(ef, elf_buf + got, elf_sz - got);", r'''isize n = got ? 0 : fs::read(ef, elf_buf, 4096);
        kprintf("[partial] was=%lu n=%ld\n", got, n);''')
        play(d, [("hello proof", [r"was=0 n=4096", r"was=4096 n=0",
                                  r"old_root=1", r"\[wait\] .*status=127"]),
                 ("echo still_here", [r"\nstill_here\n"])])

MINIOS_BOOK_EXEC_TEST_CASES = [
    baseline, database, rebuild, segments, abi, pages, shell, stack, lifetime, shortread, offset,
]

def main():
    options = {fn.__name__: fn for fn in MINIOS_BOOK_EXEC_TEST_CASES}
    options['live'] = live
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", nargs="?", default="all", choices=["all", *options])
    case = parser.parse_args().case
    for fn in MINIOS_BOOK_EXEC_TEST_CASES if case == "all" else [options[case]]:
        print("---", fn.__name__, "---", flush=True)
        fn()


if __name__ == "__main__":
    main()
