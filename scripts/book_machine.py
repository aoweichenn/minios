#!/usr/bin/env python3
"""Companion experiments for chapters 1-3. Run from a checkout with lesson tags."""
import argparse
from contextlib import contextmanager
from pathlib import Path
import re
import shutil
import struct
import tempfile

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run

MINIOS_BOOK_MACHINE_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/machine"
MINIOS_BOOK_MACHINE_ELF_PATH = "build/kernel.elf"
MINIOS_BOOK_MACHINE_LLVM_DIR = Path("/opt/homebrew/opt/llvm/bin")


def tool(name):
    return str(MINIOS_BOOK_MACHINE_LLVM_DIR / name) if (MINIOS_BOOK_MACHINE_LLVM_DIR / name).is_file() else name


@contextmanager
def snapshot(number):
    with tempfile.TemporaryDirectory(prefix="minios-machine-") as tmp:
        d = Path(tmp)
        run(MINIOS_BOOK_LABS_ROOT_DIR, "git", "archive", "-o", str(d / "lesson.tar"), "lesson-" + number)
        run(d, "tar", "-xf", "lesson.tar")
        yield d


def replace(path, old, new):
    source = path.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"Expected exactly one {old!r} in {path}")
    path.write_text(source.replace(old, new))


def boot(d):
    run(d, "make", "clean")
    run(d, "make", "-j4", "build")
    log = run(d, "make", "run", "SMP=1")
    check(log, "[Ss]elf-checks complete")
    return log


def disassemble(d, *names):
    text = run(d, tool("llvm-objdump"), "-d", "-C", MINIOS_BOOK_MACHINE_ELF_PATH)
    for name in names:
        start = check(text, r"(?m)^[a-f0-9]+ <" + re.escape(name) + r">:")
        block = text[start.start():].split("\n\n", 1)[0]
        print("\n".join(block.splitlines()[:40]))


def records():
    with snapshot("00") as d:
        shutil.copy(MINIOS_BOOK_MACHINE_LAB_DIR / "records.cpp", d / "kernel/init/records.cpp")
        replace(d / "Makefile", "CXX_SRCS :=", "CXX_SRCS := kernel/init/records.cpp")
        main = d / "kernel/init/kmain.cpp"
        replace(main, 'extern "C" {', 'extern "C" {\nvoid run_records();')
        replace(main, "    print_memory_layout();", "    print_memory_layout();\n    run_records();")
        entry = d / "kernel/arch/riscv64/boot/entry.S"
        seed = "    la t2, zero_probe\n    li t3, 0x5a\n    sd t3, 0(t2)\n"
        replace(entry, "    la t0, __bss_start", seed + "    la t0, __bss_start")
        log = boot(d)
        disassemble(d, "charge", "sum9", "bill")
        row = check(log, r"\[slots\] base=(\w+) field=(\w+) count=0 bytes=1024 bill=1084 reject=0")
        if int(row[2], 16) - int(row[1], 16) != 56:
            raise SystemExit("unexpected Slot layout")
        print(row[0])
        print(check(log, r"(?m)^\[boot\] zero_probe=0$")[0])
        # Negative control: omit just the target store in the .bss loop.
        replace(entry, "    sd zero, 0(t0)", "    beq t0, t2, 1f\n    sd zero, 0(t0)\n1:")
        print("[one word skipped]", check(boot(d), r"\[boot\] zero_probe=5a")[0])


def line_misses(addresses, sets=64, ways=8, width=64):
    """Cold, physically indexed, true LRU, demand reads only."""
    lines = [[] for _ in range(sets)]
    misses = 0
    for addr in addresses:
        tag, index = divmod(addr // width, sets)
        group = lines[index]
        if tag in group:
            group.remove(tag)
        else:
            misses += 1
            if len(group) == ways:
                group.pop(0)
        group.append(tag)
    return misses


def cache():
    print("Model only: 64 sets x 8 ways x 64 bytes, LRU, cold start")
    for n, stride, expected in [(8, 4096, 8), (9, 4096, 36), (9, 4160, 9),
                                (9, 64, 9), (9, 8, 2)]:
        addresses = [0x80200000 + i * stride for i in range(n)] * 4
        misses = line_misses(addresses)
        fully = line_misses(addresses, sets=1, ways=512)
        if misses != expected or fully != len(set(a // 64 for a in addresses)):
            raise SystemExit("cache model failed")
        print(f"n={n} stride={stride:4} reads={4*n} misses={misses:2} fully={fully}")
    # Same matrix, same number of reads, same addresses, different order.
    for rows in (8, 9, 64):
        for pitch in (512, 520):
            table = [[(r * pitch + c) * 8 for c in range(512)] for r in range(rows)]
            along = line_misses(a for row in table for a in row)
            across = line_misses(a for col in zip(*table) for a in col)
            if along != rows * 64 or across != (rows * 512 if pitch == 512 and rows > 8 else along):
                raise SystemExit("matrix miss count mismatch")
            print(f"rows={rows:2} pitch={pitch} row-miss={along} column-miss={across}")


def loads(path):
    data = path.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        raise SystemExit("Expected ELF64 little-endian")
    entry, phoff = struct.unpack_from("<QQ", data, 24)
    size, count = struct.unpack_from("<HH", data, 54)
    print(f"entry={entry:x} phoff={phoff} entsize={size} count={count}")
    for i in range(count):
        kind, flags, offset, va, pa, filesz, memsz, align = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + i * size)
        if kind != 1:
            continue
        if filesz > memsz or offset + filesz > len(data) or va % align != offset % align:
            raise SystemExit("inconsistent LOAD")
        print(f"LOAD off={offset:x} va={va:x} pa={pa:x} file={filesz:x} "
              f"mem={memsz:x} flags={flags} align={align:x}")


def image():
    with snapshot("00") as d:
        for relaxed in (True, False):
            if not relaxed:
                replace(d / "Makefile", "LDFLAGS :=", "LDFLAGS := --no-relax")
            log = boot(d)
            check(log, r"global constructors: OK")
            print("relax" if relaxed else "no-relax")
            loads(d / MINIOS_BOOK_MACHINE_ELF_PATH)
            if relaxed:
                obj = "build/kernel/arch/riscv64/boot/entry.o"
                rel = run(d, tool("llvm-objdump"), "-dr", obj)
                for line in rel.splitlines():
                    if "R_RISCV_PCREL" in line or "R_RISCV_CALL" in line:
                        print(line.strip())
            asm = run(d, tool("llvm-objdump"), "-d", MINIOS_BOOK_MACHINE_ELF_PATH)
            start = asm.split("<_start>:\n", 1)[1].split("<.Lpark>:", 1)[0]
            print(start.rsplit("\n", 1)[0])
            if relaxed:
                disassemble(d, "sbi::get_spec_version()", "drivers::uart::putc(char)")
            print(check(log, r"PerCpu bound.*")[0])


def properties(data):
    """Read a QEMU version-17 DTB. This is a teaching walker, not a validator."""
    magic, total, pos, strings, _, version, _, _, nstr, nstruct = struct.unpack_from(
        ">10I", data)
    if magic != 0xd00dfeed or version != 17 or total > len(data):
        raise ValueError("invalid or unsupported DTB header")
    end = pos + nstruct
    if end > total or strings + nstr > total:
        raise ValueError("block outside DTB")
    print(f"total={total:#x} struct={pos:#x}+{nstruct:#x} strings={strings:#x}+{nstr:#x}")
    stack = []
    while pos + 4 <= end:
        token, = struct.unpack_from(">I", data, pos)
        pos += 4
        if token == 1:
            stop = data.index(b"\0", pos, end)
            stack.append(data[pos:stop].decode("ascii"))
            pos = (stop + 4) & ~3
        elif token == 2 and stack:
            stack.pop()
        elif token == 3 and stack and pos + 8 <= end:
            length, off = struct.unpack_from(">II", data, pos)
            pos += 8
            if length > end - pos or off >= nstr:
                raise ValueError("property outside block")
            stop = data.index(b"\0", strings + off, strings + nstr)
            name = data[strings + off:stop].decode("ascii")
            yield "/".join(stack) or "/", name, data[pos:pos + length]
            pos = (pos + length + 3) & ~3
        elif token == 4:
            continue
        elif token == 9 and not stack:
            return
        else:
            raise ValueError(f"unexpected token {token} at {pos - 4:#x}")
    raise ValueError("missing FDT_END")


def tree():
    with tempfile.TemporaryDirectory(prefix="minios-dtb-") as tmp:
        d = Path(tmp)
        for cpus, mib in [(1, 128), (4, 256)]:
            run(d, "qemu-system-riscv64", "-machine", "virt,dumpdtb=virt.dtb",
                "-smp", str(cpus), "-m", f"{mib}M", "-display", "none")
            data = (d / "virt.dtb").read_bytes()
            print(f"{cpus} harts, {mib} MiB")
            print(data[:40].hex(" ", 4))
            ids = []
            ram = None
            for path, key, value in properties(data):
                if path.startswith("/cpus/cpu@") and path.count("/") == 2 and key == "reg":
                    ids.append(int.from_bytes(value, "big"))
                if path == "/memory@80000000" and key == "reg":
                    ram = struct.unpack(">QQ", value)
                if ((path in ("/", "/soc", "/cpus") and key in
                     ("#address-cells", "#size-cells", "timebase-frequency")) or
                    (path == "/soc/serial@10000000" and key in
                     ("reg", "clock-frequency", "interrupts"))):
                    print(path, key, value.hex(" ", 4))
            if sorted(ids) != list(range(cpus)) or ram != (0x80000000, mib << 20):
                raise SystemExit(f"Unexpected topology {ids} {ram}")
            print(f"harts={sorted(ids)} ram=[{ram[0]:#x},{sum(ram):#x})")


def events():
    with snapshot("01") as d:
        run(d, "git", "apply", str(MINIOS_BOOK_MACHINE_LAB_DIR / "events.patch"))
        shutil.copy(MINIOS_BOOK_MACHINE_LAB_DIR / "events.hpp", d / "kernel/lib/include/events.hpp")
        out = boot(d)
        for pattern in [r"\[trap\] Breakpoint handled.*insn_len=[24] bytes.",
                        r"\[frame\].*gap=288 .*t0=29 S=100 cause=3",
                        r"\[resume\] t0=42 SIE=0->0",
                        r"\[masked\] SIE=0 STIE=20 STIP=20 ticks=0",
                        r"\[timer-frame\] cause=8000000000000005 S=120 gap=288",
                        r"\[rx\] ip=1 SEIP=0->200 cause=8000000000000009 id=10 byte=41 count=1",
                        r"\[rx\] ip=1 SEIP=0->200 cause=8000000000000009 id=10 byte=42 count=2"]:
            print(check(out, pattern)[0])
        for variant in ("tail allowed", "keep leaf"):
            if variant == "keep leaf":
                replace(d / "kernel/init/kmain.cpp", "    lib::dump_stack();",
                        '    lib::dump_stack();\n    asm volatile("" ::: "memory");')
                out = boot(d)
                check(out, r"byte=42 count=2")
            print(variant)
            disassemble(d, "(anonymous namespace)::backtrace_probe_leaf()")
            print(check(out, r"(?m)(^  #\d+: ra=.*\n)+")[0], end="")
        # Delay only the first completion. Observe the second byte in the UART
        # before releasing the first request, then require both deliveries.
        replace(d / "kernel/arch/riscv64/trap/trap.cpp",
                "drivers::plic::complete(cpu.hartid, irq);",
                "if (lab::rx_count != 1) drivers::plic::complete(cpu.hartid, irq);")
        replace(d / "kernel/lib/include/events.hpp", "        arch::enable_irq();", """
        u64 ready = uart[5] & 1;
        if (round == 2) {
            KASSERT(rx_count == 1, "unexpected delivery before completion");
            drivers::plic::complete(hart, IRQ_UART0);
            fence_iorw_iorw();
        }
        arch::enable_irq();""")
        replace(d / "kernel/lib/include/events.hpp", '        kprintf("[rx]',
                '        if (round == 2) kprintf("[delayed] DR=%lu ", ready);\n'
                '        kprintf("[rx]')
        print(check(boot(d), r"\[delayed\] DR=1 \[rx\] ip=[01] SEIP=0->0 "
                             r"cause=8000000000000009 id=10 byte=42 count=2")[0])
    # Reproduce the store pair from charge in a fresh guest without RX probes.
    with snapshot("01") as d:
        header = d / "kernel/lib/include/split.hpp"
        shutil.copy(MINIOS_BOOK_MACHINE_LAB_DIR / "split.hpp", header)
        replace(d / "kernel/init/kmain.cpp", '#include "arch/csr.hpp"',
                '#include "split.hpp"\n#include "arch/csr.hpp"')
        replace(d / "kernel/init/kmain.cpp", 'asm volatile("ebreak");', "split::run();")
        trap = d / "kernel/arch/riscv64/trap/trap.cpp"
        replace(trap, '#include "arch/trap.hpp"', '#include "split.hpp"\n#include "arch/trap.hpp"')
        replace(trap, "tf->sepc += insn_len;", "split::inspect(tf, insn_len);")
        for skip, expected in [(0, 1024), (1, 1000)]:
            if skip:
                replace(header, "skip_store = false;", "skip_store = true;")
            out = boot(d)
            print(check(out, r"\[split\] pc=\w+ insn=9002 next=e588 count=0 bytes=1000 a0=1024 a3=0")[0])
            print(check(out, rf"\[split-return\] skip={skip} count=0 bytes={expected}")[0])
            print(check(out, r"\[phase1\] Synchronous ebreak trap: PASS.*")[0])


if __name__ == "__main__":
    modes = {"records": records, "cache": cache, "image": image, "tree": tree, "events": events}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=(*modes, "all"), nargs="?", default="all")
    mode = parser.parse_args().mode
    for name, experiment in modes.items():
        if mode in (name, "all"):
            print(f"--- {name} ---", flush=True)
            experiment()
