#!/usr/bin/env python3
"""Match three stores to QEMU trap records on lesson-20 and an optional local Linux Image."""
import argparse
from pathlib import Path
import re
import tempfile
from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, snapshot, tool
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build

MINIOS_BOOK_TOUCH_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/observability"


def initrd(program, proof=False):
    # newc, uncompressed. No external rootfs utilities or privileges.
    out = bytearray()

    def entry(name, mode, content=b"", minor=0):
        data = name.encode() + b"\x00"
        fields = (len(out)+1, mode, 0, 0, 1, 0, len(content), 0, 0,
                  5 if minor else 0, minor, len(data), 0)
        out.extend(b"070701" + b"".join(b"%08x" % n for n in fields) + data)
        out.extend(bytes(-len(out) % 4))
        out.extend(content)
        out.extend(bytes(-len(out) % 4))

    entry("dev", 0o040755)
    entry("dev/console", 0o020600, minor=1)
    if proof:
        entry("proof", 0o100444, b"ABCDEFGHIJKLMN")
    entry("init", 0o100755, program)
    entry("TRAILER!!!", 0)
    out.extend(bytes(-len(out) % 512))
    return out


def build_user(d, mini, read_first):
    flags = ["-DMINI"] if mini else []
    loads = ("load_a", "load_b") if read_first else ()
    if read_first:
        flags.append("-DREAD_FIRST")
    run(d, tool("clang"), "--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d",
        *flags, "-c", MINIOS_BOOK_TOUCH_LAB_DIR / "touch.S", "-o", "user.o")
    binary = "build/user_phase5.elf" if mini else "init"
    (d / "build").mkdir(exist_ok=True)
    # The same text base for both programs.
    run(d, tool("ld.lld"), "-T", d / "user/user.ld" if mini else MINIOS_BOOK_LABS_ROOT_DIR / "user/user.ld",
        "-o", binary, "user.o")
    symbols = run(d, tool("llvm-nm"), "-n", binary)
    return {name: int(check(symbols, r"([0-9a-f]+) T "+name+r"\b")[1],16)
            for name in (*loads, "first", "repeat", "second", "check_data")}


def boot(d, image=None, walk=False, read_first=False, sv39=False):
    mini = image is None
    symbols = build_user(d, mini, read_first)
    if mini:
        main = d / "kernel/init/kmain.cpp"
        text = main.read_text()
        main.write_text(text[:text.index("    // Phase 6:")] + "    sbi::shutdown();\n}\n")
        build(d)
        args = ["-kernel", MINIOS_BOOK_MACHINE_ELF_PATH]
    else:
        (d / "ram.cpio").write_bytes(initrd((d / "init").read_bytes()))
        args = ["-kernel", image, "-initrd", "ram.cpio", "-append",
                "console=ttyS0 nokaslr rdinit=/init panic=1 transparent_hugepage=never"]
    qemu = list(MINIOS_BOOK_TERMINAL_QEMU_ARGS)
    qemu[qemu.index("-m") + 1] = "512M"
    if sv39:
        qemu.extend(["-cpu", "rv64,sv48=false,sv57=false"])
    command = [*qemu, "-smp", "1", "-nic", "none", "-d", "int",
              "-D", "traps", *args]
    if walk:
        from book_touch_walk import trace
        log = trace(d, command, symbols, mini, sv39)
    else:
        log = run(d, *command)
    for line in log.splitlines():
        if any(k in line for k in ("Linux version", "[touch]", "Demand Paging (faults=")):
            print(line)
    if mini:
        check(log, r"Demand Paging \(faults=2\) \+ COW fork \(cow=1\): PASS")
    else:
        check(log, "Linux version")
    check(log, r"\[touch\] values OK")
    symbols.pop("check_data")
    faults = {n: [] for n in symbols}
    for line in (d / "traps").read_text().splitlines():
        m = re.search(r"cause:(?:0x)?0*([df]), epc:(?:0x)?([0-9a-f]+), tval:(?:0x)?([0-9a-f]+)", line)
        if not m:
            continue
        cause, pc, va = (int(n, 16) for n in m.groups())
        for name, addr in symbols.items():
            if pc == addr and cause == (13 if name.startswith("load") else 15):
                faults[name].append(va)
    for name, pc in symbols.items():
        print(f"{name:6} pc={pc:#x} faults={len(faults[name])} va=" +
              ",".join(hex(x) for x in faults[name]))
    stores = [0, 0, 0] if mini and read_first else [1, 0, 1]
    expected = ([1, 1] if read_first else []) + stores
    values = [v[0] for v in faults.values() if v]
    if ([len(v) for v in faults.values()] != expected or
            values[1]-values[0] != 4096 or values != values[:2]*(len(values)//2)):
        raise SystemExit(f"Expected faults {expected} on adjacent 4 KiB pages. "
                         "Check QEMU -d int format, page size, THP and user PC.")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--linux", type=Path, help="optional local RISC-V 64 Linux Image")
    ap.add_argument("--walk", action="store_true", help="stop the two guests to inspect PTEs")
    ap.add_argument("--read-first", action="store_true", help="load and check both zeros before writing")
    ap.add_argument("--sv39", action="store_true", help="limit QEMU CPU to three translation levels")
    args = ap.parse_args()
    opts = dict(walk=args.walk, read_first=args.read_first, sv39=args.sv39)
    with snapshot("20") as d:
        boot(d, **opts)
    if args.linux:
        with tempfile.TemporaryDirectory(prefix="minios-touch-") as td:
            boot(Path(td), args.linux.resolve(strict=True), **opts)


if __name__ == "__main__":
    main()
