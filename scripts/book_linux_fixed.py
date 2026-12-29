#!/usr/bin/env python3
"""Use the Linux io_uring ABI in a disposable RV64 guest."""
import argparse
from pathlib import Path
import tempfile

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import tool
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS
from book_touch import MINIOS_BOOK_TOUCH_LAB_DIR, initrd


def experiment(d, image, walk):
    run(d, tool("clang"), "--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d",
        "-O2", "-fno-pic", "-ffreestanding", "-nostdlib", "-Wall", "-Werror",
        "-c", MINIOS_BOOK_TOUCH_LAB_DIR / "linux_fixed.c", "-o", "user.o")
    run(d, tool("ld.lld"), "-T", MINIOS_BOOK_LABS_ROOT_DIR / "user/user.ld", "-o", "init", "user.o")
    (d / "ram.cpio").write_bytes(initrd((d / "init").read_bytes(), proof=True))
    qemu = list(MINIOS_BOOK_TERMINAL_QEMU_ARGS)
    qemu[qemu.index("-m")+1] = "512M"
    command = [*qemu, "-smp", "1", "-nic", "none", "-kernel", image, "-initrd", "ram.cpio",
               "-append", "console=ttyS0 nokaslr rdinit=/init panic=1 transparent_hugepage=never"]
    if walk:
        from book_touch_walk import trace
        sym = run(d, tool("llvm-nm"), "-n", "init")
        labels = ("before_register","after_register","after_io","after_unregister")
        points = {k: int(check(sym, r"([0-9a-f]+) T "+k+r"\b")[1],16) for k in labels}
        log = trace(d, command, points, False, False, fixed=True)
    else:
        log = run(d,*command)
    for line in log.splitlines():
        if "Linux version" in line or "[fixed]" in line:
            print(line)
    check(log,r"\[fixed\] submitted=1 completions=1 tag=701 res=5")
    check(log,r"\[fixed\] subrange=CDEFG guards=0/0 unregistered")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--walk", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="minios-fixed-") as td:
        experiment(Path(td), args.linux.resolve(strict=True), args.walk)
