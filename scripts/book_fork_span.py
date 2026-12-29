#!/usr/bin/env python3
"""Measure which pages separate at fork for a fixed byte interval on RV64 Linux."""
import argparse
from pathlib import Path
import tempfile

from book_fork import MINIOS_BOOK_FORK_LAB_DIR, guest, require
from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import tool
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS
from book_touch import initrd
from book_touch_walk import registers, remote, walk

MINIOS_BOOK_FORK_SPAN_PAGE_BYTES = 4096
MINIOS_BOOK_FORK_SPAN_TEST_CASES = [
    (0, 1),
    (MINIOS_BOOK_FORK_SPAN_PAGE_BYTES-1, 1),
    (MINIOS_BOOK_FORK_SPAN_PAGE_BYTES-1, 2),
    (MINIOS_BOOK_FORK_SPAN_PAGE_BYTES, MINIOS_BOOK_FORK_SPAN_PAGE_BYTES),
    (MINIOS_BOOK_FORK_SPAN_PAGE_BYTES+1, MINIOS_BOOK_FORK_SPAN_PAGE_BYTES),
    (2*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES+8, 3*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES-8),
    (2*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES+8, 3*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES-7),
    (7*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES-1, MINIOS_BOOK_FORK_SPAN_PAGE_BYTES+1),
    (8*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES-1, 1),
    (0, 8*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES),
]


def snapshot(send, root, addr):
    pages, writable = [], 0
    for i in range(8):
        page = walk(send, root, addr + i*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES, verbose=False)
        require(page is not None, f"missing page {i}")
        pages.append(page[0])
        writable |= int(page[1]) << i
    require(len(set(pages)) == 8, "unexpected alias in one process")
    return pages, writable


def experiment(d, image, start, size, release):
    mode = "released" if release else "held"
    run(d, tool("clang"), "--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d",
        f"-DSTART_BYTE={start}", f"-DNBYTES={size}", *(["-DRELEASE"] if release else []),
        "-c", MINIOS_BOOK_FORK_LAB_DIR/"span.S", "-o", "user.o")
    run(d, tool("ld.lld"), "-T", MINIOS_BOOK_LABS_ROOT_DIR/"user/user.ld", "-o", "init", "user.o")
    sym = run(d, tool("llvm-nm"), "-n", "init")
    (d/"ram.cpio").write_bytes(initrd((d/"init").read_bytes()))
    cmd = list(MINIOS_BOOK_TERMINAL_QEMU_ARGS)
    cmd[cmd.index("-m")+1] = "512M"
    cmd.extend(["-smp", "1", "-cpu", "rv64,sv48=false,sv57=false",
                "-nic", "none", "-kernel", image, "-initrd", "ram.cpio", "-append",
                "console=ttyS0 nokaslr rdinit=/init panic=1 transparent_hugepage=never"])
    mask = sum(
        1 << i for i in range(8)
        if start < (i+1)*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES and i*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES < start+size
    )
    expected = 0 if release else mask
    with guest(d, cmd) as (dbg, send):
        for name in ("before_fork", "child_scan", "parent_back"):
            pc = int(check(sym, r"([0-9a-f]+) T "+name+r"\b")[1], 16)
            bp = f"1,{pc:x},4"
            require(remote(dbg, "Z"+bp) == "OK", "install breakpoint")
            require(remote(dbg, "c")[:3] in ("T05", "S05"), "expected breakpoint")
            current, a, end, root = registers(send, False)
            require(current == pc and end-a == 8*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES
                    and a % MINIOS_BOOK_FORK_SPAN_PAGE_BYTES == 0 and root >> 60 == 8,
                    "wrong guest stop")
            pages, w = snapshot(send, root, a)
            if name == "before_fork":
                base, parent, old = a, root, pages
                require(w == 255, "initial write permission")
            elif name == "child_scan":
                require(base == a and (root ^ parent) & ((1 << 44)-1), "child root")
                other, pw = snapshot(send, parent, a)
                diff = sum(1 << i for i in range(8) if pages[i] != other[i])
                print(f"{mode} start={start} len={size} cover={mask:02x} "
                      f"diff={diff:02x} child_w={w:02x} parent_w={pw:02x}")
                print(" parent", *(f"{x:x}" for x in other))
                print(" child ", *(f"{x:x}" for x in pages), flush=True)
                require(old == other and diff == w == pw == expected, "mask mismatch")
                require(all(x == old[i] or x not in old for i, x in enumerate(pages)),
                        "unexpected cross-process alias")
            else:
                require((base, parent, old) == (a, root, pages), "parent after wait")
            require(remote(dbg, "z"+bp) == "OK", "remove breakpoint")
    log = (d/"console").read_text()
    check(log, r"\[span\] OK")
    print(" ", check(log, r"Linux version \S+")[0], "words=4096 OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux", type=Path, required=True)
    parser.add_argument("--range", nargs=2, type=int, metavar=("OFFSET", "LENGTH"))
    args = parser.parse_args()
    for offset, length in [args.range] if args.range else MINIOS_BOOK_FORK_SPAN_TEST_CASES:
        if offset < 0 or length <= 0 or offset+length > 8*MINIOS_BOOK_FORK_SPAN_PAGE_BYTES:
            parser.error("choose a nonempty subrange of 32768 bytes")
        for early in (False, True):
            with tempfile.TemporaryDirectory(prefix="minios-span-") as tmp:
                experiment(Path(tmp), args.linux.resolve(strict=True), offset, length, early)
