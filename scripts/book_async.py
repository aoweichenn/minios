#!/usr/bin/env python3
"""Chapter 11. Run probes in disposable copies of lesson-09."""
import argparse
import os
import select
import subprocess
import time

from book_labs import MINIOS_BOOK_LABS_ROOT_DIR, check, run
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, snapshot, tool

MINIOS_BOOK_ASYNC_LAB_DIR = MINIOS_BOOK_LABS_ROOT_DIR / "docs/labs/async"
MINIOS_BOOK_ASYNC_QEMU_ARGS = [
    "qemu-system-riscv64", "-machine", "virt", "-bios", "default", "-nographic", "-m", "128M",
]
MINIOS_BOOK_ASYNC_EXPECTED_OUTPUT = {
    "layout": ["layout sqe=48 cqe=24 bytes=2560 align=64 page_off=0",
               "offsets 0 64 128 192 200 1736 2504"],
    "wrap": ["full sq=4294967294/30 cq=4294967294/4294967294",
             "wrap ids=100/101/102 last=131 accept=0",
             "drained sq=30/30 cq=4294967294/30", "reused sq=31/31 cq=31/31"],
    "borrow": ["borrow refs=1/1 size=0 id=70 len=3", "borrow enter=2 write=3 read=3 text=bat"],
    "cursor": ["cursor 0 res=3 text=cde f=5 other=0", "cursor 1 res=1 text=f f=6 other=0",
               "cursor 2 res=3 text=abc f=6 other=3", "cursor 3 res=3 text=abc f=3 other=3"],
    "chain": ["chain done=8 size=2"] + [f"id={i} res={res}" for i, res in
                                        enumerate([2, -1, -125, -125, 0, 2, 0, 0], 1)],
    "split": ["split=0 last=2 res=-1/-125", "split=1 last=1 res=-1/0"],
    "ready": ["ready first=1 second=0 cq=1", "ready after=0 peek=0"],
    "blocked": ["posted sq=0/2 cq=0/0", "waiting sq=1/2 cq=0/0", "released sq=2/2 cq=0/2",
                "blocked enter=0 res=1/0 text=Q"],
    "pressure": ["saturated sq=33/65 cq=0/32", "pressure size=2 accept=0",
                 "after-one sq=34/65 cq=1/33", "finished sq=65/65 cq=65/65"],
    "credit": ["credit sent=257 got=257 high=24 calls=37", "credit sq=257/257 cq=257/257"],
    "stop": ["stop mode=0 size=0", "stop mode=1 size=0", "stop mode=2 size=2"],
    "hist": ["mask 4/3/2/3", "clamp 2/2/2/6"],
    "verify_only": ["verify off=-1 ok=0 backward jump/loop forbidden (must be DAG)",
                    "verify off=0 ok=0 backward jump/loop forbidden (must be DAG)",
                    "verify off=1 ok=1 verified", "verify off=2 ok=0 jump target out of bounds",
                    "verify src=5 read of uninitialized src register",
                    "verify len=3 program must terminate with EXIT"],
    "meet": [f"meet pc={i} in={a} out={b}" for i, (a, b) in enumerate(
        [(2, 2), (2, 6), (6, 7), (7, 7), (2, 3), (3, 3), (3, 3), (3, 3)])] +
        ["diamond 16/16/16/208"],
    "stream": [f"stream id={i} res={n}" for i, n in enumerate([64, 64, 33, 16, 1, 0, -1])] +
        ["stream eof=1 errors=1", "bytes 1/1/1/2"],
    "dispatch": ["dispatch text=red keep=1/1/1/0"],
    "batch": ["rejected sq=0/31 cq=0/0", "midpoint done=0 ready=0",
              "published sq=31/33 cq=31/31", "batch res=-1/-125", "polled sq=128/128 cq=128/128"],
    "pump": ["pump stall=0 bytes=4179 reads=18 writes=327 total=345",
             "pump stall=1 bytes=26 reads=1 writes=3 total=4"],
}


def probes(d, names):
    k = d / "kernel/init/kmain.cpp"
    s = k.read_text()
    start = s.index("    sched::run_selftests();")
    end = s.index("    sbi::shutdown();", start)
    k.write_text('extern "C" void book_async();\n' + s[:start] + """
    fs::init();
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    book_async();
    kprintf("[async] done\\n");
""" + s[end:].split("#endif", 1)[0] + "}\n")
    with (d / "kernel/io/io_uring.cpp").open("a") as out:
        for unit in ("support", "ring", "worker", "observe", "transfer"):
            out.write("\n" + (MINIOS_BOOK_ASYNC_LAB_DIR / (unit + ".hpp")).read_text())
        out.write('\nextern "C" void book_async() {\n')
        for name in names:
            out.write(f"    book::{name}();\n")
        out.write("}\n")
    build = run(d, "make", "-j4", "build")
    for line in build.splitlines():
        if "warning:" in line:
            print(line)
    log = run(d, *MINIOS_BOOK_ASYNC_QEMU_ARGS, "-smp", "1", "-nic", "none", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH)
    check(log, r"\[async\] done")
    if "stream" in names:
        check(log, r"Mini-eBPF Map buckets: b0=1 b1=1 b2=1 b3=2\b")
    if "dispatch" in names:
        check(log, r"usage: cat <path>")
        check(log, r"Unknown command: 'missing'")
    lines = [x[7:] for x in log.splitlines() if x.startswith("[book] ")]
    print(*lines, sep="\n")
    if "stream" in names:
        print(check(log, r"Mini-eBPF Map buckets: .*").group())
    expected = [x for name in names for x in MINIOS_BOOK_ASYNC_EXPECTED_OUTPUT[name]]
    if lines != expected:
        raise SystemExit(f"Observations differ. Expected {expected!r}")


def baseline(d):
    log = run(d, "make", "-j4", "test-p9")
    print(*[x for x in log.splitlines() if x.startswith("[phase9]")], sep="\n")
    print(check(log, r"\[OK\].*").group())


def assembly(d):
    run(d, "make", "-j4", "build")
    code = run(d, tool("llvm-objdump"), "-d", "-C", MINIOS_BOOK_MACHINE_ELF_PATH)
    symbols = run(d, tool("llvm-nm"), "-C", "-S", MINIOS_BOOK_MACHINE_ELF_PATH)
    print(check(symbols, r"(?m)^.*::g_bpf_map$").group())
    for symbol in ["io::IoUring::submit_sqe(", "io::IoUring::peek_cqe(", "bpf::exec(", "bpf::map_get("]:
        header = next(x for x in code.splitlines() if "<" + symbol in x and x.endswith(">:"))
        start = code.index(header)
        stop = next(x for x in code[start:].splitlines()[1:] if x.endswith(">:") and "<." not in x)
        print(code[start:code.index(stop, start)])



def serial(d):
    run(d, "make", "-j4", "build", "INTERACTIVE=1")
    with (d / "build/disk.img").open("wb") as disk:
        disk.truncate(4 * 1024 * 1024)
    cmd = MINIOS_BOOK_ASYNC_QEMU_ARGS + ["-smp", "4", "-drive", "file=build/disk.img,if=none,format=raw,id=hd0",
                  "-device", "virtio-blk-device,drive=hd0", "-netdev", "user,id=net0",
                  "-device", "virtio-net-device,netdev=net0", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH]
    proc = subprocess.Popen(cmd, cwd=d, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, bufsize=0)

    def receive(marker):
        deadline = time.monotonic() + 40
        data = bytearray()
        while marker not in data:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                raise SystemExit(f"Serial timeout {data[-800:]!r}")
            part = os.read(proc.stdout.fileno(), 4096)
            if not part:
                raise SystemExit(f"Serial closed {data[-800:]!r}")
            data.extend(part)
        return bytes(data).replace(b"\r", b"")

    try:
        prompt = b"minios> "
        receive(prompt)
        for line, result in [(b"bpf", b"\nMini-eBPF Map buckets: b0=4 b1=3 b2=5 b3=0\n"),
                             (b"write /tmp/cli abx\x7fc def", b"\x08 \x08c def\n"),
                             (b"cat /tmp/cli", b"\nabc\n"), (b"cat", b"\nusage: cat <path>\n"),
                             (b"exit", b"Powering off via OpenSBI SRST...")]:
            proc.stdin.write(line + b"\r")
            observed = receive(result if line == b"exit" else prompt)
            if result not in observed:
                raise SystemExit(f"UART mismatch {observed!r}")
            print(f"uart {line!r} -> {result!r}")
        if proc.wait(timeout=10) != 0:
            raise SystemExit("QEMU exit failed")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case", choices=["all", "single", "asm", "serial", "baseline", *MINIOS_BOOK_ASYNC_EXPECTED_OUTPUT],
                            default="all", nargs="?")
    case = p.parse_args().case
    if case in MINIOS_BOOK_ASYNC_EXPECTED_OUTPUT or case in ("single", "all"):
        with snapshot("09") as d:
            probes(d, [case] if case in MINIOS_BOOK_ASYNC_EXPECTED_OUTPUT else list(MINIOS_BOOK_ASYNC_EXPECTED_OUTPUT))
    if case == "asm":
        with snapshot("09") as d:
            assembly(d)
    if case in ("serial", "all"):
        with snapshot("09") as d:
            serial(d)
    if case in ("baseline", "all"):
        with snapshot("09") as d:
            baseline(d)


if __name__ == "__main__":
    main()
