"""Optional LLDB session, one unmodified lesson-17 kernel in an isolated guest."""
import re
import shutil
import socket
import subprocess
import time

from book_labs import check
from book_machine import MINIOS_BOOK_MACHINE_ELF_PATH, snapshot
from book_terminal import MINIOS_BOOK_TERMINAL_QEMU_ARGS, build


def observe():
    if not shutil.which("lldb"):
        raise SystemExit("This optional case requires LLDB with a riscv64 target.")
    with snapshot("17") as d:
        build(d)
        with (d / "book.img").open("xb") as f:
            f.truncate(4 << 20)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        endpoint = f"127.0.0.1:{port}"
        commands = [
            "target create " + MINIOS_BOOK_MACHINE_ELF_PATH,
            "breakpoint set -K false -n fs::cowfs::create_snapshot",
            "gdb-remote " + endpoint,
            "continue", "memory read -f s -c 1 $a0",
            "breakpoint set -K false -r commit_new_root_locked",
        ]
        for _ in range(4):
            commands += ["continue", "memory read -f u -s 8 -c 1 $a0"]
        commands += ["breakpoint set -K false -n fs::page_cache::readahead"]
        for _ in range(3):
            commands += ["continue", "register read a1 a2"]
        commands += ["detach", "quit"]
        args = ["lldb", "-b"]
        for cmd in commands:
            args.extend(["-o", cmd])
        with (d / "serial").open("w") as console:
            guest = subprocess.Popen(
                [*MINIOS_BOOK_TERMINAL_QEMU_ARGS, "-smp", "1", "-nic", "none", "-kernel", MINIOS_BOOK_MACHINE_ELF_PATH,
                 "-drive", "file=book.img,if=none,format=raw,id=hd",
                 "-device", "virtio-blk-device,drive=hd", "-gdb", "tcp:" + endpoint, "-S"],
                cwd=d, stdout=console, stderr=subprocess.STDOUT)
            try:
                time.sleep(0.5)
                trace = subprocess.run(args, cwd=d, text=True, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, timeout=40)
                if trace.returncode:
                    raise SystemExit(trace.stdout + (d / "serial").read_text())
            finally:
                if guest.poll() is None:
                    guest.terminate()
                    try:
                        guest.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        guest.kill()
                        guest.wait()
        log = trace.stdout
        for line in log.splitlines():
            if line.startswith("0x") or re.match(r"^\s*a[12] =", line):
                print(line)
        check(log, r'0x[0-9a-f]+: "snap1"')
        generations = re.findall(r"(?m)^0x[0-9a-f]+: (\d+)\s*$", log)
        windows = [int(x, 16) for x in re.findall(r"(?m)^\s*a[12] = (0x[0-9a-f]+)", log)]
        if generations != list("4567") or windows != [2, 1, 3, 2, 4, 4]:
            raise SystemExit("unexpected breakpoint values\n" + log)


if __name__ == "__main__":
    observe()
