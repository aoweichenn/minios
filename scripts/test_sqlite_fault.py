#!/usr/bin/env python3
"""在一次性镜像上对 MiniFS 上的 SQLite WAL 注入块层写失败、乱序写回与撕裂写，并跨重启核对一致性。"""

import argparse
import os
import re
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from disk import create_disk
from qemu_test import qemu_command

MINIOS_TEST_SQLITE_FAULT_INTERRUPT_MARKER = "[sqlite-fault] interrupt "
MINIOS_TEST_SQLITE_FAULT_PASS_MARKER = "[sqlite-fault] PASS\n"
MINIOS_TEST_SQLITE_FAULT_MAX_BOOTS = 200
MINIOS_TEST_SQLITE_FAULT_TIMEOUT_SECONDS = 45


def build_sqlite_elf(root, build, compiler, sqlite_root):
    sqlite_source = sqlite_root / "sqlite3.c"
    sqlite_header = sqlite_root / "sqlite3.h"
    if not sqlite_source.is_file() or not sqlite_header.is_file():
        raise RuntimeError(f"缺少 SQLite amalgamation，请在 {sqlite_root} 运行 make prepare-sqlite")
    lib = root / "usr/lib"
    subprocess.run([
        compiler / "clang", "--target=riscv64-linux-musl", "-march=rv64gc", "-mabi=lp64d", "-Os",
        "--sysroot", str(root), "-I", str(sqlite_root), "-w", "-ffunction-sections", "-fdata-sections",
        "-DSQLITE_THREADSAFE=0", "-DSQLITE_OMIT_LOAD_EXTENSION", "-DSQLITE_OMIT_SHARED_CACHE",
        "-DSQLITE_DISABLE_LFS", "-DSQLITE_OMIT_DEPRECATED", "-DSQLITE_OMIT_GET_TABLE", "-DSQLITE_OMIT_TRACE",
        "-DSQLITE_OS_UNIX=1", "-c", str(sqlite_source), "-o", build / "sqlite3.o",
    ], check=True)
    subprocess.run([
        compiler / "clang++", "--target=riscv64-linux-musl", "-march=rv64gc", "-mabi=lp64d", "-std=c++20",
        "-nostdinc++", "-fno-exceptions", "-fno-rtti", "-Os", "--sysroot", str(root), "-Wall", "-Wextra",
        "-Wpedantic", "-Werror", "-I.", "-I", str(sqlite_root), "-c", "linux-lab/sqlite_test.cpp",
        "-o", build / "sqlite_test.o",
    ], check=True)
    subprocess.run([
        compiler / "ld.lld", "-static", "--gc-sections", "-o", build / "linux_sqlite.elf",
        lib / "crt1.o", lib / "crti.o", build / "sqlite_test.o", build / "sqlite3.o", lib / "libc.a",
        lib / "crtn.o",
    ], check=True)
    subprocess.run([compiler / "llvm-strip", "--strip-all", str(build / "linux_sqlite.elf")], check=True)


def run_until_marker(command, timeout_seconds):
    data = bytearray()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm:
        try:
            with selectors.DefaultSelector() as output:
                output.register(vm.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + timeout_seconds
                while output.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(vm.stdout.fileno(), 8192)
                    if not chunk:
                        break
                    data.extend(chunk)
                    text = data.decode(errors="replace").replace("\r", "")
                    interrupt = text.find(MINIOS_TEST_SQLITE_FAULT_INTERRUPT_MARKER)
                    has_complete_interrupt = interrupt >= 0 and "\n" in text[interrupt:]
                    if has_complete_interrupt or MINIOS_TEST_SQLITE_FAULT_PASS_MARKER in text:
                        break
        finally:
            if vm.poll() is None:
                vm.kill()
            vm.wait(timeout=10)
    text = data.decode(errors="replace").replace("\r", "")
    if "PANIC" in text or ": FAIL" in text:
        raise RuntimeError(f"内核异常\n{text[-2000:]}")
    if MINIOS_TEST_SQLITE_FAULT_PASS_MARKER in text:
        return "pass", text
    if MINIOS_TEST_SQLITE_FAULT_INTERRUPT_MARKER in text:
        return "interrupt", text
    raise RuntimeError(f"未到达预期断点\n{text[-2000:]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="解包后的 Alpine riscv64 根目录")
    parser.add_argument("--build", type=Path, default=Path("build/sqlite-fault"))
    args = parser.parse_args()
    root = args.root.resolve()
    build = args.build
    build.mkdir(parents=True, exist_ok=True)
    compiler = Path(os.getenv("LLVM_BIN") or "/usr/bin")
    sqlite_root = Path(os.getenv("SQLITE_ROOT") or Path.home() / ".cache/minios/sqlite-amalgamation-3500400")
    build_sqlite_elf(root, build, compiler, sqlite_root)
    subprocess.run([
        "make", "--no-print-directory", f"BUILD_DIR={build}", "SQLITE_FAULT_TEST=1", "build",
    ], check=True)
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "sqlite-fault.img"
        create_disk(disk, size_mib=128)
        command = qemu_command(build / "kernel.elf", disk)
        command[command.index("-m") + 1] = "128M"
        command[command.index("-smp") + 1] = "1"
        verified = 0
        cuts = {}
        for boot_index in range(1, MINIOS_TEST_SQLITE_FAULT_MAX_BOOTS + 1):
            kind, text = run_until_marker(command, MINIOS_TEST_SQLITE_FAULT_TIMEOUT_SECONDS)
            if boot_index > 1 and "[sqlite-fault] verified cut=" not in text:
                raise RuntimeError(f"第 {boot_index} 次启动未验证前一笔事务\n{text[-1400:]}")
            if "[sqlite-fault] verified cut=" in text:
                verified += 1
            if kind == "pass":
                print(f"[OK] SQLite WAL power-loss sweep passed after {boot_index} boots, {verified} recoveries")
                for mode in sorted(cuts):
                    print(f"[sqlite-fault] mode={mode} cuts={cuts[mode]}", flush=True)
                return
            lines = [line for line in text.splitlines() if line.startswith("[sqlite-fault] interrupt ")]
            if not lines:
                raise RuntimeError("缺少 sqlite-fault interrupt 行")
            line = lines[-1]
            print(line, flush=True)
            match = re.search(r"mode=(\d+) cut=(\d+)", line)
            if not match:
                raise RuntimeError(f"无法解析断点 {line}")
            mode = int(match.group(1))
            cut = int(match.group(2))
            cuts[mode] = max(cuts.get(mode, 0), cut)
        raise RuntimeError(f"超过 {MINIOS_TEST_SQLITE_FAULT_MAX_BOOTS} 次启动仍未完成 SQLite 掉电扫描")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        raise SystemExit(1)
