#!/usr/bin/env python3
"""Run a sustained two-process SQLite WAL contention test on a disposable MiniFS disk."""

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from disk import create_disk
from qemu_test import qemu_command
from test_sqlite_fault import build_sqlite_elf

MINIOS_TEST_SQLITE_STRESS_ROUNDS = 8192
MINIOS_TEST_SQLITE_STRESS_TIMEOUT_SECONDS = 300


def summarize(text):
    """Require the full ordered series, a verified database and a clean guest exit."""
    if "PANIC" in text or ": FAIL" in text:
        raise RuntimeError("内核自检失败")
    samples = []
    verified = False
    exited = False
    for line in text.splitlines():
        if line == f"[sqlite-stress] verify value={2 * MINIOS_TEST_SQLITE_STRESS_ROUNDS} ok":
            if len(samples) != MINIOS_TEST_SQLITE_STRESS_ROUNDS or verified:
                raise RuntimeError("数据库校验顺序异常")
            verified = True
        elif line == "[sqlite-stress] exit=0":
            if not verified or exited:
                raise RuntimeError("缺少完整的重开校验或重复退出")
            exited = True
        elif line.startswith("[sqlite-stress]"):
            match = re.fullmatch(r"\[sqlite-stress\] round=(\d+) acquire_us=(\d+)", line)
            if not match or int(match[1]) != len(samples) or verified:
                raise RuntimeError(f"无效的竞争记录：{line}")
            samples.append(int(match[2]))
    if not exited or len(samples) != MINIOS_TEST_SQLITE_STRESS_ROUNDS:
        raise RuntimeError(f"SQLite 竞争测试未完成，已收集 {len(samples)} 轮")
    samples.sort()
    stats = {f"p{p}_us": samples[(len(samples) * p + 99) // 100 - 1] for p in (50, 99)}
    stats["max_us"] = samples[-1]
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--build", type=Path, default=Path("build/sqlite-stress"))
    args = parser.parse_args()
    build = args.build
    build.mkdir(parents=True, exist_ok=True)
    compiler = Path(os.getenv("LLVM_BIN") or "/usr/bin")
    sqlite_root = Path(os.getenv("SQLITE_ROOT") or Path.home() / ".cache/minios/sqlite-amalgamation-3500400")
    build_sqlite_elf(args.root.resolve(), build, compiler, sqlite_root)
    subprocess.run(["make", "--no-print-directory", f"BUILD_DIR={build}", "SQLITE_STRESS_TEST=1", "build"],
                   check=True)
    log = build / "serial.log"
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "sqlite-stress.img"
        create_disk(disk, size_mib=128)
        command = qemu_command(build / "kernel.elf", disk)
        command[command.index("-m") + 1] = "128M"
        command[command.index("-smp") + 1] = "4"
        with log.open("wb") as output:
            subprocess.run(command, stdout=output, stderr=subprocess.STDOUT,
                           timeout=MINIOS_TEST_SQLITE_STRESS_TIMEOUT_SECONDS, check=True)
    stats = summarize(log.read_text(errors="replace"))
    print(f"[OK] SQLite WAL contention: rounds={MINIOS_TEST_SQLITE_STRESS_ROUNDS} "
          f"commits={2 * MINIOS_TEST_SQLITE_STRESS_ROUNDS} "
          f"p50_us={stats['p50_us']} p99_us={stats['p99_us']} max_us={stats['max_us']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"[FAIL] {error}", file=sys.stderr)
        raise SystemExit(1)
