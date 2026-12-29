#!/usr/bin/env python3
"""用全新磁盘反复启动，检查实际在线核数、故障注入、自检完成标记和 QEMU 状态。"""

import argparse
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import test_phase6
import test_phase7
import test_phase8
import test_phase9
from disk import create_disk
from qemu_test import boot, qemu_command


def run_once(kernel, cpus, log):
    checks = [
        (f"[smp] Online CPUs: {cpus} / {cpus} ", "online CPU count"),
        ("[phase3] RCU concurrent R/W + synchronize(): PASS", "RCU"),
        ("[deep-mm] B2 File-Backed mmap", "shared mappings"),
        ("[storage] copy rollback and retry: PASS", "copy error cleanup"),
    ]
    for suite in (test_phase6, test_phase7, test_phase8, test_phase9):
        checks.extend(suite.MINIOS_TEST_PHASE_BOOT_CHECKS)
    with tempfile.TemporaryDirectory() as scratch:
        disk = Path(scratch) / "disk.img"
        create_disk(disk)
        command = qemu_command(kernel, disk)
        command[command.index("-smp") + 1] = str(cpus)
        with log.open("w", encoding="utf-8") as output, redirect_stdout(output):
            return boot(command, 90, checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.rounds < 1 or not args.kernel.is_file():
        parser.error("需要现有内核和正整数轮次")
    output = args.kernel.parent / "stress"
    output.mkdir(exist_ok=True)
    for index in range(1, args.rounds + 1):
        for cpus in (1, 4, 8):
            log = output / f"round-{index}-{cpus}cpu.log"
            if not run_once(args.kernel, cpus, log):
                raise SystemExit(f"[FAIL] 第 {index} 轮 {cpus} 核，见 {log}")
            print(f"[OK] 第 {index} 轮 {cpus} 核，见 {log}", flush=True)


if __name__ == "__main__":
    main()
