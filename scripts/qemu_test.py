#!/usr/bin/env python3
"""启动本课内核，按阶段检查串口输出。只依赖 Python 标准库。"""

import argparse
import math
import os
import re
import runpy
import subprocess
import tempfile
from importlib import import_module
from pathlib import Path

from disk import create_disk


def load_lesson(path):
    # 直接读取源码，防止同一秒内切课时按时间戳复用旧课的 .pyc。
    config = runpy.run_path(str(path))
    return config["MINIOS_TEST_COURSE_LESSON_ID"], config["MINIOS_TEST_COURSE_EXTRA_CHECKS"]


MINIOS_TEST_COURSE_LESSON_ID, MINIOS_TEST_COURSE_EXTRA_CHECKS = load_lesson(Path(__file__).with_name("lesson.py"))


def qemu_command(kernel, disk):
    # 即使只检查早期阶段，当前内核仍会执行完整的启动流程。
    command = [
        os.getenv("QEMU") or "qemu-system-riscv64",
        "-machine", "virt", "-bios", "default", "-nographic",
        "-smp", "4" if MINIOS_TEST_COURSE_LESSON_ID >= 3 else "1", "-m", os.getenv("MEM") or "4G",
        "-kernel", str(kernel),
    ]
    if os.getenv("SPARSE_RAM") == "1":
        memory = command[command.index("-m") + 1]
        command[command.index("-machine") + 1] = "virt,memory-backend=ram"
        command.extend(["-object", f"memory-backend-ram,id=ram,size={memory},reserve=off"])
    if MINIOS_TEST_COURSE_LESSON_ID >= 6:
        command.extend([
            "-drive", f"file={disk},if=none,format=raw,id=hd0",
            "-device", "virtio-blk-device,drive=hd0",
        ])
    if MINIOS_TEST_COURSE_LESSON_ID >= 7:
        command.extend(["-netdev", "user,id=net0", "-device", "virtio-net-device,netdev=net0"])
    if MINIOS_TEST_COURSE_LESSON_ID >= 20:
        command.extend(["-device", "virtio-rng-device"])
    return command


def verify(log, checks):
    failures = []
    for needle, description in checks:
        if isinstance(needle, str):
            found = needle in log
        elif isinstance(needle, re.Pattern):
            found = needle.search(log)
        else:
            found = needle(log)
        if found:
            print(f"[PASS] {description}")
        else:
            failures.append(f"{description} 检查失败")
    if "[KERNEL PANIC]" in log or ": FAIL" in log:
        failures.append("内核报告 panic 或自检失败")
    for failure in failures:
        print(f"[FAIL] {failure}")
    return not failures


def boot(command, timeout_sec, checks):
    try:
        result = subprocess.run(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=timeout_sec, check=False,
        )
    except subprocess.TimeoutExpired as error:
        # run 已终止并回收子进程，保留超时前的串口输出方便调试。
        print((error.stdout or b"").decode(errors="replace"))
        print(f"[FAIL] QEMU 超时 ({timeout_sec:g} s)")
        return False
    log = result.stdout.decode(errors="replace")
    print(log.rstrip())
    if result.returncode:
        print(f"[FAIL] QEMU 退出码 {result.returncode}")
        return False
    return verify(log, checks)


def run(kernel, timeout_sec, phases):
    checks = []
    reboot_checks = []
    prepare_recovery = None
    for phase in phases:
        suite = import_module(f"test_phase{phase}")
        if phase == 6:
            prepare_recovery = getattr(suite, "prepare_recovery", None)
        checks.extend(suite.MINIOS_TEST_PHASE_BOOT_CHECKS)
        reboot_checks.extend(getattr(suite, "MINIOS_TEST_PHASE_REBOOT_CHECKS", ()))
    if 9 in phases:
        checks.extend(MINIOS_TEST_COURSE_EXTRA_CHECKS)

    with tempfile.TemporaryDirectory(prefix="kernel-test-") as directory:
        disk = Path(directory) / "disk.img"
        if MINIOS_TEST_COURSE_LESSON_ID >= 6:
            create_disk(disk)
        command = qemu_command(kernel, disk)
        print(f"[TEST] Lesson {MINIOS_TEST_COURSE_LESSON_ID:02} Phase {phases} boot 1", flush=True)
        if not boot(command, timeout_sec, checks):
            return False
        if 6 in phases:
            pci_disk = Path(directory) / "pci.img"
            create_disk(pci_disk)
            pci = qemu_command(kernel, pci_disk)
            pci[pci.index("virtio-blk-device,drive=hd0")] = "virtio-blk-pci,drive=hd0"
            pci_checks = [("Found VirtIO-PCI 1.0", "PCI block device"),
                          ("[phase6] VirtIO block reset and readback: PASS", "PCI disk recovery"),
                          ("All Phases 0..9 self-checks PASSED!", "PCI clean shutdown")]
            if not boot(pci, timeout_sec, pci_checks):
                return False
        if 7 in phases:
            modern_disk = Path(directory) / "modern.img"
            create_disk(modern_disk)
            modern = qemu_command(kernel, modern_disk)
            modern.extend(["-global", "virtio-mmio.force-legacy=false"])
            modern_checks = checks + [("Found VirtIO-MMIO v2", "modern block device"),
                                      ("Found VirtIO-Net v2", "modern network device")]
            if not boot(modern, timeout_sec, modern_checks):
                return False
        if reboot_checks:
            print("[TEST] boot 2 使用第一次启动写入的磁盘", flush=True)
            verify_recovery = prepare_recovery(disk, command, timeout_sec) if prepare_recovery else None
            if not boot(command, timeout_sec, reboot_checks):
                return False
            if verify_recovery:
                verify_recovery()
    print(f"[OK] Lesson {MINIOS_TEST_COURSE_LESSON_ID:02} 通过 {len(checks) + len(reboot_checks)} 项串口检查")
    return True


def main(phase=None):
    default_sec = 10 if MINIOS_TEST_COURSE_LESSON_ID < 3 else (15 if MINIOS_TEST_COURSE_LESSON_ID < 7 else 20)
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=f"QEMU 指定模拟器，TIMEOUT_SEC 指定每次启动的超时秒数（默认 {default_sec}）。",
    )
    parser.add_argument("kernel", nargs="?", type=Path, default=Path("build/kernel.elf"))
    args = parser.parse_args()
    try:
        timeout_sec = float(os.getenv("TIMEOUT_SEC") or default_sec)
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError
    except ValueError:
        parser.error("TIMEOUT_SEC 必须是有限的正数")
    if not args.kernel.is_file():
        parser.error(f"找不到 {args.kernel}，请先运行 make build")
    phases = list(range(min(MINIOS_TEST_COURSE_LESSON_ID, 9) + 1)) if phase is None else [phase]
    try:
        return 0 if run(args.kernel, timeout_sec, phases) else 1
    except OSError as error:
        print(f"[FAIL] {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
