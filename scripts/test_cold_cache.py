#!/usr/bin/env python3
"""在一次性镜像上模拟写回乱序与 4 KiB 扇区撕裂，核对每次掉电后的日志恢复。"""

import os
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from disk import create_disk
from qemu_test import qemu_command

MINIOS_TEST_COLD_CACHE_WRITE_POSITIONS = 10
MINIOS_TEST_COLD_CACHE_REORDER_CUTS = 10
MINIOS_TEST_COLD_CACHE_FAULT_CUTS = 20
MINIOS_TEST_COLD_CACHE_FULL_COMMIT_POSITION = 6
MINIOS_TEST_COLD_CACHE_TORN_COMMIT_POSITION = 5


def expected_committed(cut):
    if cut > MINIOS_TEST_COLD_CACHE_FAULT_CUTS:
        return True
    position = (cut - 1) % MINIOS_TEST_COLD_CACHE_WRITE_POSITIONS + 1
    if cut > MINIOS_TEST_COLD_CACHE_REORDER_CUTS:
        return position >= MINIOS_TEST_COLD_CACHE_TORN_COMMIT_POSITION
    return position >= MINIOS_TEST_COLD_CACHE_FULL_COMMIT_POSITION


def run(command, marker):
    data = bytearray()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as vm:
        try:
            with selectors.DefaultSelector() as output:
                output.register(vm.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + 45
                while output.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(vm.stdout.fileno(), 8192)
                    if not chunk:
                        break
                    data.extend(chunk)
                    if marker in data.replace(b"\r", b""):
                        break
        finally:
            if vm.poll() is None:
                vm.kill()
            vm.wait(timeout=10)
    text = data.decode(errors="replace").replace("\r", "")
    if marker.decode() not in text or "PANIC" in text:
        raise RuntimeError(f"未到达预期断点 {marker!r}\n{text[-1400:]}")
    return text


def main(kernel):
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "cold-cache.img"
        create_disk(disk)
        command = qemu_command(kernel, disk)
        command[command.index("-m") + 1] = "128M"
        for step in range(1, MINIOS_TEST_COLD_CACHE_FAULT_CUTS + 3):
            marker = f"[cold-cache] cut={step}\n" if step <= MINIOS_TEST_COLD_CACHE_FAULT_CUTS + 1 else "[cold-cache] PASS\n"
            text = run(command, marker.encode())
            if step > 1:
                previous = step - 1
                expected = f"[cold-cache] recovered cut={previous} committed={int(expected_committed(previous))}"
                if expected not in text:
                    raise RuntimeError(f"未验证前一轮镜像 {expected}")
                print(expected, flush=True)
    print(f"[OK] {MINIOS_TEST_COLD_CACHE_FAULT_CUTS} cuts, {MINIOS_TEST_COLD_CACHE_FAULT_CUTS + 2} independent boots, reordered/torn write cache")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
