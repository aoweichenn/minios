#!/usr/bin/env python3
"""等待交互提示符，再经串口输入命令并检查回显与正常退出。"""

import os
import re
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from qemu_test import qemu_command


def exercise(command):
    output = bytearray()
    deadline = time.monotonic() + 30
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as events:
        try:
            events.register(vm.stdout, selectors.EVENT_READ)
            while b"root@minios" not in output:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not events.select(remaining):
                    raise TimeoutError("等待 Shell 提示符超时")
                chunk = os.read(vm.stdout.fileno(), 4096)
                if not chunk:
                    raise RuntimeError("Shell 提前退出")
                output.extend(chunk)
            tail, _ = vm.communicate(b"echo uart-ok\rpoweroff\r", timeout=deadline - time.monotonic())
            output.extend(tail)
            if vm.returncode or b"[KERNEL PANIC]" in output or not re.search(rb"\nuart-ok\r*\n", output):
                raise RuntimeError(f"串口命令未通过，QEMU 退出码 {vm.returncode}")
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            vm.kill()
            output.extend(vm.communicate()[0])
            print(output.decode(errors="replace"))
            sys.exit(f"[FAIL] {error}")
    print("[OK] Shell prompt, echo uart-ok, poweroff")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "disk.img"
        with disk.open("xb") as image:
            image.truncate(4 * 1024 * 1024)
        exercise(qemu_command(Path(sys.argv[1]), disk))
