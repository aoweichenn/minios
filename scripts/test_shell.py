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

from disk import create_disk
from qemu_test import qemu_command


def exercise(command):
    output = bytearray()
    deadline = time.monotonic() + 30
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as events:
        try:
            events.register(vm.stdout, selectors.EVENT_READ)
            while b"minios> " not in output:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not events.select(remaining):
                    raise TimeoutError("等待 Shell 提示符超时")
                chunk = os.read(vm.stdout.fileno(), 4096)
                if not chunk:
                    raise RuntimeError("Shell 提前退出")
                output.extend(chunk)
            commands = (b"help\rmkdir\rrm\rwrite /tmp/audit uart-ok\rcat /tmp/audit\r"
                        b"rm /tmp/audit\rcat /tmp/audit\rpoweroff\r")
            tail, _ = vm.communicate(commands, timeout=deadline - time.monotonic())
            output.extend(tail)
            markers = (b"minios built-in commands", b"usage: mkdir", b"usage: rm",
                       b"cat: cannot open", b"Powering off via OpenSBI")
            for marker in markers:
                if marker not in tail:
                    raise RuntimeError(f"缺少输出 {marker!r}")
            if vm.returncode or not re.search(rb"\nuart-ok\r*\n", tail):
                raise RuntimeError("写入与读取不匹配，或虚拟机异常退出")
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            vm.kill()
            output.extend(vm.communicate()[0])
            print(output.decode(errors="replace"))
            sys.exit(f"[FAIL] {error}")
    print("[OK] Shell prompt, help, missing paths, write, cat, rm, poweroff")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        disk = Path(directory) / "disk.img"
        create_disk(disk)
        exercise(qemu_command(Path(sys.argv[1]), disk))
