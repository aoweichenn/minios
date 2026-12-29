#!/usr/bin/env python3
"""在一次性镜像上按写入次序切断 MiniFS 改名，下一次启动验证冷恢复。"""

import os
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from disk import create_disk
from qemu_test import qemu_command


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
        disk = Path(directory) / "cold.img"
        create_disk(disk)
        command = qemu_command(kernel, disk)
        command[command.index("-m") + 1] = "128M"
        for step in range(1, 13):
            marker = f"[cold] interrupt cut={step}\n" if step <= 11 else "[cold] PASS\n"
            text = run(command, marker.encode())
            if step > 1:
                expected = f"[cold] recovered cut={step - 1} committed={int(step > 6)}"
                if expected not in text:
                    raise RuntimeError(f"未验证前一轮镜像 {expected}")
                print(expected, flush=True)
    print("[OK] 11 cuts, 12 independent boots")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
