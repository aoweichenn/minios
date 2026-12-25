"""验证实际在线核数。读到启动结果后关闭模拟器，不运行后续压力测试。"""

import argparse
import os
import re
import selectors
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from qemu_test import MINIOS_TEST_COURSE_LESSON_ID, qemu_command


def check_boot(command, cpus):
    output = bytearray()
    deadline = time.monotonic() + 35
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as vm, selectors.DefaultSelector() as events:
        try:
            events.register(vm.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not events.select(remaining):
                    raise TimeoutError("等待 SMP 上线超时")
                chunk = os.read(vm.stdout.fileno(), 4096)
                if not chunk or b"[KERNEL PANIC]" in chunk:
                    raise RuntimeError("启动未完成")
                output.extend(chunk)
                match = re.search(rb"\[smp\] Online CPUs: (\d+) / (\d+) ", output)
                if match:
                    actual, target = map(int, match.groups())
                    if (actual, target) != (cpus, cpus):
                        raise RuntimeError(f"请求 {cpus} 核，实际 {actual}/{target}")
                    if cpus > 64:
                        if b"[smp] cross-word IPI: PASS" not in output:
                            continue
                        print("[OK] cross-word IPI")
                    print(f"[OK] Lesson {MINIOS_TEST_COURSE_LESSON_ID:02} SMP online {actual}/{target}")
                    return
        except (RuntimeError, TimeoutError) as error:
            print(output.decode(errors="replace"), file=sys.stderr)
            sys.exit(f"[FAIL] {error}")
        finally:
            vm.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel", type=Path)
    parser.add_argument("cpus", type=int)
    args = parser.parse_args()
    limit = 128 if os.getenv("WIDE_SMP") == "1" else 64
    if not 1 <= args.cpus <= limit:
        parser.error(f"核数范围为 1 到 {limit}")
    with tempfile.TemporaryDirectory(prefix="smp-boot-") as directory:
        disk = Path(directory) / "disk.img"
        if MINIOS_TEST_COURSE_LESSON_ID >= 6:
            from disk import create_disk
            create_disk(disk)
        command = qemu_command(args.kernel, disk)
        command[command.index("-smp") + 1] = str(args.cpus)
        check_boot(command, args.cpus)


if __name__ == "__main__":
    main()
