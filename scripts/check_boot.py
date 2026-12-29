"""独立启动关闭课程自测的内核。"""
import os
from pathlib import Path
import subprocess
import sys

from qemu_test import qemu_command


def main():
    kernel = Path(sys.argv[1])
    os.environ["MEM"] = "128M"
    result = subprocess.run(qemu_command(kernel, None), capture_output=True, timeout=45)
    output = (result.stdout + result.stderr).decode(errors="replace")
    forbidden = ("[KERNEL PANIC]", "[timer] tick #", "[phase1]", "[trap] Breakpoint handled", ": PASS")
    required = ("DTB magic: 0xd00dfeed (valid)", "Startup probes disabled. Shutting down via OpenSBI")
    unexpected = [marker for marker in forbidden if marker in output]
    missing = [marker for marker in required if marker not in output]
    if result.returncode or unexpected or missing:
        print(output)
        sys.exit(f"[FAIL] 启动退出码 {result.returncode}，多出 {unexpected}，缺少 {missing}")
    print("[OK] 128 MiB 启动、DTB 可读、未运行课程探针、正常关机")


if __name__ == "__main__":
    main()
