#!/usr/bin/env python3
"""离线校验 minios 调试预设。Linux 一侧需要自行提供 Image 和 vmlinux。"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def main():
    preset = Path("linux-lab/gdb_compare.gdb")
    names = [line[2:] for line in preset.read_text().splitlines() if line.startswith("b ")]
    if not names or not Path("linux-lab/gdb_linux.gdb").is_file():
        sys.exit("[FAIL] 缺少比较实验断点")
    debugger = os.getenv("GDB") or shutil.which("gdb-multiarch") or shutil.which("riscv64-unknown-elf-gdb") or "gdb"
    result = subprocess.run(
        [debugger, "-nx", "-batch", "-q", sys.argv[1], "-x", str(preset)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, text=True,
        env={**os.environ, "LC_ALL": "C"}, timeout=30,
    )
    if result.returncode or len(re.findall(r"^Breakpoint \d+ at ", result.stdout, re.MULTILINE)) != len(names):
        sys.exit(f"[FAIL] {result.stdout}")
    print(f"[OK] GDB 已在 minios ELF 中解析 {len(names)} 个断点")


if __name__ == "__main__":
    main()
