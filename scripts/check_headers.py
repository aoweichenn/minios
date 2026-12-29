#!/usr/bin/env python3
"""逐个将公开头文件作为唯一 include 编译，防止依赖偶然的包含顺序。"""

import shlex
import subprocess
import sys
from pathlib import Path


def main():
    compiler, kernel_flags, user_flags = sys.argv[1:]
    count = 0
    for directory, flags in (("kernel/include", kernel_flags), ("user/include", user_flags), ("shared/include", user_flags)):
        args = [flag for flag in shlex.split(flags) if flag not in {"-MMD", "-MP"}]
        for header in sorted(Path(directory).rglob("*.hpp")):
            result = subprocess.run(
                [compiler, *args, "-Werror", "-x", "c++", "-fsyntax-only", "-"],
                input=f"#include <{header.relative_to(directory)}>\n", text=True, check=False,
            )
            if result.returncode:
                sys.exit(f"[FAIL] {header}")
            count += 1
    print(f"[OK] {count} 个公开头文件都可以单独包含")


if __name__ == "__main__":
    main()
