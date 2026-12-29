"""在临时目录编译执行课程中的纯 C++ 组件。测试驱动只使用宿主的 C 头文件。"""
import os
from pathlib import Path
import subprocess
import tempfile


def run_cpp(source, *units):
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        executable = Path(tmp) / "probe"
        command = [
            os.environ.get("HOST_CXX", "c++"), "-std=c++20", "-nostdinc++", "-fno-builtin",
            "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-Ikernel/include", "-Ishared/include",
            *units, "-x", "c++", "-", "-o", executable,
        ]
        subprocess.run(command, input=source, text=True, cwd=root, check=True)
        subprocess.run([executable], check=True, timeout=10)
