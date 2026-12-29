#!/usr/bin/env python3
"""从 Makefile 的实际编译参数生成 clangd 编译数据库。"""

import json
from pathlib import Path
import shlex
import sys
import tempfile


def compile_arguments(compiler, flags, path):
    # 依赖文件由 make 管理，clangd 不应覆盖它们。保留目标架构和预处理定义。
    options = [flag for flag in shlex.split(flags) if flag not in {"-MMD", "-MP"}]
    return [compiler, *options, "-c", str(path)]


def build_entries(root, compiler, kernel_flags, user_flags, sources):
    root = root.resolve(strict=True)
    entries = []
    seen = set()
    for source in sources:
        path = (root / source).resolve(strict=True)
        relative = path.relative_to(root)
        if path in seen:
            raise ValueError(f"重复的翻译单元 {relative}")
        seen.add(path)
        flags = user_flags if relative.parts[0] == "user" else kernel_flags
        entries.append({
            "directory": str(root),
            "file": str(path),
            "arguments": compile_arguments(compiler, flags, path),
        })
    return entries


def publish(path, entries):
    # 临时文件与目标在同一个目录。索引器只会读到上一版或完整的新版本。
    temporary = tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf-8")
    candidate = Path(temporary.name)
    try:
        with temporary:
            json.dump(entries, temporary, indent=2)
            temporary.write("\n")
        candidate.replace(path)
    finally:
        candidate.unlink(missing_ok=True)


def main():
    compiler, kernel_flags, user_flags, *sources = sys.argv[1:]
    entries = build_entries(Path.cwd(), compiler, kernel_flags, user_flags, sources)
    publish(Path("compile_commands.json"), entries)
    print(f"[IDE] compile_commands.json ({len(entries)} files)")


if __name__ == "__main__":
    main()
