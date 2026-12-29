#!/usr/bin/env python3
"""检查公开头文件的依赖方向、循环引用和内核/用户态边界。"""

import re
import sys
from graphlib import CycleError, TopologicalSorter
from pathlib import Path


def read_layers():
    ranks = {}
    for line in Path(".cpp-layers").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        _, rank, directories, _ = line.split("\t")
        for directory in directories.split(","):
            ranks[Path(directory)] = int(rank)
    return ranks


def layer(path, ranks):
    for part in (path, *path.parents):
        if part in ranks:
            return ranks[part]
    raise ValueError(f"{path} 没有在 .cpp-layers 中声明所属层")


def check():
    ranks = read_layers()
    graph = TopologicalSorter()
    count = 0
    for root in (Path("kernel"), Path("user"), Path("shared")):
        for path in sorted(root.rglob("*")):
            if path.suffix not in {".cpp", ".hpp", ".S"}:
                continue
            count += 1
            expected = "include" if path.suffix == ".hpp" else "src"
            if path.parts[1] != expected:
                raise ValueError(f"{path} 应放在 {root / expected}")
            rank = layer(path, ranks)
            for number, line in enumerate(path.read_text().splitlines(), 1):
                match = re.match(r'^\s*#\s*include\s*([<"])([^>"]+)', line)
                if not match:
                    continue
                delimiter, name = match.groups()
                location = f"{path}:{number}"
                if delimiter != "<" or ".." in Path(name).parts or Path(name).is_absolute():
                    raise ValueError(f"{location} 请从公开目录使用尖括号包含头文件")
                if name in {"stdint.h", "stddef.h", "stdarg.h"}:
                    continue
                header_root = Path("shared") if name.startswith("abi/") else root
                header = header_root / "include" / name
                if header.suffix != ".hpp" or not header.is_file():
                    raise ValueError(f"{location} 找不到公开头文件 {header}")
                if layer(header, ranks) > rank:
                    raise ValueError(f"{location} 越层依赖 {header}")
                graph.add(path, header)
    graph.prepare()
    print(f"[OK] {count} 个源文件和头文件通过分层与循环依赖检查")


if __name__ == "__main__":
    try:
        check()
    except (ValueError, CycleError, OSError) as error:
        sys.exit(f"[FAIL] {error}")
