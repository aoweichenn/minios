#!/usr/bin/env python3
"""检查课程代码中的具名常量。只读源码，不导入或执行被检查的脚本。"""

import ast
import re
import sys
from pathlib import Path

MINIOS_TEST_CONSTANT_NAME_PATTERN = re.compile(r"MINIOS_[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){3,}")


def python_names(source):
    for statement in ast.parse(source).body:
        if isinstance(statement, ast.Assign):
            targets = statement.targets
        elif isinstance(statement, ast.AnnAssign):
            targets = [statement.target]
        else:
            continue
        for target in targets:
            for node in ast.walk(target):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and not node.id.startswith("__"):
                    yield node.lineno, node.id


def source_names(path, source):
    if path.suffix == ".py":
        yield from python_names(source)
        return

    # 屏蔽注释、字符串和字符，保留行号。数字分隔符（如 10'000）不属于字符字面量。
    ignored = r"""//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|(?<!\w)'(?:[^'\\\n]|\\.)*'"""
    code = re.sub(ignored, lambda m: "\n" * m[0].count("\n") + " ", source, flags=re.S)
    # 用户程序镜像由汇编导出，其起止地址由链接器决定。
    code = re.sub(r"\bextern +const +\w+ +_binary_\w+\[\];", "", code)
    patterns = [r"^\s*#\s*define\s+(\w+)\b(?!\()"]
    if path.name == "Makefile":
        patterns = [r"(?:^|\s)-D(\w+)"]
    elif path.suffix == ".S":
        patterns.append(r"^\s*\.equ\s+(\w+)")
    elif path.suffix == ".ld":
        # 双下划线标记链接器导出的段边界和入口符号。
        patterns.append(r"^\s*(?!__)([A-Za-z_]\w*)\s*=")
    else:
        # 匹配本项目的单声明写法。跳过 constexpr 函数、构造器及普通只读局部变量。
        patterns.append(
            r"(?:\bconstexpr\s+|^\s*static\s+const\s+|^(?:extern\s+|inline\s+)?const\s+)"
            r"[\w:<> \t\n*]+?[\s*](\w+)\s*(?=[=;{\[])"
        )
        for enum in re.finditer(r"\benum\b[^;{}]*\{([^{}]*)\}", code):
            for item in re.finditer(r"(?:^|,)\s*(\w+)", enum[1]):
                yield code.count("\n", 0, enum.start(1) + item.start(1)) + 1, item[1]
    for pattern in patterns:
        for match in re.finditer(pattern, code, re.M):
            yield code.count("\n", 0, match.start(1)) + 1, match[1]


def main():
    paths = [Path("Makefile"), *Path("scripts").rglob("*.py")]
    for root in ("kernel", "shared", "user", "linux-lab"):
        paths.extend(p for p in Path(root).rglob("*") if p.suffix in {".hpp", ".cpp", ".S", ".ld"})
    errors = 0
    for path in sorted(paths):
        for line, name in source_names(path, path.read_text(encoding="utf-8")):
            if not MINIOS_TEST_CONSTANT_NAME_PATTERN.fullmatch(name):
                print(f"{path}:{line}: {name} 应按 MINIOS_模块_特性_功能_用途 全大写命名", file=sys.stderr)
                errors += 1
    if errors:
        return 1
    print("[OK] 常量名符合 MINIOS_模块_特性_功能_用途")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
