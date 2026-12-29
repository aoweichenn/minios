"""检查显式分支、循环和内核断言的短路逻辑。只分析源码，未展开宏。"""
from pathlib import Path
import re
import sys

from cpp_source import mask_literals


def predicates(source):
    code = mask_literals(source)
    punctuation = re.compile(r"[(),]")
    for match in re.finditer(r"\b(if|while|for|KASSERT)\s*(?:constexpr\s*)?\(", code):
        start = match.end()
        depth = 1
        for token in punctuation.finditer(code, start):
            ch = token[0]
            end = token.start()
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if depth == 0 or (match[1] == "KASSERT" and ch == "," and depth == 1):
                condition = code[start:end]
                # 经典 for 只检查中间的继续条件。范围 for 不含这个部分。
                if match[1] == "for":
                    parts = condition.split(";")
                    if len(parts) != 3:
                        break
                    condition = parts[1]
                yield code.count("\n", 0, match.start()) + 1, condition
                break


def violations(source):
    for line, condition in predicates(source):
        if condition.count("&&") + condition.count("||") > 1:
            yield line


def main():
    errors = 0
    for root in ("kernel", "shared", "user", "linux-lab"):
        for path in sorted(Path(root).rglob("*")):
            if path.suffix not in {".hpp", ".cpp"}:
                continue
            for line in violations(path.read_text()):
                print(f"{path}:{line} 条件超过两个逻辑子句，请分离失败路径或提取领域规则", file=sys.stderr)
                errors += 1
    if errors:
        return 1
    print("[OK] if、while、for、KASSERT 条件最多两个逻辑子句")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
