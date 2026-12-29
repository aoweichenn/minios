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


# 词法检查不能证明任意函数是否纯净。列出本项目中已知会写状态、消耗事件或填充输出的操作。
# 使用完整标识符，区分指针判空、只读 load() 和实际调用。避免把 >=、!= 等比较识别成赋值。
MINIOS_CHECK_FLOW_WRITE_PATTERN = re.compile(
    r"\+\+|--|(?<![=!<>])=(?!=)|"
    r"\b(?:fetch_(?:add|sub|and|or|xor)|exchange|compare_exchange_(?:weak|strong)|"
    r"store|mkdir|unlink|set_limit|copy_(?:to|from)_user|read_block|read_disk_inode_locked|"
    r"extent_insert_wal_locked|commit_tx|abort_tx|begin_tx|replay|evict_one|isolate_locked|"
    r"arp_lookup|stat|wait|translate|submit_sqe|peek_cqe|uring_setup|uring_register_buffers|"
    r"try_lock|try_charge_memory|account_cpu|push_back|pop_front|path_lookup)\s*\("
)


def problems(source):
    for line, condition in predicates(source):
        operators = condition.count("&&") + condition.count("||")
        if operators > 1:
            yield line, "条件超过两个逻辑子句，请分离失败路径或提取领域规则"
        elif operators and MINIOS_CHECK_FLOW_WRITE_PATTERN.search(condition):
            yield line, "短路条件包含状态修改或输出参数，请先保护前置条件，再单独执行操作"


def violations(source):
    for line, _ in problems(source):
        yield line


def main():
    errors = 0
    for root in ("kernel", "shared", "user", "linux-lab"):
        for path in sorted(Path(root).rglob("*")):
            if path.suffix not in {".hpp", ".cpp"}:
                continue
            for line, reason in problems(path.read_text()):
                print(f"{path}:{line} {reason}", file=sys.stderr)
                errors += 1
    if errors:
        return 1
    print("[OK] if、while、for、KASSERT 条件最多两个逻辑子句，未发现清单内的短路写操作")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
