"""核对 clangd 实际读取的文件，而非再次拼接一套编译参数。"""
import json
from pathlib import Path
import sys


def validate(entry, root):
    source = Path(entry["file"]).relative_to(root)
    if Path(entry["directory"]) != root or not source.is_file():
        raise ValueError(f"{source} 路径已失效")
    args = entry["arguments"]
    required = {"-std=c++20", "-ffreestanding", "-nostdinc++", "--target=riscv64-unknown-none-elf"}
    if not required.issubset(args):
        raise ValueError(f"{source} 缺少 {sorted(required.difference(args))}")
    target = source.parts[0]
    if target == "user" and "-Ikernel/include" in args:
        raise ValueError(f"{source} 意外暴露了内核头文件")
    if f"-I{target}/include" not in args:
        raise ValueError(f"{source} 缺少对应头文件路径")
    if args[-2:] != ["-c", str(root / source)]:
        raise ValueError(f"{source} 编译输入不一致")
    return source


def main():
    root = Path.cwd()
    entries = json.loads(Path("compile_commands.json").read_text())
    expected = {Path(name) for name in sys.argv[1:]}
    actual = {validate(entry, root) for entry in entries}
    if len(actual) != len(entries) or actual != expected:
        sys.exit(f"[FAIL] 输入重复或编译数据库与构建清单不一致 {expected ^ actual}")
    print(f"[OK] {len(entries)} 个翻译单元与 RV64 编译参数匹配")


if __name__ == "__main__":
    main()
