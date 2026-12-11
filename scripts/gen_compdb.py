#!/usr/bin/env python3
"""Generate compile_commands.json directly from Makefile variables for VSCode/clangd."""

import json
import os
import shlex
import sys


def main() -> None:
    if len(sys.argv) < 5:
        print("Usage: gen_compdb.py <root_dir> <cxx> <cxxflags> <kernel_srcs...>", file=sys.stderr)
        sys.exit(1)

    root = os.path.abspath(sys.argv[1])
    cxx = sys.argv[2]
    cxxflags = shlex.split(sys.argv[3])
    # Strip dependency-file flags that clangd does not need
    clean_flags = [f for f in cxxflags if f not in ("-MMD", "-MP")]
    if "-DMINIOS_INTERACTIVE_SHELL=1" not in clean_flags:
        clean_flags.append("-DMINIOS_INTERACTIVE_SHELL=1")

    kernel_srcs = sys.argv[4:]
    entries = []

    for src in kernel_srcs:
        abs_src = os.path.join(root, src)
        obj = os.path.join(root, "build", os.path.splitext(src)[0] + ".o")
        args = [cxx, *clean_flags, "-c", abs_src, "-o", obj]
        entries.append({
            "directory": root,
            "file": abs_src,
            "arguments": args,
        })

    # Also include all standalone user-space ELF64 programs
    for uname in ("phase5_test.cpp", "ush.cpp", "hello.cpp", "crash.cpp"):
        user_src = os.path.join(root, "user", uname)
        if not os.path.exists(user_src):
            continue
        user_args = [
            cxx,
            "--target=riscv64-unknown-none-elf",
            "-march=rv64gc",
            "-mabi=lp64d",
            "-mcmodel=medany",
            "-Iuser",
            "-std=c++20",
            "-ffreestanding",
            "-nostdlib",
            "-nostdinc++",
            "-fno-builtin",
            "-fno-exceptions",
            "-fno-rtti",
            "-fno-pie",
            "-fno-stack-protector",
            "-Wall",
            "-Wextra",
            "-O2",
            "-c",
            user_src,
            "-o",
            os.path.join(root, "build", "user_" + os.path.splitext(uname)[0] + ".o"),
        ]
        entries.append({
            "directory": root,
            "file": user_src,
            "arguments": user_args,
        })

    out_path = os.path.join(root, "compile_commands.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)
        f.write("\n")

    print(f"[IDE] Generated {out_path} ({len(entries)} translation units)")


if __name__ == "__main__":
    main()
