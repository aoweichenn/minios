#!/usr/bin/env python3
"""准备固定版本的 RV64 TinyCC、裁剪后的 musl 静态运行库和最小头文件集合。"""

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
from pathlib import Path

MINIOS_TEST_TCC_MIRROR_URLS = (
    "https://mirrors.tuna.tsinghua.edu.cn/alpine/v3.22/community/riscv64/",
    "https://dl-cdn.alpinelinux.org/alpine/v3.22/community/riscv64/",
)
MINIOS_TEST_TCC_PACKAGE_HASHES = {
    "tcc-0.9.27_git20250106-r0.apk": "8b983fd7269d652dae2f1996ac4085bfd4e08509fa2391520522592fcaf5bdd7",
    "tcc-libs-0.9.27_git20250106-r0.apk": "06fc8d0897235846c904ea7075659d4c7223f8bf84e0d1215f0e3639bf1c8256",
    "tcc-libs-static-0.9.27_git20250106-r0.apk": "0b7fb25e856b6ea82c4a991f139418599e74ce5ddf3a0a9ea8349aed43543fd2",
}
MINIOS_TEST_TCC_PACKAGE_MEMBERS = {
    "tcc-0.9.27_git20250106-r0.apk": "usr/bin/tcc",
    "tcc-libs-0.9.27_git20250106-r0.apk": "usr/lib/libtcc.so",
    "tcc-libs-static-0.9.27_git20250106-r0.apk": "usr/lib/tcc/libtcc1.a",
}
MINIOS_TEST_TCC_COMPILER_REQUIRED_FILES = (
    "usr/bin/tcc",
    "usr/lib/libtcc.so",
    "usr/lib/libtcc1.a",
    "usr/lib/libc.a",
    "usr/lib/crt1.o",
    "usr/lib/crti.o",
    "usr/lib/crtn.o",
    "usr/include/unistd.h",
    "usr/include/string.h",
    "usr/include/strings.h",
    "usr/include/features.h",
    "usr/include/bits/alltypes.h",
    "usr/include/bits/posix.h",
)
MINIOS_TEST_TCC_COMPILER_HEADER_FILES = (
    "unistd.h",
    "string.h",
    "strings.h",
    "features.h",
    "bits/alltypes.h",
    "bits/posix.h",
)
MINIOS_TEST_TCC_LIBC_OBJECTS = (
    "default_attr.lo",
    "defsysinfo.lo",
    "__environ.lo",
    "__errno_location.lo",
    "exit.lo",
    "_Exit.lo",
    "__init_tls.lo",
    "libc.lo",
    "__libc_start_main.lo",
    "memcpy.lo",
    "memset.lo",
    "__set_thread_area.lo",
    "__syscall_cp.lo",
    "syscall_ret.lo",
    "write.lo",
    "strlen.lo",
    "strcmp.lo",
    "strcpy.lo",
    "memcmp.lo",
)


def complete(root):
    return all((root / name).is_file() for name in MINIOS_TEST_TCC_COMPILER_REQUIRED_FILES)


def fetch_package(args, name, digest):
    if args.packages:
        data = (args.packages / name).read_bytes()
    else:
        failure = None
        data = None
        for base in MINIOS_TEST_TCC_MIRROR_URLS:
            try:
                with urllib.request.urlopen(base + name, timeout=60) as response:
                    data = response.read(4 * 1024 * 1024)
                break
            except OSError as error:
                failure = error
        if data is None:
            raise failure if failure else OSError(f"无法下载 {name}")
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{name} SHA-256 校验失败")
    print(f"[OK] SHA-256 {name}")
    return data


def extract_package(data, member_name, target):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz", ignore_zeros=True) as archive:
        for member in archive:
            if member.name == member_name and member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.extractfile(member).read())
                return
    raise ValueError(f"APK 缺少 {member_name}")


def llvm_tool(name):
    base = os.getenv("LLVM_BIN")
    if base:
        return str(Path(base) / name)
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"缺少 {name}，请设置 LLVM_BIN")
    return found


def build_minimal_libc(linux_root, output):
    source = linux_root / "usr/lib/libc.a"
    if not source.is_file():
        raise ValueError(f"缺少 {source}，请先运行 make prepare-linux")
    ar = llvm_tool("llvm-ar")
    strip = llvm_tool("llvm-strip")
    with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
        work = Path(temporary)
        for name in MINIOS_TEST_TCC_LIBC_OBJECTS:
            subprocess.run([ar, "x", str(source), name], cwd=work, check=True)
            subprocess.run([strip, "--strip-debug", str(work / name)], check=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([ar, "rcs", str(output), *MINIOS_TEST_TCC_LIBC_OBJECTS], cwd=work, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--linux-root", type=Path, default=Path.home() / ".cache/minios/rv64-alpine-3.22")
    parser.add_argument("--packages", type=Path, help="使用本地 APK 目录，完全离线")
    args = parser.parse_args()
    if complete(args.root):
        print(f"[OK] 复用 {args.root}")
        return
    linux_root = args.linux_root.resolve()
    args.root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.root.parent) as temporary:
        root = Path(temporary) / "root"
        for name, digest in MINIOS_TEST_TCC_PACKAGE_HASHES.items():
            try:
                data = fetch_package(args, name, digest)
            except (OSError, ValueError) as error:
                parser.error(str(error))
            member = MINIOS_TEST_TCC_PACKAGE_MEMBERS[name]
            target = root / ("usr/lib/libtcc1.a" if member.endswith("libtcc1.a") else member)
            extract_package(data, member, target)
            if member == "usr/bin/tcc":
                target.chmod(0o755)
        for name in ("crt1.o", "crti.o", "crtn.o"):
            source = linux_root / "usr/lib" / name
            if not source.is_file():
                parser.error(f"缺少 {source}，请先运行 make prepare-linux")
            target = root / "usr/lib" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
        for name in MINIOS_TEST_TCC_COMPILER_HEADER_FILES:
            source = linux_root / "usr/include" / name
            if not source.is_file():
                parser.error(f"缺少 {source}，请先运行 make prepare-linux")
            target = root / "usr/include" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
        try:
            build_minimal_libc(linux_root, root / "usr/lib/libc.a")
        except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))
        if not complete(root):
            parser.error("TinyCC 准备结果不完整")
        if args.root.exists():
            shutil.rmtree(args.root)
        root.rename(args.root)
    print(f"[OK] {args.root}")


if __name__ == "__main__":
    main()
