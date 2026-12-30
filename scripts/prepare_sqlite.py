#!/usr/bin/env python3
"""准备固定版本的 SQLite amalgamation 源码，用于 RV64 单进程对照测试。"""

import argparse
import hashlib
import io
import urllib.request
import zipfile
from pathlib import Path

MINIOS_SQLITE_TEST_ARCHIVE_URL = "https://www.sqlite.org/2025/sqlite-amalgamation-3500400.zip"
MINIOS_SQLITE_TEST_ARCHIVE_SHA256 = "1d3049dd0f830a025a53105fc79fd2ab9431aea99e137809d064d8ee8356b032"
MINIOS_SQLITE_TEST_SOURCE_FILES = ("sqlite3.c", "sqlite3.h")


def complete(root):
    return all((root / name).is_file() for name in MINIOS_SQLITE_TEST_SOURCE_FILES)


def extract(data, root):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for name in MINIOS_SQLITE_TEST_SOURCE_FILES:
            matches = [entry for entry in archive.namelist() if Path(entry).name == name]
            if len(matches) != 1:
                raise ValueError(f"SQLite 压缩包缺少唯一文件 {name}")
            (root / name).write_bytes(archive.read(matches[0]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, nargs="?", default=Path.home() / ".cache/minios/sqlite-amalgamation-3500400")
    parser.add_argument("--archive", type=Path, help="使用本地 ZIP，完全离线")
    args = parser.parse_args()
    if complete(args.root):
        print(f"[OK] 复用 {args.root}")
        return
    if args.archive:
        data = args.archive.read_bytes()
    else:
        with urllib.request.urlopen(MINIOS_SQLITE_TEST_ARCHIVE_URL, timeout=60) as response:
            data = response.read(16 * 1024 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    if digest != MINIOS_SQLITE_TEST_ARCHIVE_SHA256:
        parser.error(f"SQLite ZIP SHA-256 校验失败: {digest}")
    args.root.mkdir(parents=True, exist_ok=True)
    extract(data, args.root)
    if not complete(args.root):
        parser.error("SQLite 源码不完整")
    print(f"[OK] {args.root}")


if __name__ == "__main__":
    main()
