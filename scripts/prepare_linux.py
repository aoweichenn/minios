#!/usr/bin/env python3
"""为第 20 课准备固定版本的 RV64 Linux、musl 和静态 BusyBox。"""

import argparse
import hashlib
import io
import tarfile
import tempfile
import urllib.request
from pathlib import Path

MINIOS_TEST_LINUX_MIRROR_URLS = (
    "https://mirrors.tuna.tsinghua.edu.cn/alpine/v3.22/main/riscv64/",
    "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/riscv64/",
)
MINIOS_TEST_LINUX_PACKAGE_HASHES = {
    "musl-dev-1.2.5-r13.apk": "f6f83e77065bfdd1a918f1a906d768357024f6d0c5dec6a486597c4726dfc638",
    "busybox-static-1.37.0-r24.apk": "50766cd2503a79116c4dd3b4b5763771dfc4bf15f27c90c99f2b48637ab76a98",
    "linux-lts-6.12.123-r0.apk": "a43669f565ba16a1f50f54eba89baf1801b6b25c572f5174fa7e9ec9fdfbbb90",
    "musl-1.2.5-r13.apk": "27760752b676b78f1edca22b7d933515ea9ed3596bb7378da8d2bb81c873a3e6",
}
MINIOS_TEST_LINUX_VIRTIO_MODULES = (
    "lib/modules/6.12.123-0-lts/kernel/drivers/virtio/virtio_ring.ko.gz",
    "lib/modules/6.12.123-0-lts/kernel/drivers/virtio/virtio.ko.gz",
    "lib/modules/6.12.123-0-lts/kernel/drivers/virtio/virtio_mmio.ko.gz",
    "lib/modules/6.12.123-0-lts/kernel/net/core/failover.ko.gz",
    "lib/modules/6.12.123-0-lts/kernel/drivers/net/net_failover.ko.gz",
    "lib/modules/6.12.123-0-lts/kernel/drivers/net/virtio_net.ko.gz",
)
MINIOS_TEST_LINUX_OVERLAY_MODULES = (
    "lib/modules/6.12.123-0-lts/kernel/fs/overlayfs/overlay.ko.gz",
)
MINIOS_TEST_LINUX_PACKAGE_MODULES = (*MINIOS_TEST_LINUX_VIRTIO_MODULES, *MINIOS_TEST_LINUX_OVERLAY_MODULES)
MINIOS_TEST_LINUX_PACKAGE_FILES = {
    "musl-dev-1.2.5-r13.apk": {
        "usr/lib/libc.a", "usr/lib/crt1.o", "usr/lib/crti.o", "usr/lib/crtn.o", "usr/include/unistd.h",
    },
    "busybox-static-1.37.0-r24.apk": {"bin/busybox.static"},
    "linux-lts-6.12.123-r0.apk": {"boot/vmlinuz-lts", *MINIOS_TEST_LINUX_PACKAGE_MODULES},
    "musl-1.2.5-r13.apk": {"lib/ld-musl-riscv64.so.1"},
}
MINIOS_TEST_LINUX_REQUIRED_FILES = {
    "usr/lib/libc.a", "usr/lib/crt1.o", "usr/lib/crti.o", "usr/lib/crtn.o",
    "bin/busybox.static", "boot/vmlinuz-lts", "usr/include/unistd.h", "lib/ld-musl-riscv64.so.1",
    *MINIOS_TEST_LINUX_PACKAGE_MODULES,
}


def extract(data, root, overwrite=True):
    # APK v2 的签名、控制信息与数据分属连续的 tar 流。只复制白名单里的普通文件。
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz", ignore_zeros=True) as archive:
        for member in archive:
            path = Path(member.name)
            if not member.isfile() or path.is_absolute() or ".." in path.parts:
                continue
            if path.as_posix() not in MINIOS_TEST_LINUX_REQUIRED_FILES and path.parts[:2] != ("usr", "include"):
                continue
            target = root / path
            if not overwrite and target.exists():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(member).read())


def package_needed(root, name):
    return any(not (root / path).is_file() for path in MINIOS_TEST_LINUX_PACKAGE_FILES.get(name, set()))


def complete(root):
    return all((root / name).is_file() for name in MINIOS_TEST_LINUX_REQUIRED_FILES)


def fetch_package(args, name, digest):
    if args.packages:
        data = (args.packages / name).read_bytes()
    else:
        failure = None
        data = None
        for base in MINIOS_TEST_LINUX_MIRROR_URLS:
            try:
                with urllib.request.urlopen(base + name, timeout=60) as response:
                    data = response.read(32 * 1024 * 1024)
                break
            except OSError as error:
                failure = error
        if data is None:
            raise failure if failure else OSError(f"无法下载 {name}")
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{name} SHA-256 校验失败")
    print(f"[OK] SHA-256 {name}")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--packages", type=Path, help="使用本地 APK 目录，完全离线")
    args = parser.parse_args()
    if complete(args.root):
        print(f"[OK] 复用 {args.root}")
        return
    upgrading = args.root.exists()
    if upgrading:
        for name, digest in MINIOS_TEST_LINUX_PACKAGE_HASHES.items():
            if not package_needed(args.root, name):
                continue
            try:
                data = fetch_package(args, name, digest)
            except (OSError, ValueError) as error:
                parser.error(str(error))
            extract(data, args.root, overwrite=False)
        if not complete(args.root):
            parser.error(f"无法补齐已有目录 {args.root} 的测试文件")
        print(f"[OK] 补齐 {args.root}")
        return
    args.root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.root.parent) as temp:
        root = Path(temp) / "root"
        for name, digest in MINIOS_TEST_LINUX_PACKAGE_HASHES.items():
            try:
                data = fetch_package(args, name, digest)
            except (OSError, ValueError) as error:
                parser.error(str(error))
            extract(data, root)
        if not complete(root):
            parser.error("APK 缺少测试所需的文件")
        root.rename(args.root)
    print(f"[OK] {args.root}")


if __name__ == "__main__":
    main()
