#!/usr/bin/env python3
"""创建新的 UTM 包，保留已有虚拟机和磁盘。"""

import argparse
import os
import plistlib
import shutil
import uuid
from pathlib import Path
from string import Template


MINIOS_UTM_DISK_GIB_BYTES = 1 << 30


def write_bundle(output, kernel, config, size_bytes):
    # 独占创建顶层目录。只有本次 mkdir 成功后，异常清理才能删除该目录。
    output.mkdir(parents=True, exist_ok=False)
    try:
        data = output / "Data"
        data.mkdir()
        shutil.copyfile(kernel, data / "kernel.elf")
        with (data / "disk.img").open("xb") as disk:
            disk.truncate(size_bytes)
        with (output / "config.plist").open("xb") as stream:
            plistlib.dump(config, stream)
    except BaseException:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=Path("build/minios.utm"))
    parser.add_argument("--kernel", type=Path, default=Path("build/interactive/kernel.elf"))
    args = parser.parse_args()
    if not args.kernel.is_file():
        parser.error(f"找不到 {args.kernel}")
    if args.output.exists():
        parser.error(f"{args.output} 已存在，请指定新目录以保留原磁盘")
    try:
        size = int(os.getenv("DISK_GB", "64"))
        ram = int(os.getenv("RAM_MB", "8192"))
        cores = int(os.getenv("CPU_CORES", "8"))
        if min(size, ram, cores) < 1:
            raise ValueError
    except ValueError:
        parser.error("DISK_GB、RAM_MB 和 CPU_CORES 必须是正整数")
    template = Template(Path(__file__).with_name("utm.plist.in").read_text())
    xml = template.substitute(
        VM_UUID=uuid.uuid4(), KERN_UUID=uuid.uuid4(), DISK_UUID=uuid.uuid4(),
        CPU_CORES=cores, RAM_MB=ram,
    )
    config = plistlib.loads(xml.encode())
    try:
        write_bundle(args.output, args.kernel, config, size * MINIOS_UTM_DISK_GIB_BYTES)
    except (OSError, OverflowError) as error:
        parser.error(str(error))
    print(f"[UTM] {args.output} ({cores} vCPU, {ram} MiB RAM, {size} GiB)")


if __name__ == "__main__":
    main()
