"""在 QEMU 提供的设备树中制造内存空洞和外部保留区，在独立虚拟机中检查内核统计。"""
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from qemu_test import MINIOS_TEST_COURSE_LESSON_ID, qemu_command


def split_ram(blob):
    # 128 MiB RAM，去掉 32..40 MiB，再从第二段里保留 64..68 MiB。
    header = list(struct.unpack_from(">10I", blob))
    total, nodes, strings, reservations = header[1:5]
    original = struct.pack(">QQ", 0x80000000, 128 << 20)
    reg = blob.index(original, nodes, strings)
    if struct.unpack_from(">II", blob, reg - 12) != (3, 16):
        raise ValueError("未找到预期的 64 位 reg 属性")
    struct.pack_into(">I", blob, reg - 8, 32)
    blob[reg:reg + 16] = struct.pack(">4Q", 0x80000000, 32 << 20, 0x82800000, 88 << 20)
    blob[reservations:reservations] = struct.pack(">QQ", 0x84000000, 4 << 20)
    header[1:4] = total + 32, nodes + 16, strings + 32
    header[9] += 16
    struct.pack_into(">10I", blob, 0, *header)
    return blob


def stats(command):
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=40)
    output = result.stdout.decode(errors="replace")
    counts = re.search(r"Buddy ready: total=(\d+) pages, managed=(\d+) pages", output)
    metadata = re.search(r"metadata=(\d+) bytes", output)
    if result.returncode or "[KERNEL PANIC]" in output:
        raise RuntimeError(output)
    if not counts or not metadata:
        raise RuntimeError(output)
    if "Shutting down via OpenSBI" not in output:
        raise RuntimeError(output)
    return int(counts[1]), int(counts[2]), int(metadata[1])


def main():
    os.environ["MEM"] = "128M"
    with tempfile.TemporaryDirectory(prefix="minios-dtb-") as directory:
        dtb = Path(directory) / "virt.dtb"
        disk = Path(directory) / "disk.img"
        if MINIOS_TEST_COURSE_LESSON_ID >= 6:
            from disk import create_disk

            create_disk(disk)
        command = qemu_command(sys.argv[1], disk)
        cpus = command[command.index("-smp") + 1]
        subprocess.run([command[0], "-machine", f"virt,dumpdtb={dtb}", "-m", "128M",
                        "-smp", cpus, "-nographic"], check=True, timeout=10)
        boot = [*command, "-dtb", str(dtb)]
        total, managed, metadata = stats(boot)
        dtb.write_bytes(split_ram(bytearray(dtb.read_bytes())))
        split_total, split_managed, split_metadata = stats(boot)

        # 两套布局使用相同的内核和同样多的 DTB 页。8 MiB 空洞不应再占描述符。
        page_bytes = 4096
        descriptor_bytes = 48
        missing_pages = (8 << 20) // page_bytes
        reserved_pages = (4 << 20) // page_bytes
        if total != (128 << 20) // page_bytes or split_total != total - missing_pages:
            sys.exit(f"[FAIL] RAM pages {total} -> {split_total}")
        if metadata != total * descriptor_bytes or split_metadata != split_total * descriptor_bytes:
            sys.exit(f"[FAIL] metadata {metadata} -> {split_metadata}")
        saved_pages = (metadata - split_metadata) // page_bytes
        if split_managed != managed - missing_pages - reserved_pages + saved_pages:
            sys.exit(f"[FAIL] managed pages {managed} -> {split_managed}")
        print(f"[OK] DTB RAM/managed pages {total}/{managed} -> {split_total}/{split_managed}, "
              f"metadata {metadata} -> {split_metadata} bytes")


if __name__ == "__main__":
    main()
