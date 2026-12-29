#!/usr/bin/env python3
"""Phase 6 串口验收条件。"""

import struct
import subprocess
import zlib


def prepare_recovery(disk, command, timeout_sec):
    """仅在临时盘写入已提交但尚未写回的 WAL，再次开机后核对目标块。"""
    block_bytes = 4096
    with disk.open("r+b") as image:
        page = bytearray(image.read(block_bytes))
        page[-8:] = b"wal-test"
        _, _, seq = struct.unpack("<IIQ", image.read(16))
        header = struct.pack("<IIQ16Q", 0x54584844, 1, seq, *([0] * 16))
        commit = struct.pack("<IIQII", 0x5458434D, zlib.crc32(header + page), seq, 1, 0)
        image.seek(2 * block_bytes)
        image.write(header.ljust(block_bytes, b"\0") + page + commit.ljust(block_bytes, b"\0"))

    def verify_recovery():
        with disk.open("rb") as image:
            if image.read(block_bytes) != page:
                raise RuntimeError("重启后 WAL 目标块内容错误")
            image.seek(2 * block_bytes)
            if any(image.read(block_bytes)):
                raise RuntimeError("成功重放后日志头未清空")
        print("[OK] WAL replayed after reboot")
        # 只调整 v3 超级块的组数。声明的容量与组数必须对应，拒绝时不改盘。
        group_count_offset = struct.calcsize("<IIQQIII")
        with disk.open("r+b") as image:
            image.seek(group_count_offset)
            image.write(struct.pack("<I", 0))
        verify_refusal("inconsistent group count")
        with disk.open("r+b") as image:
            image.write(page)
        # 损坏已提交的数据页。挂载必须失败，不能清空损坏的日志或自动格式化旧盘。
        with disk.open("r+b") as image:
            image.seek(2 * block_bytes)
            damaged = bytes([page[0] ^ 1]) + page[1:]
            image.write(header.ljust(block_bytes, b"\0") + damaged + commit.ljust(block_bytes, b"\0"))
        verify_refusal("WAL CRC")
        with disk.open("r+b") as image:
            image.write(b"unknown-disk")
        verify_refusal("unknown superblock")

    def verify_refusal(reason):
        def read_metadata():
            with disk.open("rb") as image:
                return image.read(34 * block_bytes)

        before = read_metadata()
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout_sec)
        if b"Failed to mount /mnt (minifs)" not in result.stdout or read_metadata() != before:
            raise RuntimeError(f"{reason} 挂载保护失败，检查超级块、日志与首个组描述符块")
        print(f"[OK] mount refused, metadata preserved ({reason})")

    return verify_recovery


MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[limits] fd grow 2048 + rollback: PASS", "fd limit growth and rollback"),
    ("[storage] dirty retry: PASS", "dirty eviction retry"),
    ("[storage] WAL I/O failure + retry: PASS", "WAL error propagation"),
    ("[limits] tmpfs sparse 1 GiB + sync: PASS", "tmpfs sparse 1 GiB + sync"),
    ("[limits] fd 1024 name 255 path 4096: PASS", "fd 1024 name 255 path 4096"),
    ("[virtio-blk] Found VirtIO-MMIO", "Real VirtIO-Blk MMIO discovery"),
    ("[phase6] tmpfs + hard links + negative dentry: PASS", "tmpfs + hard links + negative dentry"),
    ("[phase6] /proc/meminfo dynamic read", "Dynamic /proc/meminfo"),
    ("[phase6] Dcache RCU-walk (SeqLock+RCU): PASS", "Dcache RCU-walk lock-free lookup"),
    ("[phase6] minifs + Page Cache + LRU eviction + VirtIO-Blk: PASS", "minifs + Page Cache + LRU eviction"),
    ("[phase6] WAL Journal crash-injection & replay recovery: PASS", "WAL crash injection & replay"),
    ("[phase6] OverlayFS Copy-Up & Whiteout (Docker layer model): PASS", "OverlayFS Copy-Up & Whiteout"),
)

MINIOS_TEST_PHASE_REBOOT_CHECKS = (
    ("replayed 1 WAL tx", "WAL replay on real reboot"),
    ("[minifs] Mounted existing disk", "Boot #2 mounts existing minifs"),
    ("[phase6] minifs persistence across reboot: PASS (read 'minifs-persisted-ok'", "Across-reboot persistence on VirtIO-Blk"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(6))
