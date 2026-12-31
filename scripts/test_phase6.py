#!/usr/bin/env python3
"""Phase 6 串口验收条件。"""

import struct
import subprocess
import zlib


def install_orphan(image, block_bytes, superblock):
    """模拟 unlink 已提交、最后一个句柄还未关闭的 v3 普通文件。"""
    gdt = struct.unpack_from("<Q", superblock, 40)[0] * block_bytes
    image.seek(gdt)
    group = image.read(64)
    blocks, inodes, table, data = struct.unpack_from("<4Q", group)
    capacity, free_blocks, free_inodes, _, initialized = struct.unpack_from("<5I", group, 32)

    def reserve(bitmap, limit):
        image.seek(bitmap * block_bytes)
        bits = image.read(block_bytes)
        for index in reversed(range(limit)):
            offset, bit = divmod(index, 8)
            mask = 1 << bit
            if not bits[offset] & mask:
                position = bitmap * block_bytes + offset
                image.seek(position)
                image.write(bytes([bits[offset] | mask]))
                return index, position, mask
        raise RuntimeError("测试镜像没有空闲槽位")

    slot, *inode_bit = reserve(inodes, initialized * (block_bytes // 128))
    block, *data_bit = reserve(blocks, capacity)
    image.seek(gdt + 36)
    image.write(struct.pack("<II", free_blocks - 1, free_inodes - 1))
    inode_position = table * block_bytes + slot * 128
    inode = bytearray(128)
    struct.pack_into("<IB11xQ", inode, 0, slot + 1, 1, block_bytes)
    struct.pack_into("<4H", inode, 48, 0xF30A, 1, 4, 0)
    struct.pack_into("<IHHQ", inode, 64, 0, 1, 0, data + block)
    image.seek(inode_position)
    image.write(inode)

    def verify(rebooted):
        for position, mask in (inode_bit, data_bit):
            rebooted.seek(position)
            if rebooted.read(1)[0] & mask:
                raise RuntimeError("重启后孤儿 inode 或其数据块仍被占用")
        rebooted.seek(inode_position + 4)
        if any(rebooted.read(124)):
            raise RuntimeError("孤儿 inode 槽位未清空")
        print("[OK] orphan inode and data block reclaimed after reboot")

    return verify


def prepare_recovery(disk, command, timeout_sec):
    """仅在临时盘写入已提交但尚未写回的 WAL，再次开机后核对目标块。"""
    block_bytes = 4096
    with disk.open("r+b") as image:
        page = bytearray(image.read(block_bytes))
        page[-8:] = b"wal-test"
        _, _, seq = struct.unpack("<IIQ", image.read(16))
        verify_orphan = install_orphan(image, block_bytes, page)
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
            verify_orphan(image)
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
    ("[phase6] VirtIO block reset and readback: PASS", "VirtIO block reset and readback"),
    ("[limits] fd grow 2048 + rollback: PASS", "fd limit growth and rollback"),
    ("[storage] file errno + allocation rollback: PASS", "file errors and failed allocations"),
    ("[storage] truncate commit and checkpoint fault sweep: PASS", "truncate commit"),
    ("[storage] backing refresh, alias and detached I/O: PASS", "overlay identity"),
    ("[storage] reflink live inode identity: PASS", "cowfs live inode"),
    ("[storage] direct and buffered I/O coherence: PASS", "direct mixed I/O"),
    ("[storage] directory snapshot and concurrent append: PASS", "directory snapshot and concurrent append"),
    ("[storage] WAL live recovery across six write boundaries: PASS", "live WAL recovery"),
    ("[storage] writeback error per open and shared dup: PASS", "independent writeback error cursors"),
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
    ("[storage] overlay whiteouts 251/252/255 + OOM + recreate: PASS", "long overlay whiteouts"),
    ("[phase6] OverlayFS Copy-Up & Whiteout (Docker layer model): PASS", "OverlayFS Copy-Up & Whiteout"),
)

MINIOS_TEST_PHASE_REBOOT_CHECKS = (
    ("replayed 1 WAL tx", "WAL replay on real reboot"),
    ("[minifs] Mounted existing disk", "Boot #2 mounts existing minifs"),
    ("[phase6] minifs persistence across reboot: PASS (read 'minifs-persisted-ok'", "Across-reboot persistence on VirtIO-Blk"),
    ("[phase6] minifs xattr and times across reboot: PASS", "MiniFS xattr and atime persistence across reboot"),
    ("[phase6] minifs fsverity persistence across reboot: PASS", "MiniFS fs-verity persistence across reboot"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(6))
