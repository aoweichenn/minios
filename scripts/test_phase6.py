#!/usr/bin/env python3
"""Phase 6 串口验收条件。"""

MINIOS_TEST_PHASE_BOOT_CHECKS = (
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
    ("[minifs] Mounted existing disk", "Boot #2 mounts existing minifs"),
    ("[phase6] minifs persistence across reboot: PASS (read 'minifs-persisted-ok'", "Across-reboot persistence on VirtIO-Blk"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(6))
