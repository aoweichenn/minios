#!/usr/bin/env python3
"""Phase 2 串口验收条件。"""

import os
import re


def check_physical_memory(log):
    ram = re.search(r"DTB parsed: RAM=\[0x[0-9a-f]+, \+0x([0-9a-f]+)", log)
    probe = re.search(r"high half, low half empty, RAM readback PA=0x([0-9a-f]+): PASS", log)
    if not ram or not probe:
        return False
    size = int(ram[1], 16)
    pa = int(probe[1], 16)
    requested = re.fullmatch(r"(\d+)([MGT]?)", (os.getenv("MEM") or "4G").upper())
    if requested and size != int(requested[1]) << {"": 20, "M": 20, "G": 30, "T": 40}[requested[2]]:
        return False
    return 0x80000000 <= pa < 0x80000000 + size and (size < 4 << 30 or pa >= 1 << 32)


MINIOS_TEST_PHASE_BOOT_CHECKS = (
    (check_physical_memory, "Sv39 high half and physical memory readback"),
    ("DTB parsed: RAM=[0x0000000080000000", "DTB physical RAM discovery"),
    ("Buddy ready:", "Buddy allocator initialization"),
    ("Sv39 paging enabled:", "Sv39 paging activation"),
    ("[phase2] Buddy split & coalesce (orders 0..6): PASS", "Buddy split/coalesce zero-leak"),
    ("[phase2] Sv39 W^X & dynamic VA/PA mapping: PASS", "Sv39 W^X & dynamic mapping"),
    ("[phase2] Per-CPU SLUB & C++ new/delete: PASS", "Per-CPU SLUB & C++20 new/delete"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(2))
