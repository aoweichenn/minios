#!/usr/bin/env python3
"""Phase 2 串口验收条件。"""

CHECKS = (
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
