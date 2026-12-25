#!/usr/bin/env python3
"""Phase 0 串口验收条件。"""

import re

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("1048576 bytes, 64 harts x 16 KiB", "64 hart boot stacks"),
    ("[minios] booting on riscv64", "Kernel boot banner"),
    ("C++ global constructors: OK", "C++ .init_array execution"),
    (re.compile(r"PerCpu bound via tp: hartid=([0-3]), cpu_index=\1,", re.MULTILINE), "PerCpu tp binding"),
    ("OpenSBI spec version:", "OpenSBI Base extension query"),
    ("DTB magic: 0xd00dfeed (valid)", "Device Tree Blob validation"),
    (".text   : 0xffffffc080200000", "Kernel .text in high half"),
    ("Shutting down via OpenSBI SRST", "Clean OpenSBI SRST shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(0))
