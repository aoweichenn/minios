#!/usr/bin/env python3
"""Phase 5 串口验收条件。"""

CHECKS = (
    ("[limits] user stack 8 MiB: PASS", "user stack 8 MiB"),
    ("[user] Hello from genuine RISC-V U-Mode ELF64 process!", "U-Mode ELF64 boot & sys_write"),
    ("[user-child] COW page split succeeded, exiting with code 55", "COW fork child execution & page split"),
    ("[user-parent] U-Mode + Demand Paging + COW fork + munmap: PASS", "Parent COW isolation & munmap"),
    ("[phase5] U-Mode ELF64 + Demand Paging", "Kernel page fault & COW telemetry"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(5))
