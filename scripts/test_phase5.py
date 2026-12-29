#!/usr/bin/env python3
"""Phase 5 串口验收条件。"""

import os


MINIOS_TEST_MEMORY_PRESSURE_ENABLED = os.getenv("MEMORY_PRESSURE") == "1"
MINIOS_TEST_MEMORY_EXPECTED_FAULTS = 7 + (3 * 20480 if MINIOS_TEST_MEMORY_PRESSURE_ENABLED else 0)

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    (f"Demand Paging (faults={MINIOS_TEST_MEMORY_EXPECTED_FAULTS})", "anonymous data page count"),
    ("[phase5] 3 data pages, hole, merge and release: PASS", "VMA lifetime"),
    ("fault at va=0x0000000180000000 ", "unmapped hole rejects user read"),
    ("fault at va=0xffffffc080200000 ", "high kernel address rejects user read"),
    ("[limits] sparse 4 GiB, hole and zero reuse: PASS", "4 GiB user mapping"),
    ("[limits] user stack 8 MiB: PASS", "user stack 8 MiB"),
    ("[user] Hello from genuine RISC-V U-Mode ELF64 process!", "U-Mode ELF64 boot & sys_write"),
    ("[user-child] COW page split succeeded, exiting with code 55", "COW fork child execution & page split"),
    ("[user-parent] U-Mode + Demand Paging + COW fork + munmap: PASS", "Parent COW isolation & munmap"),
    ("[phase5] U-Mode ELF64 + Demand Paging", "Kernel page fault & COW telemetry"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if os.getenv("RECLAIM_TEST") == "1":
    MINIOS_TEST_PHASE_BOOT_CHECKS += (
        ("[reclaim] OOM child reaped, parent alive: PASS", "bounded OOM"),
        ("[reclaim] swap readback + release: PASS", "swap readback and cleanup"),
        ("[reclaim] direct swap: PASS", "direct reclaim"),
        ("[reclaim] background dirty readback: PASS", "background reclaim"),
    )

if os.getenv("VMA_BENCH") == "1":
    MINIOS_TEST_PHASE_BOOT_CHECKS += tuple(
        (f"[vma-bench] n={count} insert=", f"{count} VMA timings") for count in (64, 1024, 16384)
    )

    MINIOS_TEST_PHASE_BOOT_CHECKS += (
        ("[vma-bench] ordered, mixed and alternating mappings: PASS", "VMA insertion work and stable index"),
    )

if MINIOS_TEST_MEMORY_PRESSURE_ENABLED:
    MINIOS_TEST_PHASE_BOOT_CHECKS += (("[pressure] 3 x 20480 pages: PASS", "80 MiB repeated allocation"),)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(5))
