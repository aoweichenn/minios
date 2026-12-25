#!/usr/bin/env python3
"""Phase 3 串口验收条件。"""

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[smp] CPU set 0/63/64/129: PASS", "CPU set spans three words"),
    ("Online CPUs: 4 / 4", "OpenSBI HSM 4-core SMP boot"),
    ("[phase3] TicketSpinLock (4 CPUs x 10000): PASS (total=40000)", "4-core TicketSpinLock contention"),
    ("[phase3] PerCpuCounter (4 CPUs x 5000): PASS (sum=20000)", "4-core PerCpuCounter exact sum"),
    ("[phase3] SeqLock concurrent R/W: PASS", "4-core SeqLock zero torn reads"),
    ("[phase3] RCU concurrent R/W + synchronize(): PASS", "4-core RCU zero UAF/corruption"),
    ("[phase3] Cross-CPU SBI IPI broadcast (3 peers): PASS", "4-core cross-CPU SBI IPI"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(3))
