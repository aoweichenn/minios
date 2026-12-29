#!/usr/bin/env python3
"""Phase 4 串口验收条件。"""

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[limits] wake_all 65 + callback: PASS", "wake_all 65 + callback"),
    ("Multi-Core EEVDF/CFS Scheduler online (4 CPUs, 100 Hz)", "4-core scheduler boot"),
    ("[phase4] Multi-core EEVDF/CFS scheduling: PASS", "Multi-core EEVDF scheduling & preemption"),
    ("[phase4] WaitQueue wake_all & sleep_ticks: PASS", "WaitQueue wake_all & timer sleep"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(4))
