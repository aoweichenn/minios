#!/usr/bin/env python3
"""Phase 1 检查陷入、时钟和栈回溯。"""

import re
from functools import partial


def frame_in_text(number, log):
    # 随课程增长，.text 会超过 64 KiB，不能只看返回地址的前缀。
    text = re.search(r"\.text\s+: (0x[0-9a-f]+) \.\. (0x[0-9a-f]+)", log)
    frame = re.search(rf"  #{number}: ra=(0x[0-9a-f]+) fp=0x[0-9a-f]+", log)
    if not text or not frame:
        return False
    start, end = (int(address, 16) for address in text.groups())
    return start == 0xffffffc080200000 and start <= int(frame[1], 16) < end


MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[phase1] stvec installed:", "stvec configured"),
    ("[phase1] Synchronous ebreak trap: PASS", "trap_entry.S + ebreak handling"),
    ("[phase1] Periodic timer IRQ: PASS", "Periodic S-Mode timer ticks"),
    (partial(frame_in_text, 0), "backtrace frame #0 in kernel .text"),
    (partial(frame_in_text, 1), "backtrace frame #1 in kernel .text"),
    (partial(frame_in_text, 2), "backtrace frame #2 in kernel .text"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown after Phase 1 checks"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(1))
