#!/usr/bin/env python3
"""Phase 8 串口验收条件。"""

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[epoll] registration race: PASS", "epoll registration race"),
    ("[limits] pipe 64 KiB + wrap: PASS", "pipe 64 KiB + wrap"),
    ("[phase8] Pipe + epoll Level-Triggered & Edge-Triggered (EPOLLET): PASS", "Pipe epoll LT & ET semantics"),
    ("[phase8] epoll multi-client TCP Echo Server (6 concurrent clients): PASS", "epoll multi-client TCP server"),
    ("[phase8] Zero-copy sendfile() (Page Cache -> TCP Socket, 6144 B): PASS", "Zero-copy sendfile PageCache->TCP"),
    ("Shutting down via OpenSBI SRST", "Clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(8))
