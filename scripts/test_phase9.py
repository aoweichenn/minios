#!/usr/bin/env python3
"""Phase 9 串口验收条件。"""

MINIOS_TEST_PHASE_BOOT_CHECKS = (
    ("[limits] cowfs sparse 1 GiB + snapshot: PASS", "cowfs sparse 1 GiB + snapshot"),
    ("[limits] swap slots 4096: PASS", "swap slots 4096"),
    ("[limits] BPF 4096: PASS", "BPF 4096"),
    ("[limits] SQ 32768 CQ 65536 + backpressure: PASS", "SQ 32768 CQ 65536 + backpressure"),
    ("[limits] fixed buffers 16384: PASS", "fixed buffers 16384"),
    ("[container] private mounts and kernel memory charges: PASS", "private mounts and kernel charges"),
    ("[phase9] allocation failures + kernel charge rollback: PASS", "allocation failure rollback"),
    ("[phase9] pipe blocked read + fd reuse + munmap rollback: PASS", "pipe fd and mapping lifetime"),
    ("[phase9] io_uring MPMC + blocked cancel + destroy: PASS", "io_uring MPMC and cancellation"),
    ("[phase9] io_uring SQ/CQ batch & IOSQE_IO_LINK: PASS", "io_uring SQ/CQ batch & IO_LINK"),
    ("[phase9] io_uring SQPOLL zero-syscall async I/O: PASS", "io_uring SQPOLL zero-syscall async I/O"),
    ("[phase9] Mini-eBPF Verifier (loop/uninit rejected) & Histogram VM: PASS", "Mini-eBPF Verifier & Histogram VM"),
    ("cp/mv: destination updated, sync pending. Source kept.", "pending move warning"),
    ("[storage] pending copy + move + append sync: PASS", "copy/append checkpoint recovery"),
    ("[phase9] path components, alias guards and diagnostic isolation: PASS", "shell redirection safety"),
    ("[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): PASS", "Shell command dispatch"),
    ("All Phases 0..9 self-checks PASSED! Shutting down via OpenSBI SRST", "Full-system clean shutdown"),
)


if __name__ == "__main__":
    from qemu_test import main

    raise SystemExit(main(9))
