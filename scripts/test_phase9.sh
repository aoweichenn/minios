#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-20}"
DISK_IMG="build/disk_phase9.img"

rm -f "${DISK_IMG}"
dd if=/dev/zero of="${DISK_IMG}" bs=1M count=4 status=none

LOG_FILE="$(mktemp -t minios_phase9.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P9] Full-system QEMU boot (-smp 4 + VirtIO-Blk + VirtIO-Net + io_uring + eBPF + Shell)..."

"${QEMU}" \
    -machine virt \
    -bios default \
    -nographic \
    -smp 4 \
    -m 128M \
    -drive "file=${DISK_IMG},if=none,format=raw,id=hd0" \
    -device virtio-blk-device,drive=hd0 \
    -netdev user,id=net0 \
    -device virtio-net-device,netdev=net0 \
    -kernel "${KERNEL_ELF}" \
    >"${LOG_FILE}" 2>&1 &
QEMU_PID=$!

ELAPSED=0
while kill -0 "${QEMU_PID}" 2>/dev/null; do
    if (( ELAPSED >= TIMEOUT_SEC * 10 )); then
        kill -9 "${QEMU_PID}" 2>/dev/null || true
        echo "[FAIL] QEMU timed out after ${TIMEOUT_SEC}s!"
        cat "${LOG_FILE}"
        exit 1
    fi
    sleep 0.1
    ELAPSED=$((ELAPSED + 1))
done

set +e
wait "${QEMU_PID}"
QEMU_EXIT=$?
set -e

cat "${LOG_FILE}"

if [[ "${QEMU_EXIT}" -ne 0 ]]; then
    echo "[FAIL] QEMU exited with status ${QEMU_EXIT}"
    exit 1
fi

assert_contains() {
    if ! grep -Fq "$1" "${LOG_FILE}"; then
        echo "[FAIL] Missing ($2): '$1'"
        exit 1
    fi
    echo "[PASS] $2"
}

assert_contains "[phase9] io_uring lock-free SQ/CQ batch & IOSQE_IO_LINK: PASS"            "io_uring SQ/CQ batch & IO_LINK"
assert_contains "[phase9] io_uring SQPOLL zero-syscall async I/O: PASS"                  "io_uring SQPOLL zero-syscall async I/O"
assert_contains "[phase9] Mini-eBPF Verifier (loop/uninit rejected) & Histogram VM: PASS" "Mini-eBPF Verifier & Histogram VM"
assert_contains "[phase9] Shell commands (mounts/free/ps/write/cat/bpf/poweroff): PASS"  "Shell command dispatch"
assert_contains "All Phases 0..9 self-checks PASSED! Shutting down via OpenSBI SRST"     "Full-system clean shutdown"

echo "[OK] Phase 9 Full-System tests PASSED!"
