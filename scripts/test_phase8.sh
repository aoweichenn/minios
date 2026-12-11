#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-20}"

LOG_FILE="$(mktemp -t minios_phase8.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P8] Booting ${KERNEL_ELF} (-smp 4, Pipe + epoll LT/ET + TCP Echo + sendfile)..."

"${QEMU}" \
    -machine virt \
    -bios default \
    -nographic \
    -smp 4 \
    -m 128M \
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

assert_contains "[phase8] Pipe + epoll Level-Triggered & Edge-Triggered (EPOLLET): PASS" "Pipe epoll LT & ET semantics"
assert_contains "[phase8] epoll multi-client TCP Echo Server (6 concurrent clients): PASS" "epoll multi-client TCP server"
assert_contains "[phase8] Zero-copy sendfile() (Page Cache -> TCP Socket, 6144 B): PASS" "Zero-copy sendfile PageCache->TCP"
assert_contains "Shutting down via OpenSBI SRST"                                         "Clean shutdown"

echo "[OK] Phase 8 epoll & zero-copy sendfile tests PASSED!"
