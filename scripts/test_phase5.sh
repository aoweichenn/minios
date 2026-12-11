#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-15}"

LOG_FILE="$(mktemp -t minios_phase5.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P5] Booting ${KERNEL_ELF} in ${QEMU} (-smp 4, U-Mode ELF64 + VMA + COW fork)..."

"${QEMU}" \
    -machine virt \
    -bios default \
    -nographic \
    -smp 4 \
    -m 128M \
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
        echo "[FAIL] Missing: '$1'"
        exit 1
    fi
    echo "[PASS] $2"
}

assert_contains "[user] Hello from genuine RISC-V U-Mode ELF64 process!"        "U-Mode ELF64 boot & sys_write"
assert_contains "[user-child] COW page split succeeded, exiting with code 55" "COW fork child execution & page split"
assert_contains "[user-parent] U-Mode + Demand Paging + COW fork + munmap: PASS" "Parent COW isolation & munmap"
assert_contains "[phase5] U-Mode ELF64 + Demand Paging"                        "Kernel page fault & COW telemetry"
assert_contains "Shutting down via OpenSBI SRST"                               "Clean shutdown"

echo "[OK] Phase 5 U-Mode & Virtual Memory tests PASSED!"
