#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"

LOG_FILE="$(mktemp -t minios_phase2.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P2] Booting ${KERNEL_ELF} in ${QEMU} (128M RAM)..."

"${QEMU}" \
    -machine virt \
    -bios default \
    -nographic \
    -smp 1 \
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

assert_contains "DTB parsed: RAM=[0x0000000080000000"             "DTB physical RAM discovery"
assert_contains "Buddy ready:"                                     "Buddy allocator initialization"
assert_contains "Sv39 paging enabled:"                             "Sv39 paging activation"
assert_contains "[phase2] Buddy split & coalesce (orders 0..6): PASS" "Buddy split/coalesce zero-leak"
assert_contains "[phase2] Sv39 W^X & dynamic VA/PA mapping: PASS"  "Sv39 W^X & dynamic mapping"
assert_contains "[phase2] Per-CPU SLUB & C++ new/delete: PASS"     "Per-CPU SLUB & C++20 new/delete"
assert_contains "Shutting down via OpenSBI SRST"                   "Clean shutdown"

echo "[OK] Phase 2 tests PASSED!"
