#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-15}"

LOG_FILE="$(mktemp -t minios_phase3.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P3] Booting ${KERNEL_ELF} in ${QEMU} with 4 SMP cores (-smp 4)..."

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

assert_contains "Online CPUs: 4 / 4"                                "OpenSBI HSM 4-core SMP boot"
assert_contains "[phase3] TicketSpinLock (4 CPUs x 10000): PASS (total=40000)" "4-core TicketSpinLock contention"
assert_contains "[phase3] PerCpuCounter (4 CPUs x 5000): PASS (sum=20000)"     "4-core PerCpuCounter exact sum"
assert_contains "[phase3] SeqLock concurrent R/W: PASS"             "4-core SeqLock zero torn reads"
assert_contains "[phase3] RCU concurrent R/W + synchronize(): PASS" "4-core RCU zero UAF/corruption"
assert_contains "[phase3] Cross-CPU SBI IPI broadcast (3 peers): PASS" "4-core cross-CPU SBI IPI"
assert_contains "Shutting down via OpenSBI SRST"                    "Clean shutdown"

echo "[OK] Phase 3 SMP tests PASSED!"
