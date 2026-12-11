#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-15}"

LOG_FILE="$(mktemp -t minios_phase4.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P4] Booting ${KERNEL_ELF} in ${QEMU} (-smp 4, EEVDF/CFS scheduler)..."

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

assert_contains "Multi-Core EEVDF/CFS Scheduler online (4 CPUs, 100 Hz)" "4-core scheduler boot"
assert_contains "[phase4] Multi-core EEVDF/CFS scheduling: PASS"          "Multi-core EEVDF scheduling & preemption"
assert_contains "[phase4] WaitQueue wake_all & sleep_ticks: PASS"        "WaitQueue wake_all & timer sleep"
assert_contains "Shutting down via OpenSBI SRST"                         "Clean shutdown"

echo "[OK] Phase 4 scheduler tests PASSED!"
