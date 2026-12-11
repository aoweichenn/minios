#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"

if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "[FAIL] Missing ${KERNEL_ELF}. Run 'make build' first."
    exit 1
fi

LOG_FILE="$(mktemp -t minios_phase1.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P1] Booting ${KERNEL_ELF} in ${QEMU} (timeout ${TIMEOUT_SEC}s)..."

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
        echo "[FAIL] QEMU timed out after ${TIMEOUT_SEC}s! (Possible infinite trap/timer loop)"
        echo "--- Serial Output ---"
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

echo "--- Serial Output ---"
cat "${LOG_FILE}"
echo "---------------------"

FAILURES=0

check_contains() {
    local pattern="$1"
    local desc="$2"
    if grep -Fq "${pattern}" "${LOG_FILE}"; then
        echo "[PASS] ${desc}"
    else
        echo "[FAIL] ${desc} (missing: '${pattern}')"
        FAILURES=$((FAILURES + 1))
    fi
}

check_regex() {
    local pattern="$1"
    local desc="$2"
    if grep -Eq "${pattern}" "${LOG_FILE}"; then
        echo "[PASS] ${desc}"
    else
        echo "[FAIL] ${desc} (missing regex: '${pattern}')"
        FAILURES=$((FAILURES + 1))
    fi
}

if [[ "${QEMU_EXIT}" -ne 0 ]]; then
    echo "[FAIL] QEMU exited with non-zero status: ${QEMU_EXIT}"
    FAILURES=$((FAILURES + 1))
fi

check_contains "[phase1] stvec installed:"                  "Task 2: stvec configured"
check_contains "[phase1] Synchronous ebreak trap: PASS"     "Task 1 & 2: trap_entry.S + ebreak handling"
check_contains "[phase1] Periodic timer IRQ: PASS"          "Task 3: periodic S-Mode timer ticks (>= 5)"
check_regex    "  #0: ra=0x00000000802[0-9a-f]{5} fp=0x"    "Task 4: backtrace frame #0 in kernel .text"
check_regex    "  #1: ra=0x00000000802[0-9a-f]{5} fp=0x"    "Task 4: backtrace frame #1 in kernel .text"
check_regex    "  #2: ra=0x00000000802[0-9a-f]{5} fp=0x"    "Task 4: backtrace frame #2 in kernel .text"
check_contains "Shutting down via OpenSBI SRST"             "Clean shutdown after Phase 1 checks"

if [[ "${FAILURES}" -gt 0 ]]; then
    echo ""
    echo "[INCOMPLETE] Phase 1 Lab has ${FAILURES} failing check(s). See docs/labs/phase1_trap_timer.md!"
    exit 1
fi

echo ""
echo "[OK] All Phase 1 Lab tests PASSED!"
