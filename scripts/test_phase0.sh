#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"

if [[ ! -f "${KERNEL_ELF}" ]]; then
    echo "[FAIL] Missing ${KERNEL_ELF}. Run 'make build' first."
    exit 1
fi

if ! command -v "${QEMU}" >/dev/null 2>&1; then
    echo "[FAIL] ${QEMU} not found in PATH."
    exit 1
fi

LOG_FILE="$(mktemp -t minios_phase0.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST] Booting ${KERNEL_ELF} in ${QEMU} (timeout ${TIMEOUT_SEC}s)..."

# Run QEMU in background with portable timeout guard (macOS doesn't ship GNU timeout by default)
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

if [[ "${QEMU_EXIT}" -ne 0 ]]; then
    echo "[FAIL] QEMU exited with non-zero status: ${QEMU_EXIT}"
    exit 1
fi

assert_contains() {
    local pattern="$1"
    local desc="$2"
    if ! grep -Fq "${pattern}" "${LOG_FILE}"; then
        echo "[FAIL] Missing expected output (${desc}): '${pattern}'"
        exit 1
    fi
    echo "[PASS] ${desc}"
}

assert_contains "[minios] booting on riscv64"       "Kernel boot banner"
assert_contains "C++ global constructors: OK"      "C++ .init_array execution"
assert_contains "PerCpu bound via tp: hartid=0"    "PerCpu tp binding"
assert_contains "OpenSBI spec version:"            "OpenSBI Base extension query"
assert_contains "DTB magic: 0xd00dfeed (valid)"    "Device Tree Blob validation"
assert_contains ".text   : 0x0000000080200000"     "Kernel .text loaded at 0x80200000"
assert_contains "Shutting down via OpenSBI SRST"   "Clean OpenSBI SRST shutdown"

echo "[OK] Phase 0 smoke test passed!"
