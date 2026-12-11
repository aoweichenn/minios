#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-20}"

LOG_FILE="$(mktemp -t minios_phase7.XXXXXX)"
trap 'rm -f "${LOG_FILE}"' EXIT

echo "[TEST-P7] Booting ${KERNEL_ELF} with VirtIO-Net SLIRP (-netdev user)..."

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

assert_contains "[virtio-net] Found VirtIO-Net"                                      "Real VirtIO-Net MMIO discovery"
assert_contains "[phase7] ICMP ping 127.0.0.1: PASS"                                "ICMP loopback ping"
assert_contains "[phase7] VirtIO-Net ARP + ICMP ping 10.0.2.2 (QEMU SLIRP): PASS"   "Real VirtIO-Net ARP + ICMP ping to SLIRP gateway"
assert_contains "[phase7] UDP sendto/recvfrom (SkBuff zero-copy): PASS"             "UDP over SkBuff"
assert_contains "[phase7] TCP 3-way handshake + Echo + 4-way FIN (VFS Socket): PASS" "TCP 3-way/Echo/4-way FIN over VFS Socket"
assert_contains "Shutting down via OpenSBI SRST"                                    "Clean shutdown"

echo "[OK] Phase 7 Networking tests PASSED!"
