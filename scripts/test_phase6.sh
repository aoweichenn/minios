#!/usr/bin/env bash
set -euo pipefail

KERNEL_ELF="${1:-build/kernel.elf}"
QEMU="${QEMU:-qemu-system-riscv64}"
TIMEOUT_SEC="${TIMEOUT_SEC:-15}"
DISK_IMG="build/disk_phase6.img"

rm -f "${DISK_IMG}"
dd if=/dev/zero of="${DISK_IMG}" bs=1M count=4 status=none

run_qemu_boot() {
    local boot_num="$1"
    local log_file="$2"
    echo "[TEST-P6] Boot #${boot_num} with VirtIO-Blk disk (${DISK_IMG})..."
    "${QEMU}" \
        -machine virt \
        -bios default \
        -nographic \
        -smp 4 \
        -m 128M \
        -drive "file=${DISK_IMG},if=none,format=raw,id=hd0" \
        -device virtio-blk-device,drive=hd0 \
        -kernel "${KERNEL_ELF}" \
        >"${log_file}" 2>&1 &
    local pid=$!

    local elapsed=0
    while kill -0 "${pid}" 2>/dev/null; do
        if (( elapsed >= TIMEOUT_SEC * 10 )); then
            kill -9 "${pid}" 2>/dev/null || true
            echo "[FAIL] QEMU Boot #${boot_num} timed out!"
            cat "${log_file}"
            exit 1
        fi
        sleep 0.1
        elapsed=$((elapsed + 1))
    done

    set +e
    wait "${pid}"
    local rc=$?
    set -e
    if [[ "${rc}" -ne 0 ]]; then
        echo "[FAIL] QEMU Boot #${boot_num} exited with status ${rc}"
        cat "${log_file}"
        exit 1
    fi
}

LOG1="$(mktemp -t minios_p6_b1.XXXXXX)"
LOG2="$(mktemp -t minios_p6_b2.XXXXXX)"
trap 'rm -f "${LOG1}" "${LOG2}"' EXIT

run_qemu_boot 1 "${LOG1}"
cat "${LOG1}"

assert_in() {
    local file="$1"
    local pattern="$2"
    local desc="$3"
    if ! grep -Fq "${pattern}" "${file}"; then
        echo "[FAIL] Missing (${desc}): '${pattern}'"
        exit 1
    fi
    echo "[PASS] ${desc}"
}

assert_in "${LOG1}" "[virtio-blk] Found VirtIO-MMIO"                               "Real VirtIO-Blk MMIO discovery"
assert_in "${LOG1}" "[phase6] tmpfs + hard links + negative dentry: PASS"         "tmpfs + hard links + negative dentry"
assert_in "${LOG1}" "[phase6] /proc/meminfo dynamic read"                         "Dynamic /proc/meminfo"
assert_in "${LOG1}" "[phase6] Dcache RCU-walk (SeqLock+RCU): PASS"                "Dcache RCU-walk lock-free lookup"
assert_in "${LOG1}" "[phase6] minifs + Page Cache + LRU eviction + VirtIO-Blk: PASS" "minifs + Page Cache + LRU eviction"
assert_in "${LOG1}" "[phase6] WAL Journal crash-injection & replay recovery: PASS" "WAL crash injection & replay"
assert_in "${LOG1}" "[phase6] OverlayFS Copy-Up & Whiteout (Docker layer model): PASS" "OverlayFS Copy-Up & Whiteout"

# Boot #2 on the EXACT same disk.img to prove genuine across-reboot disk persistence!
run_qemu_boot 2 "${LOG2}"
assert_in "${LOG2}" "[minifs] Mounted existing disk"                              "Boot #2 mounts existing minifs"
assert_in "${LOG2}" "[phase6] minifs persistence across reboot: PASS (read 'minifs-persisted-ok'" "Across-reboot persistence on VirtIO-Blk"

echo "[OK] Phase 6 VFS + Page Cache + minifs + WAL + RCU-walk + OverlayFS tests PASSED!"
