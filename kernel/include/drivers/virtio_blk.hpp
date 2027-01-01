#pragma once

#include <lib/types.hpp>

namespace drivers::virtio_blk {

constexpr usize MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES = 4096;  // 8 x 512B sectors per filesystem block

// Probe QEMU virt MMIO slots (0x10001000..0x10008000) for VirtIO-Blk (Device ID
// = 2). If no VirtIO disk is attached, falls back to a 2 MiB in-memory RAM disk
// backend so tests still run.
bool init();
// Successful data transfers and total wait (including errors and flushes)
// for one synchronous call. A retry counts the transferred data only once.
struct Completion {
    u64 elapsed_us = 0;
    u64 queued_us = 0;  // Admission delay, separate from hardware wait.
    u64 bytes = 0;
    u64 operations = 0;
    bool write = false;
};
// Boot-time, non-owning callback; borrows the sample after unlocking the queue.
// Must not sleep, allocate or issue I/O. Passing nullptr disables observation.
using CompletionObserver = void (*)(const Completion& sample);
void set_completion_observer(CompletionObserver observer);
// Optional synchronous request arbitration. Installed once at boot; hooks
// and their context outlive the device. enter runs with IRQs off before the
// device lock, leave after unlock on every path. Neither hook may sleep,
// allocate, or submit I/O. The admission cookie is owned by the hook pair.
struct DispatchHooks {
    void* (*enter)(u64 block, bool flush, u64& queued_us);
    void (*leave)(void* cookie);
};
void set_dispatch_hooks(const DispatchHooks& hooks);
// 串行设备自测用，丢弃下一次请求的完成通知。注入和实际提交由同一队列锁保护。
void drop_next_completion();
bool is_real_virtio();
u64 total_blocks();

// Synchronous 4 KiB I/O; caller owns a full block until return. A completed
// device read reporting IOERR is retried once. False leaves the read buffer
// unchanged. Writes, lost completions and guest fault injections never retry.
bool read_block(u64 block_no, void* buf);
bool write_block(u64 block_no, const void* buf);
// 同步等待已有写请求落盘。无写回缓存或内存盘无需提交请求。失败时不可宣告持久化。
[[nodiscard]] bool flush();
// 串行故障测试。令第 nth 次屏障失败一次，0 取消。不计入写请求断点。
void fail_flush_once(u32 nth);

// Fault injection for WAL crash-consistency testing:
// `n == 0` disables injection; `n > 0` fails all writes after `n - 1`
// successful writes.
void set_crash_after_writes(u32 n);
// 仅供串行自测，令第 nth 次合法读请求失败一次。传零取消，失败不修改缓冲区。
void fail_read_once(u32 nth);
void clear_crash_injection();

// 确定性写回缓存与扇区撕裂模型，仅用于冷启动恢复测试。
// 启用后 write_block 只更新易失缓存，flush 按写入的逆序把脏块写回设备。
// 武装故障时，前 persisted_before_fault 个脏块完整写回，随后中止：
// torn=true 时再向设备写入半个 4 KiB 块并模拟掉电；否则不写该块并模拟掉电。
void enable_reordered_write_cache();
void arm_reordered_cache_fault(u32 persisted_before_fault, bool torn);
void disable_reordered_write_cache();
// 查询最近一次注入的掉电/撕裂故障是否已经触发（成功写入前未触发返回 false）。
[[nodiscard]] bool fault_triggered();

}  // namespace drivers::virtio_blk
