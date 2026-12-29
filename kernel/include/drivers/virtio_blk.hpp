#pragma once

#include <lib/types.hpp>

namespace drivers::virtio_blk {

constexpr usize MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES = 4096;  // 8 x 512B sectors per filesystem block

// Probe QEMU virt MMIO slots (0x10001000..0x10008000) for VirtIO-Blk (Device ID
// = 2). If no VirtIO disk is attached, falls back to a 2 MiB in-memory RAM disk
// backend so tests still run.
bool init();
// 串行设备自测用，丢弃下一次请求的完成通知。注入和实际提交由同一队列锁保护。
void drop_next_completion();
bool is_real_virtio();
u64 total_blocks();

// Synchronous 4 KiB block read/write (returns false on I/O error or injected
// crash fault)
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

}  // namespace drivers::virtio_blk
