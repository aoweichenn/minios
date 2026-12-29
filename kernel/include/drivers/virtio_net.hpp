#pragma once

#include <lib/types.hpp>

namespace drivers::virtio_net {

// Probe QEMU virt MMIO slots for VirtIO-Net (Device ID = 1) and wire PLIC IRQ
// for NAPI.
bool init();
// 串行设备自测用，丢弃下一次请求的完成通知。注入和实际提交由同一队列锁保护。
void drop_next_completion();
bool is_available();
void get_mac(u8 out_mac[6]);

// PLIC IRQ + Linux-style NAPI hooks
u32 irq_num();
void set_napi_callback(void (*cb)());
void set_rx_irq_enabled(bool enable);
bool has_pending_rx();
void on_irq();
u64 irq_count();

// Transmit a raw Ethernet frame (without VirtIO header; driver prepends it
// automatically).
bool send_frame(const u8* frame, usize len);

// Non-blocking poll for one received raw Ethernet frame (returns frame length,
// or 0 if none).
usize recv_frame(u8* out_buf, usize max_len);

}  // namespace drivers::virtio_net
