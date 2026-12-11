#pragma once

#include "lib/types.hpp"

namespace drivers::virtio_net {

// Probe QEMU virt MMIO slots for VirtIO-Net (Device ID = 1).
bool init();
bool is_available();
void get_mac(u8 out_mac[6]);

// Transmit a raw Ethernet frame (without VirtIO header; driver prepends it automatically).
bool send_frame(const u8* frame, usize len);

// Non-blocking poll for one received raw Ethernet frame (returns frame length, or 0 if none).
usize recv_frame(u8* out_buf, usize max_len);

}  // namespace drivers::virtio_net
