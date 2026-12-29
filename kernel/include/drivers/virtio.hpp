#pragma once
#include <lib/types.hpp>
namespace drivers::virtio {
constexpr u32 MINIOS_DRIVERS_VIRTIO_LEGACY_VERSION = 1;
constexpr u32 MINIOS_DRIVERS_VIRTIO_MODERN_VERSION = 2;
constexpr bool supports_version(u32 version) {
    return version == MINIOS_DRIVERS_VIRTIO_LEGACY_VERSION || version == MINIOS_DRIVERS_VIRTIO_MODERN_VERSION;
}
// 调用方独占队列。计时器必须在关闭中断时仍递增，使用无符号差值处理回绕。
// 超时不代表 DMA 已停止，失败后不得重用该队列或缓冲区。
template<typename Now, typename Pause>
[[nodiscard]] bool wait_used(const volatile u16& index, u16 previous, u64 budget, Now now, Pause pause) {
    const auto start = now();
    while (index == previous) {
        if (now() - start >= budget) {
            return false;
        }
        pause();
    }
    return true;
}

// MMIO v2 在写完低特性字后调用。驱动独占已复位的寄存器，失败时复位设备。
// 固定次数的寄存器访问，不分配内存。
template<typename Register>
[[nodiscard]] bool negotiate_modern(Register reg, u32& status) {
    constexpr u64 MINIOS_DRIVERS_VIRTIO_DEVICE_SELECT_OFFSET = 0x014;
    constexpr u64 MINIOS_DRIVERS_VIRTIO_DRIVER_SELECT_OFFSET = 0x024;
    constexpr u64 MINIOS_DRIVERS_VIRTIO_OFFERED_FEATURES_OFFSET = 0x010;
    constexpr u64 MINIOS_DRIVERS_VIRTIO_ACCEPTED_FEATURES_OFFSET = 0x020;
    constexpr u64 MINIOS_DRIVERS_VIRTIO_DEVICE_STATUS_OFFSET = 0x070;
    constexpr u32 MINIOS_DRIVERS_VIRTIO_HIGH_FEATURE_WORD = 1;
    constexpr u32 MINIOS_DRIVERS_VIRTIO_VERSION_ONE_MASK = 1;  // 第 32 位位于高字最低位。
    constexpr u32 MINIOS_DRIVERS_VIRTIO_FEATURES_OK_MASK = 8;
    reg(MINIOS_DRIVERS_VIRTIO_DEVICE_SELECT_OFFSET) = MINIOS_DRIVERS_VIRTIO_HIGH_FEATURE_WORD;
    const auto offered = reg(MINIOS_DRIVERS_VIRTIO_OFFERED_FEATURES_OFFSET);
    if (!(offered & MINIOS_DRIVERS_VIRTIO_VERSION_ONE_MASK)) {
        reg(MINIOS_DRIVERS_VIRTIO_DEVICE_STATUS_OFFSET) = 0;
        return false;
    }
    reg(MINIOS_DRIVERS_VIRTIO_DRIVER_SELECT_OFFSET) = MINIOS_DRIVERS_VIRTIO_HIGH_FEATURE_WORD;
    reg(MINIOS_DRIVERS_VIRTIO_ACCEPTED_FEATURES_OFFSET) = MINIOS_DRIVERS_VIRTIO_VERSION_ONE_MASK;
    status |= MINIOS_DRIVERS_VIRTIO_FEATURES_OK_MASK;
    reg(MINIOS_DRIVERS_VIRTIO_DEVICE_STATUS_OFFSET) = status;
    const auto accepted = reg(MINIOS_DRIVERS_VIRTIO_DEVICE_STATUS_OFFSET);
    if (!(accepted & MINIOS_DRIVERS_VIRTIO_FEATURES_OK_MASK)) {
        reg(MINIOS_DRIVERS_VIRTIO_DEVICE_STATUS_OFFSET) = 0;
        return false;
    }
    return true;
}
}  // namespace drivers::virtio
