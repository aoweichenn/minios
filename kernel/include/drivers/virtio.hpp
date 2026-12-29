#pragma once
#include <lib/types.hpp>
namespace drivers::virtio {
constexpr u32 MINIOS_DRIVERS_VIRTIO_LEGACY_VERSION = 1;
constexpr u32 MINIOS_DRIVERS_VIRTIO_MODERN_VERSION = 2;
constexpr bool supports_version(u32 version) {
    return version == MINIOS_DRIVERS_VIRTIO_LEGACY_VERSION || version == MINIOS_DRIVERS_VIRTIO_MODERN_VERSION;
}
}  // namespace drivers::virtio
