#pragma once

#include <lib/types.hpp>

namespace drivers::random {
// Boot CPU only, once after direct mappings are available. Uses two static
// DMA pages. No random service if the VirtIO source is absent or fails.
[[nodiscard]] bool init();
// Thread/IRQ safe; no allocation or device waits. Fills up to 256 bytes
// per request in O(bytes) or leaves the output untouched on failure.
[[nodiscard]] bool fill(u8* out, usize bytes);
}  // namespace drivers::random
