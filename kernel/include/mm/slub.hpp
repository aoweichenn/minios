#pragma once

#include <lib/types.hpp>

namespace mm::slub {

struct SlubStats {
    u64 active_slabs;
    u64 total_allocs;
    u64 total_frees;
    u64 live_objects;
};

// Initialize Per-CPU SLUB object caches (size classes 16 .. 2048 bytes).
void init();

// Kernel heap allocation (uses Per-CPU SLUB for <= 2048B, Buddy pages for
// larger).
void* kmalloc(usize size);
void* kzalloc(usize size);
void kfree(void* ptr);

SlubStats stats();

}  // namespace mm::slub
