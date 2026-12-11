#pragma once

#include "lib/types.hpp"

namespace mm::dtb {

struct SystemInfo {
    paddr_t ram_base = 0x80000000ULL;
    u64 ram_size = 128ULL * 1024ULL * 1024ULL;
    u32 cpu_count = 1;
    bool valid = false;
};

// Parse Flattened Device Tree (FDT) provided by OpenSBI in a1.
SystemInfo parse(paddr_t dtb_pa);

// Total DTB blob size in bytes (page-aligned up for reservation).
u64 blob_size(paddr_t dtb_pa);

}  // namespace mm::dtb
