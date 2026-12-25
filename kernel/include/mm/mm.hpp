#pragma once

#include <lib/types.hpp>
#include <mm/dtb.hpp>

namespace mm {

// Bring up the entire memory subsystem in order:
//   DTB RAM discovery -> Buddy System -> Sv39 kernel page table -> Per-CPU SLUB
dtb::SystemInfo init(paddr_t dtb_pa);

// Run Phase 2 comprehensive verification tests (Buddy coalescing, Sv39, SLUB,
// C++ new/delete)
void run_selftests();

}  // namespace mm
