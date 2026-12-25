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

// Run Topic B Deep Memory Management verification suite:
//   B1: rmap + Active/Inactive MINIOS_MM_PTE_ACCESSED_MASK LRU + zswap/Swap-Out/In + OOM scoring
//   B2: File-backed zero-copy mmap + 2 MiB HugePage + split_huge_page +
//       mprotect (W^X) + brk + mm_cpumask targeted TLB shootdown
//   B3: Mini-KASAN (Front/Rear OOB + Quarantine UAF + Double-Free) +
//       /proc/vmstat
void run_deep_mm_selftests();

}  // namespace mm
