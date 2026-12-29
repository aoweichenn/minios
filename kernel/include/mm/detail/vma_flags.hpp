#pragma once
#include <mm/vma.hpp>

namespace mm::detail {
constexpr u64 vma_to_pte_flags(u32 vm_flags) {
    u64 pte = sv39::MINIOS_MM_PTE_USER_MASK;
    if (vm_flags & MINIOS_MM_VMA_READ_MASK) {
        pte |= sv39::MINIOS_MM_PTE_READ_MASK;
    }
    if (vm_flags & MINIOS_MM_VMA_WRITE_MASK) {
        pte |= sv39::MINIOS_MM_PTE_WRITE_MASK;
    }
    if (vm_flags & MINIOS_MM_VMA_EXEC_MASK) {
        pte |= sv39::MINIOS_MM_PTE_EXEC_MASK;
    }
    if ((vm_flags & (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_SHARED_MASK)) ==
        (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_SHARED_MASK)) {
        pte |= sv39::MINIOS_MM_PTE_SHARED_FILE_MASK;
    }
    return pte;
}
}  // namespace mm::detail
