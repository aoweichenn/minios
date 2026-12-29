#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/units.hpp>
#include <mm/buddy.hpp>
#include <mm/kasan.hpp>
#include <mm/mm.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <mm/vmscan.hpp>

extern "C" {
extern char __kernel_end[];
}

namespace mm {
namespace {

void print_page_stats(const MemoryLayout& layout) {
    const auto stats = buddy::stats();
    const auto free_mib = stats.free_pages * MINIOS_MM_PAGE_SIZE_BYTES / lib::MINIOS_LIB_SIZE_MIB_BYTES;
    const auto reserved_pages = stats.total_pages - stats.managed_pages;
    lib::kprintf("[mm] Buddy ready: total=%lu pages, managed=%lu pages (%lu MiB free)\n", stats.total_pages,
                 stats.managed_pages, free_mib);
    lib::kprintf("[mm] usable ranges=%lu, reserved=%lu pages, metadata=%lu bytes\n", layout.usable.count,
                 reserved_pages, stats.metadata_bytes);
}

void check_gap(Range gap) {
    const auto managed = buddy::has_managed_page(gap);
    KASSERT(!managed, "Buddy manages excluded RAM");
    const auto start = arch::direct_address(gap.start);
    const auto end = arch::direct_address(gap.end);
    const auto mapped = sv39::next_populated(sv39::kernel_root(), start, end);
    KASSERT(mapped == end, "Sv39 maps excluded RAM");
}

// 仅检查内核末尾以后的直映区，内核和 Page 数组必须保留映射。
void verify_layout(const MemoryLayout& layout, paddr_t kernel_end) {
    auto cursor = kernel_end;
    for (usize i = 0; i < layout.usable.count; ++i) {
        const auto range = layout.usable.ranges[i];
        if (cursor < range.start) {
            check_gap({cursor, range.start});
        }
        if (cursor < range.end) {
            cursor = range.end;
        }
    }
    const auto end = layout.ram.ranges[layout.ram.count - 1].end;
    if (cursor < end) {
        check_gap({cursor, end});
    }
}
}  // namespace

void init(const MemoryLayout& layout) {
    lib::kprintf("[mm] Initializing Memory Subsystem (Phase 2)\n");
    const auto kernel_end = arch::physical_address(__kernel_end);
    buddy::init(layout, kernel_end);
    print_page_stats(layout);

    sv39::init_kernel_mapping(layout.usable);
    verify_layout(layout, kernel_end);
    lib::kprintf("[mm] Sv39 paging enabled: satp=0x%016lx (MODE=Sv39)\n", arch::read_satp());

    slub::init();
    lib::kprintf("[mm] Per-CPU SLUB initialized\n");
    vmscan::init();
    kasan::init();
}
}  // namespace mm
