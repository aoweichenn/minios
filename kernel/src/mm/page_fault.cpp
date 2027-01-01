#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <fs/page_cache.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/hugetlb.hpp>
#include <mm/detail/vma_flags.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>

namespace mm {

bool map_fresh_page_locked(MmStruct& space, vaddr_t va, paddr_t pa, u64 flags) {
    const auto tracked = vmscan::rmap_add(pa, &space, va);
    if (!tracked) {
        return false;
    }
    const auto mapped = sv39::map_page(space.page_table, va, pa, flags);
    if (!mapped) {
        vmscan::rmap_remove(pa, &space, va);
    }
    return mapped;
}

namespace {

// Count each resolved translation once. A debugger touching another address
// space and the loader populating an unpublished image do not fault on behalf
// of a running thread in that address space.
void account_fault(const MmStruct& space, proc::container::PageFaultKind kind) {
    using enum proc::container::PageFaultKind;
    proc::container::note_page_fault(space.group, kind);
    auto* const task = sched::current();
    if (task && task->mm == &space) {
        const auto major = kind == MINIOS_PROC_MEMORY_FAULT_FILE_READ || kind == MINIOS_PROC_MEMORY_FAULT_SWAP_IN;
        auto& faults = major ? task->major_faults : task->minor_faults;
        faults.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

// 先保留配额，再分配并安装翻译。提交前的所有错误路径自动撤销记账。
class ResidentCharge {
public:
    ResidentCharge(MmStruct& space, proc::Cgroup** refused) : space_(space), pages_(1) {
        if (this->space_.group) {
            this->reserved_ = this->space_.group->try_charge_memory(this->pages_, false, refused);
        }
    }
    struct TransparentHuge {};
    ResidentCharge(MmStruct& space, TransparentHuge) : space_(space), pages_(sv39::MINIOS_MM_SV39_TABLE_ENTRIES) {
        if (this->space_.group) {
            this->reserved_ = this->space_.group->try_charge_transparent_huge(this->pages_);
        }
    }
    ResidentCharge(const ResidentCharge&) = delete;
    ResidentCharge& operator=(const ResidentCharge&) = delete;
    ~ResidentCharge() {
        if (this->reserved_ && this->space_.group) {
            this->space_.group->uncharge_memory(this->pages_);
        }
    }
    explicit operator bool() const { return this->reserved_; }
    void commit() {
        this->space_.add_resident_pages(this->pages_);
        this->reserved_ = false;
    }

private:
    MmStruct& space_;
    u64 pages_;
    bool reserved_ = true;
};

// I/O 期间不保留 VmArea 指针。重新加锁后按文件、权限、页偏移复核当前映射。
struct FileMapping {
    MappedInode inode;
    u64 page_index;
    u32 flags;

    static FileMapping capture(const VmArea& area, vaddr_t va) {
        return {.inode = area.vm_inode,
                .page_index = area.vm_pgoff + ((va - area.start) >> MINIOS_MM_PAGE_OFFSET_BITS),
                .flags = area.flags};
    }
    bool operator==(const FileMapping&) const = default;
};

bool map_private_copy(MmStruct* mm, vaddr_t va, paddr_t source, u64 flags) {
    const auto pa = vmscan::alloc_fault_pages(0, /*zeroed=*/false);
    if (!pa) {
        return false;
    }
    memcpy(arch::direct_ptr<void>(pa), arch::direct_ptr<const void>(source), MINIOS_MM_PAGE_SIZE_BYTES);
    const auto mapped = map_fresh_page_locked(*mm, va, pa, flags);
    if (!mapped) {
        buddy::free_page(pa);
        return false;
    }
    return true;
}

bool install_file_page_locked(MmStruct* mm, vaddr_t va, const FileMapping& mapping, fs::CachedPage* page, bool write,
                              proc::Cgroup** refused) {
    const auto* area = mm_find_vma(mm, va);
    if (!area || FileMapping::capture(*area, va) != mapping) {
        return false;
    }
    auto flags = detail::vma_to_pte_flags(mapping.flags);
    const auto shared = (mapping.flags & MINIOS_MM_VMA_SHARED_MASK) != 0;
    auto* const pte = sv39::lookup_pte_raw(mm->page_table, va);
    if (pte && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
        // 另一个线程可能已装页，重新使用同一翻译，不重复计费。
        if (shared && write) {
            if (sv39::pte_to_pa(*pte) != page->data_pa) {
                return false;
            }
            fs::page_cache::mark_dirty(page);
            *pte |= sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
        }
        return !write || (*pte & sv39::MINIOS_MM_PTE_WRITE_MASK);
    }
    ResidentCharge charge(*mm, refused);
    if (!charge) {
        return false;
    }
    if (!shared && write) {
        const auto copied = map_private_copy(mm, va, page->data_pa, flags);
        if (copied) {
            charge.commit();
        }
        return copied;
    }
    if (!write) {
        flags &= ~sv39::MINIOS_MM_PTE_WRITE_MASK;
    }
    if (!shared) {
        flags |= sv39::MINIOS_MM_PTE_COW_MASK;
    }
    // 页表与缓存各持一份引用，安装失败只退回页表的那一份。
    buddy::get_page(page->data_pa);
    if (!sv39::map_page(mm->page_table, va, page->data_pa, flags)) {
        buddy::put_page(page->data_pa);
        return false;
    }
    charge.commit();
    mm->change_cache_mapping_locked(mapping.flags, true);
    if (write) {
        fs::page_cache::mark_dirty(page);
    }
    return true;
}

bool resolve_file_fault(MmStruct* mm, vaddr_t va, const FileMapping& mapping, bool write, bool& bus_error,
                        proc::Cgroup** refused) {
    auto* const inode = mapping.inode.get();
    sync::IrqLockGuard io(inode->io_lock);
    if ((mapping.page_index << MINIOS_MM_PAGE_OFFSET_BITS) >= inode->size) {
        return false;
    }
    bool block_read = false;
    auto* const page = fs::page_cache::get_page(inode, mapping.page_index, nullptr, &block_read);
    if (!page) {
        return false;
    }
    const auto verified =
        fs::verify_inode_verity_page(*inode, mapping.page_index, arch::direct_ptr<const u8>(page->data_pa));
    if (!verified) {
        bus_error = true;
        fs::page_cache::release_page(page);
        return false;
    }
    bool installed = false;
    {
        sync::IrqLockGuard writer(inode->writeback_lock);
        sync::IrqLockGuard guard(mm->lock);
        installed = install_file_page_locked(mm, va, mapping, page, write, refused);
        if (installed) {
            using enum proc::container::PageFaultKind;
            account_fault(*mm, block_read ? MINIOS_PROC_MEMORY_FAULT_FILE_READ : MINIOS_PROC_MEMORY_FAULT_MINOR);
            arch::sfence_vma_addr(va);
            ++mm->file_faults;
            vmscan::note_file_fault();
        }
    }
    fs::page_cache::release_page(page);
    return installed;
}

bool try_huge_page_locked(MmStruct* mm, const VmArea& area, vaddr_t va) {
    const auto base = va & ~(sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES - 1);
    if (base < area.start || base + sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES > area.end) {
        return false;
    }
    // 单个一级叶项覆盖整张零级页表，伙伴分配阶等于一级索引的位数。
    ResidentCharge charge(*mm, ResidentCharge::TransparentHuge{});
    if (!charge) {
        return false;
    }
    const auto pa = vmscan::alloc_fault_pages(sv39::MINIOS_MM_SV39_INDEX_BITS, /*zeroed=*/true);
    if (!pa) {
        return false;
    }
    buddy::pa_to_page(pa)->flags |= MINIOS_MM_PAGE_HUGE_MASK;
    usize tracked = 0;
    while (tracked < sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES) {
        const auto added = vmscan::rmap_add(pa + tracked, mm, base + tracked);
        if (!added) {
            break;
        }
        tracked += MINIOS_MM_PAGE_SIZE_BYTES;
    }
    bool installed = false;
    if (tracked == sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES) {
        installed = sv39::map_megapage(mm->page_table, base, pa, detail::vma_to_pte_flags(area.flags));
    }
    if (!installed) {
        for (usize offset = 0; offset < tracked; offset += MINIOS_MM_PAGE_SIZE_BYTES) {
            vmscan::rmap_remove(pa + offset, mm, base + offset);
        }
        buddy::put_huge_page(pa);
        return false;
    }
    arch::sfence_vma();
    ++mm->huge_faults;
    charge.commit();
    mm->change_thp_locked(1, true);
    account_fault(*mm, proc::container::PageFaultKind::MINIOS_PROC_MEMORY_FAULT_THP);
    vmscan::note_huge_alloc();
    return true;
}

constexpr u32 required_permission(u64 scause) {
    switch (scause & arch::MINIOS_ARCH_SCAUSE_CODE_MASK) {
        case arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE: {
            return MINIOS_MM_VMA_READ_MASK;
        }
        case arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE: {
            return MINIOS_MM_VMA_WRITE_MASK;
        }
        case arch::MINIOS_ARCH_EXC_INST_PAGE_FAULT_CODE: {
            return MINIOS_MM_VMA_EXEC_MASK;
        }
        default: {
            return 0;
        }
    }
}

bool swap_in_locked(MmStruct* mm, vaddr_t page_va, const VmArea* vma, u64* pte, proc::Cgroup** refused) {
    ResidentCharge charge(*mm, refused);
    if (!charge) {
        return false;
    }
    u64 slot = sv39::swap_pte_slot(*pte);
    const auto pa = vmscan::alloc_fault_pages(0, /*zeroed=*/false);
    if (pa == 0) {
        return false;
    }
    const auto restored = vmscan::swap_read(slot, pa);
    if (!restored) {
        buddy::free_page(pa);
        return false;
    }
    // Keep the original PTE and its swap reference until all allocations succeed.
    const auto tracked = vmscan::rmap_add(pa, mm, page_va, slot);
    if (!tracked) {
        buddy::free_page(pa);
        return false;
    }
    u64 flags = detail::vma_to_pte_flags(vma->flags) | sv39::MINIOS_MM_PTE_VALID_MASK |
                sv39::MINIOS_MM_PTE_ACCESSED_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
    *pte = sv39::pa_to_pte(pa, flags);
    vmscan::swap_free_slot(slot);
    arch::sfence_vma_addr(page_va);
    ++mm->swap_ins;
    charge.commit();
    if (mm->swap_pages > 0) {
        --mm->swap_pages;
    }
    vmscan::note_swap_in();
    account_fault(*mm, proc::container::PageFaultKind::MINIOS_PROC_MEMORY_FAULT_SWAP_IN);
    return true;
}

// 将私有页变为可被内核改写的独占页。writable=false 时仍可复制 COW 页，
// 但保留只读 PTE（用于 ptrace 写只读代码页和临时断点）。
bool break_private_page_locked(MmStruct* mm, vaddr_t page_va, u64* pte, i32 level, bool writable) {
    if (!(*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
        return false;
    }
    if (level == 1 && sv39::pte_is_leaf(*pte)) {
        if (buddy::pa_to_page(sv39::pte_to_pa(*pte))->is_hugetlb()) {
            if (*pte & sv39::MINIOS_MM_PTE_SHARED_HUGE_MASK) {
                return false;
            }
            return detail::copy_hugetlb_locked(*mm, page_va, *pte, writable);
        }
        if (!sv39::split_huge_page(mm->page_table, page_va)) {
            return false;
        }
        mm->note_thp_splits_locked();
        pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);
        if (!pte || level != 0) {
            return false;
        }
    }
    if (*pte & sv39::MINIOS_MM_PTE_SHARED_FILE_MASK) {
        if (!writable) {
            return false;
        }
        *pte |= sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
        arch::sfence_vma_addr(page_va);
        return true;
    }

    paddr_t old_pa = sv39::pte_to_pa(*pte);
    Page* old_page = buddy::pa_to_page(old_pa);
    u32 refs = old_page->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (refs > 1) {
        const auto new_pa = vmscan::alloc_fault_pages(0, /*zeroed=*/false);
        if (new_pa == 0) {
            return false;
        }
        memcpy(arch::direct_ptr<void>(new_pa), arch::direct_ptr<const void>(old_pa), mm::MINIOS_MM_PAGE_SIZE_BYTES);
        u64 new_flags = *pte & sv39::MINIOS_MM_PTE_FLAGS_MASK & ~sv39::MINIOS_MM_PTE_COW_MASK;
        if (writable) {
            new_flags |= sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
        } else {
            new_flags &= ~sv39::MINIOS_MM_PTE_WRITE_MASK;
        }
        const auto tracked = vmscan::rmap_add(new_pa, mm, page_va);
        if (!tracked) {
            buddy::free_page(new_pa);
            return false;
        }
        *pte = sv39::pa_to_pte(new_pa, new_flags);
        if (old_page->flags & MINIOS_MM_PAGE_CACHE_MASK) {
            const auto* const area = mm_find_vma(mm, page_va);
            KASSERT(area, "private cache page without a mapping");
            mm->change_cache_mapping_locked(area->flags, false);
        }
        vmscan::rmap_remove(old_pa, mm, page_va);
        arch::smp::tlb_shootdown_mask(mm->cpu_mask, page_va, MINIOS_MM_PAGE_SIZE_BYTES);
        buddy::put_page(old_pa);
    } else {
        *pte &= ~sv39::MINIOS_MM_PTE_COW_MASK;
        if (writable) {
            *pte |= sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK;
        } else {
            *pte &= ~sv39::MINIOS_MM_PTE_WRITE_MASK;
        }
    }
    arch::sfence_vma_addr(page_va);
    return true;
}

bool resolve_cow_locked(MmStruct* mm, vaddr_t page_va, u64* pte, i32 level) {
    if (!(*pte & sv39::MINIOS_MM_PTE_COW_MASK)) {
        return false;
    }
    if (!break_private_page_locked(mm, page_va, pte, level, true)) {
        return false;
    }
    ++mm->cow_faults;
    return true;
}

bool ensure_ptrace_page_present(MmStruct* mm, vaddr_t page_va) {
    {
        sync::IrqLockGuard guard(mm->lock);
        const auto* vma = mm_find_vma(mm, page_va);
        if (!vma || !(vma->flags & MINIOS_MM_VMA_READ_MASK)) {
            return false;
        }
        paddr_t pa = 0;
        u64 flags = 0;
        if (sv39::translate(mm->page_table, page_va, pa, &flags)) {
            if ((flags & sv39::MINIOS_MM_PTE_USER_MASK) && (flags & sv39::MINIOS_MM_PTE_READ_MASK)) {
                return true;
            }
        }
    }
    return do_page_fault(mm, page_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE);
}

bool translate_ptrace_page_locked(MmStruct* mm, vaddr_t page_va, paddr_t& pa) {
    u64 flags = 0;
    if (!sv39::translate(mm->page_table, page_va, pa, &flags)) {
        return false;
    }
    if (!(flags & sv39::MINIOS_MM_PTE_USER_MASK)) {
        return false;
    }
    return (flags & sv39::MINIOS_MM_PTE_READ_MASK) != 0;
}

bool read_ptrace_page(MmStruct* mm, vaddr_t page_va, vaddr_t addr, void* buffer, usize bytes) {
    sync::IrqLockGuard guard(mm->lock);
    paddr_t pa = 0;
    if (!translate_ptrace_page_locked(mm, page_va, pa)) {
        return false;
    }
    const auto offset = static_cast<usize>(addr - page_va);
    if (offset + bytes > mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return false;
    }
    memcpy(buffer, arch::direct_ptr<const u8>(pa) + offset, bytes);
    return true;
}

bool write_ptrace_page(MmStruct* mm, vaddr_t page_va, vaddr_t addr, const void* buffer, usize bytes) {
    sync::IrqLockGuard guard(mm->lock);
    paddr_t pa = 0;
    if (!translate_ptrace_page_locked(mm, page_va, pa)) {
        return false;
    }
    const auto offset = static_cast<usize>(addr - page_va);
    if (offset + bytes > mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return false;
    }
    memcpy(arch::direct_ptr<u8>(pa) + offset, buffer, bytes);
    return true;
}

bool map_anonymous_locked(MmStruct* mm, vaddr_t page_va, const VmArea* vma, bool has_base_table,
                          proc::Cgroup** refused) {
    // A pre-existing level-zero table prevents installing a megapage,
    // including after the policy has just been re-enabled. The mapping
    // hint remains intact for subsequent, untouched aligned ranges.
    const auto advised = (vma->flags & MINIOS_MM_VMA_HUGEPAGE_MASK) != 0;
    const auto try_huge = advised && mm->thp_enabled_locked();
    if (try_huge && !has_base_table) {
        if (try_huge_page_locked(mm, *vma, page_va)) {
            return true;
        }
    }
    ResidentCharge charge(*mm, refused);
    if (!charge) {
        return false;
    }
    const auto pa = vmscan::alloc_fault_pages(0, /*zeroed=*/true);
    if (pa == 0) {
        return false;
    }
    const auto mapped = map_fresh_page_locked(*mm, page_va, pa, detail::vma_to_pte_flags(vma->flags));
    if (!mapped) {
        buddy::free_page(pa);
        return false;
    }
    arch::sfence_vma_addr(page_va);
    ++mm->demand_faults;
    charge.commit();
    account_fault(*mm, proc::container::PageFaultKind::MINIOS_PROC_MEMORY_FAULT_MINOR);
    return true;
}
}  // namespace

bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause, u32* fault_signal, proc::Cgroup** refused) {
    if (refused) {
        *refused = nullptr;
    }
    if (fault_signal) {
        *fault_signal = MINIOS_MM_PAGE_FAULT_SIGSEGV;
    }
    if (!mm) {
        return false;
    }
    if (fault_va < MINIOS_MM_USER_SPACE_START || fault_va >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    const auto required = required_permission(scause);
    const auto write = required == MINIOS_MM_VMA_WRITE_MASK;
    const auto page_va = fault_va & ~(MINIOS_MM_PAGE_SIZE_BYTES - 1);
    FileMapping mapping{};
    {
        sync::IrqLockGuard guard(mm->lock);
        const auto* vma = mm_find_or_grow_vma_locked(mm, page_va);
        if (!vma || !(vma->flags & required)) {
            return false;
        }
        const auto hugetlb = (vma->flags & MINIOS_MM_VMA_HUGETLB_MASK) != 0;
        if (hugetlb && fault_signal) {
            *fault_signal = MINIOS_MM_PAGE_FAULT_SIGBUS;
        }
        i32 level = 0;
        auto* const pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);
        if (pte && level == 0) {
            if (sv39::is_swap_pte(*pte)) {
                return swap_in_locked(mm, page_va, vma, pte, refused);
            }
        }

        if (pte && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
            // 另一线程可能在陷入到获得地址空间锁之间已装好翻译。
            const auto permission = detail::vma_to_pte_flags(required) & ~sv39::MINIOS_MM_PTE_USER_MASK;
            if ((*pte & permission) && (*pte & sv39::MINIOS_MM_PTE_USER_MASK)) {
                arch::sfence_vma_addr(page_va);
                return true;
            }
            if (!write) {
                return false;
            }
            if (!(*pte & sv39::MINIOS_MM_PTE_SHARED_FILE_MASK)) {
                const auto resolved = resolve_cow_locked(mm, page_va, pte, level);
                if (resolved) {
                    account_fault(*mm, proc::container::PageFaultKind::MINIOS_PROC_MEMORY_FAULT_MINOR);
                }
                return resolved;
            }
        }
        if (hugetlb) {
            const auto installed = detail::install_hugetlb_locked(*mm, *vma, page_va, write);
            if (installed) {
                account_fault(*mm, proc::container::PageFaultKind::MINIOS_PROC_MEMORY_FAULT_MINOR);
            }
            return installed;
        }
        if (!(vma->flags & MINIOS_MM_VMA_FILE_MASK) || !vma->vm_inode.get()) {
            return map_anonymous_locked(mm, page_va, vma, pte != nullptr, refused);
        }
        mapping = FileMapping::capture(*vma, page_va);
    }
    // 文件读取可阻塞，退出地址空间锁后再访问页缓存。
    bool bus_error = false;
    const auto resolved = resolve_file_fault(mm, page_va, mapping, write, bus_error, refused);
    if (resolved) {
        return true;
    }
    if (bus_error && fault_signal) {
        *fault_signal = MINIOS_MM_PAGE_FAULT_SIGBUS;
    }
    return false;
}

namespace {
// Read only anonymous user pages. A newly mapped zero page does not need
// to be allocated just to inspect the argument range. Keep the VMA check
// and the copy under the same lock, including after swap-in.
bool read_image_chunk_locked(MmStruct& space, vaddr_t address, char* out, usize bytes) {
    const auto page = address & ~(MINIOS_MM_PAGE_SIZE_BYTES - 1);
    const auto* const area = mm_find_vma(&space, page);
    if (!area || !(area->flags & MINIOS_MM_VMA_READ_MASK)) {
        return false;
    }
    if (area->flags & (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_HUGETLB_MASK)) {
        return false;
    }
    auto* const pte = sv39::lookup_pte_raw(space.page_table, page);
    if (!pte || !*pte) {
        memset(out, 0, bytes);
        return true;
    }
    if (sv39::is_swap_pte(*pte) && !swap_in_locked(&space, page, area, pte, nullptr)) {
        return false;
    }
    paddr_t pa = 0;
    if (!translate_ptrace_page_locked(&space, page, pa)) {
        return false;
    }
    memcpy(out, arch::direct_ptr<const u8>(pa) + (address - page), bytes);
    return true;
}
}  // namespace

usize read_image_text(MmStruct& space, ImageText kind, char* out, usize capacity) {
    sync::IrqLockGuard guard(space.lock);
    const auto& layout = space.layout;
    const auto environment = kind == ImageText::MINIOS_MM_IMAGE_ENVIRONMENT;
    auto address = environment ? layout.env_start : layout.arg_start;
    auto end = environment ? layout.env_end : layout.arg_end;
    if (!capacity || address >= end) {
        return 0;
    }
    // A rewritten final argument terminator indicates setproctitle. The
    // new title may extend into the directly adjacent environment only.
    char last = 0;
    const auto command = kind == ImageText::MINIOS_MM_IMAGE_COMMAND_LINE;
    const auto title = command && read_image_chunk_locked(space, end - 1, &last, 1) && last;
    if (title && end == layout.env_start) {
        end = layout.env_end;
    }
    usize copied = 0;
    while (copied < capacity && address < end) {
        const auto remaining = end - address < capacity - copied ? end - address : capacity - copied;
        const auto room = MINIOS_MM_PAGE_SIZE_BYTES - address % MINIOS_MM_PAGE_SIZE_BYTES;
        const auto bytes = remaining < room ? remaining : room;
        if (!read_image_chunk_locked(space, address, out + copied, bytes)) {
            break;
        }
        if (title) {
            for (usize i = 0; i < bytes; ++i) {
                if (!out[copied + i]) {
                    return copied + i + 1;
                }
            }
        }
        address += bytes;
        copied += bytes;
    }
    return copied;
}

bool ptrace_read_memory(MmStruct* mm, vaddr_t addr, void* dst, usize len) {
    if (len == 0) {
        return true;
    }
    if (!mm || !dst) {
        return false;
    }
    if (addr < MINIOS_MM_USER_SPACE_START || addr >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (len > MINIOS_MM_USER_SPACE_END - addr) {
        return false;
    }
    auto* out = static_cast<u8*>(dst);
    usize remaining = len;
    while (remaining) {
        const auto page_va = addr & ~(MINIOS_MM_PAGE_SIZE_BYTES - 1);
        if (!ensure_ptrace_page_present(mm, page_va)) {
            return false;
        }
        const auto chunk = remaining < MINIOS_MM_PAGE_SIZE_BYTES - (addr - page_va)
                               ? remaining
                               : MINIOS_MM_PAGE_SIZE_BYTES - (addr - page_va);
        if (!read_ptrace_page(mm, page_va, addr, out, chunk)) {
            return false;
        }
        addr += chunk;
        out += chunk;
        remaining -= chunk;
    }
    return true;
}

bool ptrace_write_memory(MmStruct* mm, vaddr_t addr, const void* src, usize len) {
    if (len == 0) {
        return true;
    }
    if (!mm || !src) {
        return false;
    }
    if (addr < MINIOS_MM_USER_SPACE_START || addr >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (len > MINIOS_MM_USER_SPACE_END - addr) {
        return false;
    }
    auto* in = static_cast<const u8*>(src);
    usize remaining = len;
    while (remaining) {
        const auto page_va = addr & ~(MINIOS_MM_PAGE_SIZE_BYTES - 1);
        bool vma_writable = false;
        {
            sync::IrqLockGuard guard(mm->lock);
            const auto* vma = mm_find_vma(mm, page_va);
            if (!vma || !(vma->flags & MINIOS_MM_VMA_READ_MASK)) {
                return false;
            }
            vma_writable = (vma->flags & MINIOS_MM_VMA_WRITE_MASK) != 0;
            const auto backed = vma->flags & (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_HUGETLB_MASK);
            const auto shared = backed && (vma->flags & MINIOS_MM_VMA_SHARED_MASK);
            if (shared && !vma_writable) {
                return false;
            }
        }
        if (vma_writable) {
            if (!do_page_fault(mm, page_va, arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE)) {
                return false;
            }
        } else {
            if (!ensure_ptrace_page_present(mm, page_va)) {
                return false;
            }
            sync::IrqLockGuard guard(mm->lock);
            i32 level = 0;
            auto* pte = sv39::lookup_pte_raw(mm->page_table, page_va, &level);
            if (!pte || !(*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
                return false;
            }
            const auto old_pa = sv39::pte_to_pa(*pte);
            const auto refs =
                buddy::pa_to_page(old_pa)->refcount.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            if ((*pte & sv39::MINIOS_MM_PTE_COW_MASK) || refs > 1) {
                if (!break_private_page_locked(mm, page_va, pte, level, false)) {
                    return false;
                }
            }
        }
        const auto chunk = remaining < MINIOS_MM_PAGE_SIZE_BYTES - (addr - page_va)
                               ? remaining
                               : MINIOS_MM_PAGE_SIZE_BYTES - (addr - page_va);
        if (!write_ptrace_page(mm, page_va, addr, in, chunk)) {
            return false;
        }
        addr += chunk;
        in += chunk;
        remaining -= chunk;
    }
    return true;
}
}  // namespace mm
