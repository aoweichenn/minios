#include <abi/limits.hpp>
#include <fs/detail/proc_maps.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <sync/spinlock.hpp>

namespace fs::detail {
namespace {
constexpr usize MINIOS_FS_MAPS_INITIAL_BYTES = 4096;
constexpr usize MINIOS_FS_MAPS_LIMIT_BYTES = 1ULL << 20;
constexpr usize MINIOS_FS_MAPS_RETRY_LIMIT = 3;
constexpr usize MINIOS_FS_MAPS_HEADER_BYTES = 128;
constexpr char MINIOS_FS_MAPS_LINE_END = '\n';
constexpr char MINIOS_FS_MAPS_NAME_SEPARATOR[] = " ";
constexpr char MINIOS_FS_MAPS_ESCAPE_NEWLINE[] = "\\012";
constexpr char MINIOS_FS_MAPS_DELETED_SUFFIX[] = " (deleted)";
constexpr u64 MINIOS_FS_MAPS_KIB_BYTES = 1024;
constexpr u64 MINIOS_FS_MAPS_PSS_SCALE = 1ULL << 12;
constexpr usize MINIOS_FS_MAPS_METRIC_BYTES = 72;
constexpr char MINIOS_FS_MAPS_METRIC_FORMAT[] = "%-17s %7lu kB\n";

// Count the missing suffix after an overflow. The next attempt can
// allocate the measured size without retaining a pointer into any VMA.
class Output {
public:
    Output(char* text, usize capacity) : text_(text), capacity_(capacity) {}
    void append(const char* text, usize bytes) {
        if (this->size_ > MINIOS_FS_MAPS_LIMIT_BYTES) {
            return;
        }
        if (this->size_ + bytes <= this->capacity_) {
            memcpy(this->text_ + this->size_, text, bytes);
        }
        this->size_ += bytes;
    }
    void append(const char* text) { this->append(text, strlen(text)); }
    void metric(const char* label, u64 bytes) {
        char row[MINIOS_FS_MAPS_METRIC_BYTES]{};
        const auto length =
            lib::ksnprintf(row, sizeof(row), MINIOS_FS_MAPS_METRIC_FORMAT, label, bytes / MINIOS_FS_MAPS_KIB_BYTES);
        this->append(row, length);
    }
    void path(const char* name) {
        this->append(MINIOS_FS_MAPS_NAME_SEPARATOR);
        const auto* part = name;
        for (const auto* p = name; *p; ++p) {
            if (*p == MINIOS_FS_MAPS_LINE_END) {
                this->append(part, static_cast<usize>(p - part));
                this->append(MINIOS_FS_MAPS_ESCAPE_NEWLINE);
                part = p + 1;
            }
        }
        this->append(part);
    }
    [[nodiscard]] usize size() const { return this->size_; }

private:
    char* text_;
    usize capacity_;
    usize size_ = 0;
};

struct ImagePath {
    char text[abi::MINIOS_ABI_FILE_PATH_BYTES]{};
};

struct MemoryUsage {
    u64 rss = 0;
    u64 shared_clean = 0;
    u64 shared_dirty = 0;
    u64 private_clean = 0;
    u64 private_dirty = 0;
    u64 referenced = 0;
    u64 anonymous = 0;
    u64 anonymous_thp = 0;
    u64 shared_hugetlb = 0;
    u64 private_hugetlb = 0;
    u64 swap = 0;
    // Each share retains twelve fractional bits until the complete
    // region or rollup has been collected. Do not sum rounded KiB rows.
    u64 pss_anon = 0;
    u64 pss_file = 0;
    u64 pss_shmem = 0;
    u64 pss_dirty = 0;
    u64 swap_pss = 0;
};

void account_resident(MemoryUsage& usage, const mm::VmArea& area, vaddr_t va, u64 entry, u64 bytes) {
    const auto frame = mm::sv39::pte_to_pa(entry);
    const auto* const page = mm::buddy::pa_to_page(frame);
    if (!page) {
        return;
    }
    const auto refs = page->refcount.load();
    if (page->is_hugetlb()) {
        const auto backing = static_cast<u32>(area.shared_huge.owns_block(frame));
        auto& huge = refs > backing + 1 ? usage.shared_hugetlb : usage.private_hugetlb;
        huge += bytes;
        return;
    }
    const auto cached = (page->flags & mm::MINIOS_MM_PAGE_CACHE_MASK) != 0;
    const auto owners = cached && refs > 1 ? refs - 1 : refs;
    const auto share = (bytes * MINIOS_FS_MAPS_PSS_SCALE) / (owners ? owners : 1);
    auto dirty = (entry & mm::sv39::MINIOS_MM_PTE_DIRTY_MASK) != 0;
    if (cached) {
        // All new MiniOS leaves start with D set. For a cached file,
        // the backend dirty/writeback state is authoritative instead.
        const auto index = area.vm_pgoff + ((va - area.start) >> mm::MINIOS_MM_PAGE_OFFSET_BITS);
        auto* const inode = area.vm_inode.get();
        dirty = inode && page_cache::mapped_page_dirty(*inode, index, frame);
        auto& total = area.flags & mm::MINIOS_MM_VMA_SHMEM_MASK ? usage.pss_shmem : usage.pss_file;
        total += share;
    } else {
        usage.anonymous += bytes;
        usage.pss_anon += share;
        if (bytes == mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES) {
            usage.anonymous_thp += bytes;
        }
    }
    usage.rss += bytes;
    if (entry & mm::sv39::MINIOS_MM_PTE_ACCESSED_MASK) {
        usage.referenced += bytes;
    }
    if (dirty) {
        usage.pss_dirty += share;
        auto& total = owners > 1 ? usage.shared_dirty : usage.private_dirty;
        total += bytes;
    } else {
        auto& total = owners > 1 ? usage.shared_clean : usage.private_clean;
        total += bytes;
    }
}

void collect_usage(MemoryUsage& usage, const mm::MmStruct& space, const mm::VmArea& area) {
    auto va = area.start;
    while ((va = mm::sv39::next_populated(space.page_table, va, area.end)) < area.end) {
        i32 level = 0;
        const auto entry = *mm::sv39::lookup_pte_raw(space.page_table, va, &level);
        const auto bytes = level == 1 ? mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES : mm::MINIOS_MM_PAGE_SIZE_BYTES;
        if (mm::sv39::is_swap_pte(entry)) {
            const auto refs = mm::vmscan::swap_references(mm::sv39::swap_pte_slot(entry));
            usage.swap += bytes;
            usage.swap_pss += (bytes * MINIOS_FS_MAPS_PSS_SCALE) / (refs ? refs : 1);
        } else if (entry & mm::sv39::MINIOS_MM_PTE_USER_MASK) {
            account_resident(usage, area, va, entry, bytes);
        }
        va += bytes;
    }
}

void emit_usage(Output& output, const MemoryUsage& usage, bool rollup) {
    constexpr char MINIOS_FS_MAPS_RSS_LABEL[] = "Rss:";
    constexpr char MINIOS_FS_MAPS_PSS_LABEL[] = "Pss:";
    constexpr char MINIOS_FS_MAPS_DIRTY_PSS_LABEL[] = "Pss_Dirty:";
    constexpr char MINIOS_FS_MAPS_ANON_PSS_LABEL[] = "Pss_Anon:";
    constexpr char MINIOS_FS_MAPS_FILE_PSS_LABEL[] = "Pss_File:";
    constexpr char MINIOS_FS_MAPS_SHMEM_PSS_LABEL[] = "Pss_Shmem:";
    constexpr char MINIOS_FS_MAPS_SHARED_CLEAN_LABEL[] = "Shared_Clean:";
    constexpr char MINIOS_FS_MAPS_SHARED_DIRTY_LABEL[] = "Shared_Dirty:";
    constexpr char MINIOS_FS_MAPS_PRIVATE_CLEAN_LABEL[] = "Private_Clean:";
    constexpr char MINIOS_FS_MAPS_PRIVATE_DIRTY_LABEL[] = "Private_Dirty:";
    constexpr char MINIOS_FS_MAPS_REFERENCED_LABEL[] = "Referenced:";
    constexpr char MINIOS_FS_MAPS_ANONYMOUS_LABEL[] = "Anonymous:";
    constexpr char MINIOS_FS_MAPS_KSM_LABEL[] = "KSM:";
    constexpr char MINIOS_FS_MAPS_LAZY_FREE_LABEL[] = "LazyFree:";
    constexpr char MINIOS_FS_MAPS_ANON_THP_LABEL[] = "AnonHugePages:";
    constexpr char MINIOS_FS_MAPS_SHMEM_PMD_LABEL[] = "ShmemPmdMapped:";
    constexpr char MINIOS_FS_MAPS_FILE_PMD_LABEL[] = "FilePmdMapped:";
    constexpr char MINIOS_FS_MAPS_SHARED_HUGE_LABEL[] = "Shared_Hugetlb:";
    constexpr char MINIOS_FS_MAPS_PRIVATE_HUGE_LABEL[] = "Private_Hugetlb:";
    constexpr char MINIOS_FS_MAPS_SWAP_LABEL[] = "Swap:";
    constexpr char MINIOS_FS_MAPS_SWAP_PSS_LABEL[] = "SwapPss:";
    constexpr char MINIOS_FS_MAPS_LOCKED_LABEL[] = "Locked:";
    const auto pss = usage.pss_anon + usage.pss_file + usage.pss_shmem;
    output.metric(MINIOS_FS_MAPS_RSS_LABEL, usage.rss);
    output.metric(MINIOS_FS_MAPS_PSS_LABEL, pss / MINIOS_FS_MAPS_PSS_SCALE);
    output.metric(MINIOS_FS_MAPS_DIRTY_PSS_LABEL, usage.pss_dirty / MINIOS_FS_MAPS_PSS_SCALE);
    if (rollup) {
        output.metric(MINIOS_FS_MAPS_ANON_PSS_LABEL, usage.pss_anon / MINIOS_FS_MAPS_PSS_SCALE);
        output.metric(MINIOS_FS_MAPS_FILE_PSS_LABEL, usage.pss_file / MINIOS_FS_MAPS_PSS_SCALE);
        output.metric(MINIOS_FS_MAPS_SHMEM_PSS_LABEL, usage.pss_shmem / MINIOS_FS_MAPS_PSS_SCALE);
    }
    output.metric(MINIOS_FS_MAPS_SHARED_CLEAN_LABEL, usage.shared_clean);
    output.metric(MINIOS_FS_MAPS_SHARED_DIRTY_LABEL, usage.shared_dirty);
    output.metric(MINIOS_FS_MAPS_PRIVATE_CLEAN_LABEL, usage.private_clean);
    output.metric(MINIOS_FS_MAPS_PRIVATE_DIRTY_LABEL, usage.private_dirty);
    output.metric(MINIOS_FS_MAPS_REFERENCED_LABEL, usage.referenced);
    output.metric(MINIOS_FS_MAPS_ANONYMOUS_LABEL, usage.anonymous);
    output.metric(MINIOS_FS_MAPS_KSM_LABEL, 0);
    output.metric(MINIOS_FS_MAPS_LAZY_FREE_LABEL, 0);
    output.metric(MINIOS_FS_MAPS_ANON_THP_LABEL, usage.anonymous_thp);
    output.metric(MINIOS_FS_MAPS_SHMEM_PMD_LABEL, 0);
    output.metric(MINIOS_FS_MAPS_FILE_PMD_LABEL, 0);
    output.metric(MINIOS_FS_MAPS_SHARED_HUGE_LABEL, usage.shared_hugetlb);
    output.metric(MINIOS_FS_MAPS_PRIVATE_HUGE_LABEL, usage.private_hugetlb);
    output.metric(MINIOS_FS_MAPS_SWAP_LABEL, usage.swap);
    output.metric(MINIOS_FS_MAPS_SWAP_PSS_LABEL, usage.swap_pss / MINIOS_FS_MAPS_PSS_SCALE);
    output.metric(MINIOS_FS_MAPS_LOCKED_LABEL, 0);
}

void emit_details(Output& output, const mm::MmStruct& space, const mm::VmArea& area) {
    constexpr char MINIOS_FS_MAPS_SIZE_LABEL[] = "Size:";
    constexpr char MINIOS_FS_MAPS_KERNEL_PAGE_LABEL[] = "KernelPageSize:";
    constexpr char MINIOS_FS_MAPS_MMU_PAGE_LABEL[] = "MMUPageSize:";
    constexpr char MINIOS_FS_MAPS_THP_ENABLED[] = "THPeligible:    1\n";
    constexpr char MINIOS_FS_MAPS_THP_DISABLED[] = "THPeligible:    0\n";
    constexpr char MINIOS_FS_MAPS_FLAGS_LABEL[] = "VmFlags:";
    struct Flag {
        u32 mask;
        const char* label;
    };
    constexpr Flag MINIOS_FS_MAPS_VM_FLAGS[] = {
        {mm::MINIOS_MM_VMA_READ_MASK, " rd"},      {mm::MINIOS_MM_VMA_WRITE_MASK, " wr"},
        {mm::MINIOS_MM_VMA_EXEC_MASK, " ex"},      {mm::MINIOS_MM_VMA_SHARED_MASK, " sh"},
        {mm::MINIOS_MM_VMA_GROWSDOWN_MASK, " gd"}, {mm::MINIOS_MM_VMA_HUGETLB_MASK, " ht"},
        {mm::MINIOS_MM_VMA_HUGEPAGE_MASK, " hg"},
    };
    const auto huge = (area.flags & mm::MINIOS_MM_VMA_HUGETLB_MASK) != 0;
    const auto page = huge ? mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES : mm::MINIOS_MM_PAGE_SIZE_BYTES;
    output.metric(MINIOS_FS_MAPS_SIZE_LABEL, area.end - area.start);
    output.metric(MINIOS_FS_MAPS_KERNEL_PAGE_LABEL, page);
    output.metric(MINIOS_FS_MAPS_MMU_PAGE_LABEL, page);
    MemoryUsage usage{};
    collect_usage(usage, space, area);
    emit_usage(output, usage, false);
    constexpr auto MINIOS_FS_MAPS_THP_BYTES = mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    constexpr auto MINIOS_FS_MAPS_THP_MASK = MINIOS_FS_MAPS_THP_BYTES - 1;
    const auto first = (area.start + MINIOS_FS_MAPS_THP_MASK) & ~MINIOS_FS_MAPS_THP_MASK;
    const auto fits = first + MINIOS_FS_MAPS_THP_BYTES <= area.end;
    const auto advised = (area.flags & mm::MINIOS_MM_VMA_HUGEPAGE_MASK) && !area.vm_inode.get();
    const auto eligible = advised && (fits && space.thp_enabled_locked());
    output.append(eligible ? MINIOS_FS_MAPS_THP_ENABLED : MINIOS_FS_MAPS_THP_DISABLED);
    output.append(MINIOS_FS_MAPS_FLAGS_LABEL);
    for (const auto& flag : MINIOS_FS_MAPS_VM_FLAGS) {
        if (area.flags & flag.mask) {
            output.append(flag.label);
        }
    }
    output.append(&MINIOS_FS_MAPS_LINE_END, 1);
}

void emit_rollup(Output& output, const mm::MmStruct& space) {
    constexpr char MINIOS_FS_MAPS_ROLLUP_FORMAT[] = "%08lx-%08lx ---p 00000000 00:00 0 [rollup]\n";
    MemoryUsage usage{};
    vaddr_t start = 0;
    vaddr_t end = 0;
    for (auto* node = space.vmas.next; node != &space.vmas; node = node->next) {
        const auto& area = *lib::container_of(node, &mm::VmArea::link);
        if (!start) {
            start = area.start;
        }
        end = area.end;
        collect_usage(usage, space, area);
    }
    char header[MINIOS_FS_MAPS_HEADER_BYTES]{};
    const auto bytes = lib::ksnprintf(header, sizeof(header), MINIOS_FS_MAPS_ROLLUP_FORMAT, start, end);
    output.append(header, bytes);
    emit_usage(output, usage, true);
}

void emit_name(Output& output, const mm::VmArea& area, const mm::ImageLayout& layout, const Inode* inode,
               const char* path) {
    constexpr char MINIOS_FS_MAPS_STACK_NAME[] = " [stack]";
    constexpr char MINIOS_FS_MAPS_HEAP_NAME[] = " [heap]";
    constexpr char MINIOS_FS_MAPS_ANON_PREFIX[] = " [anon:";
    constexpr char MINIOS_FS_MAPS_ANON_SUFFIX[] = "]";
    if (inode) {
        if (path && *path) {
            output.path(path);
            if (!inode->nlink) {
                output.append(MINIOS_FS_MAPS_DELETED_SUFFIX);
            }
        }
    } else if (area.flags & mm::MINIOS_MM_VMA_STACK_MASK) {
        output.append(MINIOS_FS_MAPS_STACK_NAME);
    } else if (area.anon_name_set) {
        output.append(MINIOS_FS_MAPS_ANON_PREFIX);
        output.append(area.anon_name);
        output.append(MINIOS_FS_MAPS_ANON_SUFFIX);
    } else if (layout.brk > layout.start_brk) {
        if (area.start < layout.brk && area.end > layout.start_brk) {
            output.append(MINIOS_FS_MAPS_HEAP_NAME);
        }
    }
}

void emit_area(Output& output, const mm::VmArea& area, const mm::MmStruct& space, const ImagePath* image) {
    constexpr char MINIOS_FS_MAPS_HEADER_FORMAT[] = "%08lx-%08lx %c%c%c%c %08lx 00:%02x %lu";
    constexpr char MINIOS_FS_MAPS_READ_FLAG = 'r';
    constexpr char MINIOS_FS_MAPS_WRITE_FLAG = 'w';
    constexpr char MINIOS_FS_MAPS_EXECUTE_FLAG = 'x';
    constexpr char MINIOS_FS_MAPS_SHARED_FLAG = 's';
    constexpr char MINIOS_FS_MAPS_PRIVATE_FLAG = 'p';
    constexpr char MINIOS_FS_MAPS_MISSING_FLAG = '-';
    const auto flags = area.flags;
    const auto read = flags & mm::MINIOS_MM_VMA_READ_MASK ? MINIOS_FS_MAPS_READ_FLAG : MINIOS_FS_MAPS_MISSING_FLAG;
    const auto write = flags & mm::MINIOS_MM_VMA_WRITE_MASK ? MINIOS_FS_MAPS_WRITE_FLAG : MINIOS_FS_MAPS_MISSING_FLAG;
    const auto exec = flags & mm::MINIOS_MM_VMA_EXEC_MASK ? MINIOS_FS_MAPS_EXECUTE_FLAG : MINIOS_FS_MAPS_MISSING_FLAG;
    const auto share = flags & mm::MINIOS_MM_VMA_SHARED_MASK ? MINIOS_FS_MAPS_SHARED_FLAG : MINIOS_FS_MAPS_PRIVATE_FLAG;
    const auto primary = image && (flags & mm::MINIOS_MM_VMA_IMAGE_MASK);
    const auto* const inode = primary ? space.executable->inode : area.vm_inode.get();
    const auto minor = inode && inode->sb ? inode->sb->device_minor : 0U;
    const auto ino = inode ? inode->ino : 0;
    const auto offset = area.vm_pgoff * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    char header[MINIOS_FS_MAPS_HEADER_BYTES]{};
    const auto bytes = lib::ksnprintf(header, sizeof(header), MINIOS_FS_MAPS_HEADER_FORMAT, area.start, area.end, read,
                                      write, exec, share, offset, minor, ino);
    output.append(header, bytes);
    emit_name(output, area, space.layout, inode, primary ? image->text : area.vm_inode.path());
    output.append(&MINIOS_FS_MAPS_LINE_END, 1);
}
}  // namespace

i64 MapSnapshot::refresh(mm::MmStruct& space, MapReport report) {
    using enum FileError;
    const auto rollup = report == MapReport::MINIOS_FS_MAPS_ROLLUP;
    this->size_ = 0;
    lib::ScopedOwner<File, file_put> file(nullptr);
    if (!rollup) {
        sync::IrqLockGuard guard(space.lock);
        file_get(space.executable.get());
        file.reset(space.executable.get());
    }
    lib::ScopedOwner<ImagePath> image(nullptr);
    if (file) {
        image.reset(new ImagePath{});
        if (!image) {
            return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
        }
        if (!get_dentry_path(file->dentry.get(), image->text, sizeof(image->text), file->mount.id)) {
            image->text[0] = 0;
        }
    }
    auto needed = MINIOS_FS_MAPS_INITIAL_BYTES;
    for (usize attempt = 0; attempt < MINIOS_FS_MAPS_RETRY_LIMIT; ++attempt) {
        if (needed > this->capacity_) {
            this->text_.reset(new char[needed]);
            this->capacity_ = this->text_ ? needed : 0;
            if (!this->text_) {
                return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
            }
        }
        Output output(this->text_.get(), this->capacity_);
        if (rollup) {
            sync::IrqLockGuard guard(space.lock);
            emit_rollup(output, space);
            if (output.size() > this->capacity_) {
                return static_cast<i64>(MINIOS_FS_ERROR_OVERFLOW_CODE);
            }
            this->size_ = output.size();
            return 0;
        }
        {
            sync::IrqLockGuard guard(space.lock);
            if (file.get() != space.executable.get()) {
                return static_cast<i64>(MINIOS_FS_ERROR_AGAIN_CODE);
            }
            for (auto* node = space.vmas.next; node != &space.vmas; node = node->next) {
                const auto& area = *lib::container_of(node, &mm::VmArea::link);
                emit_area(output, area, space, image.get());
                if (report == MapReport::MINIOS_FS_MAPS_DETAILS) {
                    emit_details(output, space, area);
                }
                if (output.size() > MINIOS_FS_MAPS_LIMIT_BYTES) {
                    return static_cast<i64>(MINIOS_FS_ERROR_OVERFLOW_CODE);
                }
            }
        }
        needed = output.size();
        if (needed <= this->capacity_) {
            this->size_ = needed;
            return 0;
        }
    }
    return static_cast<i64>(MINIOS_FS_ERROR_AGAIN_CODE);
}
}  // namespace fs::detail
