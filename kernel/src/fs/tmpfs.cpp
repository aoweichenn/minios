#include <arch/address.hpp>
#include <fs/detail/hugetlbfs.hpp>
#include <fs/detail/whiteout.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace fs {
using enum abi::PublishResult;

namespace {

// 两级稀疏页索引。每级恰好一页，数据页和索引页都在首次写回时分配。
constexpr usize MINIOS_FS_TMPFS_TABLE_ENTRIES = mm::MINIOS_MM_PAGE_SIZE_BYTES / sizeof(paddr_t);
constexpr usize MINIOS_FS_TMPFS_PAGE_LIMIT = MINIOS_FS_TMPFS_TABLE_ENTRIES * MINIOS_FS_TMPFS_TABLE_ENTRIES;
constexpr usize MINIOS_FS_TMPFS_HUGE_ORDER = 9;
constexpr usize MINIOS_FS_TMPFS_HUGE_BLOCK_PAGES = 1ULL << MINIOS_FS_TMPFS_HUGE_ORDER;
struct PageTable {
    paddr_t pages[MINIOS_FS_TMPFS_TABLE_ENTRIES]{};
    paddr_t huge_base = 0;
};
struct PageIndex {
    PageTable* tables[MINIOS_FS_TMPFS_TABLE_ENTRIES]{};
};
static_assert(sizeof(PageIndex) == mm::MINIOS_MM_PAGE_SIZE_BYTES);

struct TmpDirEntry {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
    Inode* inode;
    lib::ListHead link;
};

struct TmpWhiteout {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
    lib::ListHead link;
};

struct TmpReservation {
    u64 page_index = 0;
    TmpReservation* next = nullptr;
};

struct TmpInodeData {
    sync::IrqSpinLock lock;
    // For directories:
    lib::ListHead entries;
    lib::ListHead whiteouts;  // 不占用可见目录项或文件名长度，与上层目录一起回收。
    // For regular files:
    PageIndex* index = nullptr;
    mm::detail::SharedHugeRef huge_file{};
    TmpReservation* reservations = nullptr;
    u32 allocated_pages = 0;
    u32 reserved_pages = 0;
    // For symlinks:
    char* target = nullptr;

    TmpInodeData() { this->entries.init(); }
};

struct TmpfsSuperData {
    char options[MINIOS_FS_MOUNT_OPTIONS_BYTES]{};
    lib::ScopedOwner<mm::HugeSubpool, mm::buddy::put_hugetlb_subpool> subpool{nullptr};
    lib::Atomic<u32> inodes_used{0};
    lib::Atomic<u64> pages_used{0};
    u32 max_inodes = 0;
    u64 max_pages = 0;
    bool noswap = false;
    TmpfsHugePolicy huge_policy = TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_NEVER;
    TmpfsMpolPolicy mpol_policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_DEFAULT;
};

constexpr u32 MINIOS_FS_TMPFS_SUPER_MAGIC = 0x01021994;
constexpr u32 MINIOS_FS_RAMFS_SUPER_MAGIC = 0x858458f6;
constexpr u32 MINIOS_FS_HUGETLBFS_SUPER_MAGIC = 0x958458f6;

// Store the effective values once. The parser accepts several spellings
// for page limits; this representation always uses whole blocks.
bool describe_options(Superblock& sb, TmpfsSuperData& data, const TmpfsMountConfig& config) {
    constexpr char MINIOS_FS_TMPFS_MODE_FORMAT[] = "mode=%o";
    constexpr char MINIOS_FS_TMPFS_UID_FORMAT[] = ",uid=%u";
    constexpr char MINIOS_FS_TMPFS_GID_FORMAT[] = ",gid=%u";
    constexpr char MINIOS_FS_TMPFS_PAGES_FORMAT[] = ",nr_blocks=%lu";
    constexpr char MINIOS_FS_TMPFS_INODES_FORMAT[] = ",nr_inodes=%u";
    constexpr char MINIOS_FS_HUGETLB_MAX_SIZE_FORMAT[] = ",size=%lu";
    constexpr char MINIOS_FS_HUGETLB_MIN_SIZE_FORMAT[] = ",min_size=%lu";
    constexpr char MINIOS_FS_TMPFS_POLICIES_FORMAT[] = "%s%s%s%s";
    constexpr char MINIOS_FS_TMPFS_NO_OPTION[] = "";
    constexpr char MINIOS_FS_TMPFS_NO_SWAP_OPTION[] = ",noswap";
    constexpr char MINIOS_FS_TMPFS_HUGETLB_OPTION[] = ",pagesize=2M";
    constexpr const char* MINIOS_FS_TMPFS_HUGE_OPTIONS[] = {"", ",huge=always", ",huge=within_size", ",huge=advise"};
    constexpr const char* MINIOS_FS_TMPFS_MPOL_OPTIONS[] = {"", ",mpol=local", ",mpol=prefer:0", ",mpol=bind:0",
                                                            ",mpol=interleave:0"};
    auto& options = data.options;
    auto used = lib::ksnprintf(options, sizeof(options), MINIOS_FS_TMPFS_MODE_FORMAT, config.mode);
    if (config.has_uid) {
        used += lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_TMPFS_UID_FORMAT, config.uid);
    }
    if (config.has_gid) {
        used += lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_TMPFS_GID_FORMAT, config.gid);
    }
    if (config.max_pages) {
        used += lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_TMPFS_PAGES_FORMAT, config.max_pages);
    }
    if (config.max_inodes) {
        used +=
            lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_TMPFS_INODES_FORMAT, config.max_inodes);
    }
    if (config.max_huge_pages != UINT64_MAX) {
        const auto bytes = config.max_huge_pages * mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
        used += lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_HUGETLB_MAX_SIZE_FORMAT, bytes);
    }
    if (config.min_huge_pages != UINT64_MAX) {
        const auto bytes = config.min_huge_pages * mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
        used += lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_HUGETLB_MIN_SIZE_FORMAT, bytes);
    }
    const auto huge = static_cast<usize>(config.huge_policy);
    const auto mpol = static_cast<usize>(config.mpol_policy);
    if (huge >= sizeof(MINIOS_FS_TMPFS_HUGE_OPTIONS) / sizeof(MINIOS_FS_TMPFS_HUGE_OPTIONS[0]) ||
        mpol >= sizeof(MINIOS_FS_TMPFS_MPOL_OPTIONS) / sizeof(MINIOS_FS_TMPFS_MPOL_OPTIONS[0])) {
        return false;
    }
    const auto hugetlb = sb.magic == MINIOS_FS_HUGETLBFS_SUPER_MAGIC;
    used += lib::ksnprintf(options + used, sizeof(options) - used, MINIOS_FS_TMPFS_POLICIES_FORMAT,
                           config.noswap ? MINIOS_FS_TMPFS_NO_SWAP_OPTION : MINIOS_FS_TMPFS_NO_OPTION,
                           hugetlb ? MINIOS_FS_TMPFS_HUGETLB_OPTION : MINIOS_FS_TMPFS_NO_OPTION,
                           MINIOS_FS_TMPFS_HUGE_OPTIONS[huge], MINIOS_FS_TMPFS_MPOL_OPTIONS[mpol]);
    if (used >= sizeof(options) - 1) {
        return false;
    }
    sb.mount_options = options;
    return true;
}

bool tmpfs_usage(const Superblock& sb, FilesystemUsage& usage) {
    const auto& data = *static_cast<const TmpfsSuperData*>(sb.fs_priv);
    if (sb.magic == MINIOS_FS_HUGETLBFS_SUPER_MAGIC) {
        usage.block_bytes = mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    }
    // A concurrent over-quota charge can be visible until it rolls back.
    // Clamp at zero instead of reporting a wrapped free count.
    const auto pages = data.subpool ? mm::buddy::hugetlb_subpool_used(*data.subpool) : data.pages_used.load();
    const auto files = data.inodes_used.load();
    usage.blocks = data.max_pages;
    usage.free_blocks = pages < data.max_pages ? data.max_pages - pages : 0;
    usage.files = data.max_inodes;
    usage.free_files = files < data.max_inodes ? data.max_inodes - files : 0;
    return true;
}

lib::Atomic<u64> g_tmpfs_huge_active_blocks{0};
lib::Atomic<u64> g_tmpfs_huge_total_allocations{0};
lib::Atomic<u64> g_tmpfs_huge_fallback_allocations{0};

void record_tmpfs_huge_allocated() {
    (void)g_tmpfs_huge_active_blocks.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    (void)g_tmpfs_huge_total_allocations.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void record_tmpfs_huge_freed() {
    (void)g_tmpfs_huge_active_blocks.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void record_tmpfs_huge_fallback() {
    (void)g_tmpfs_huge_fallback_allocations.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool tmpfs_huge_policy_allows(const Inode* ino, u64 page_idx) {
    if (!ino) {
        return false;
    }
    if (!ino->sb || !ino->sb->fs_priv) {
        return false;
    }
    const auto* const data = static_cast<const TmpfsSuperData*>(ino->sb->fs_priv);
    if (data->huge_policy == TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_ALWAYS) {
        return true;
    }
    if (data->huge_policy == TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_ADVISE) {
        return ino->hugepage_advised.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    }
    if (data->huge_policy != TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_WITHIN_SIZE) {
        return false;
    }
    const auto table_index = page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES;
    const auto block_end_pages = (table_index + 1) * MINIOS_FS_TMPFS_HUGE_BLOCK_PAGES;
    const auto block_end_bytes = block_end_pages * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    return ino->size >= block_end_bytes;
}

bool tmp_page_covered_locked(const TmpInodeData* data, u64 page_idx) {
    if (!data->index || page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return false;
    }
    const auto* const table = data->index->tables[page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES];
    if (!table) {
        return false;
    }
    if (table->huge_base != 0) {
        return true;
    }
    return table->pages[page_idx % MINIOS_FS_TMPFS_TABLE_ENTRIES] != 0;
}

bool tmpfs_page_limit_enabled(const Superblock* sb) {
    if (!sb || !sb->fs_priv) {
        return false;
    }
    return static_cast<const TmpfsSuperData*>(sb->fs_priv)->max_pages != 0;
}

bool tmpfs_charge_pages(Superblock* sb, u64 count) {
    if (!tmpfs_page_limit_enabled(sb) || count == 0) {
        return true;
    }
    auto* const data = static_cast<TmpfsSuperData*>(sb->fs_priv);
    const auto previous = data->pages_used.fetch_add(count, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (previous > data->max_pages || count > data->max_pages - previous) {
        (void)data->pages_used.fetch_sub(count, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return false;
    }
    return true;
}

void tmpfs_uncharge_pages(Superblock* sb, u64 count) {
    if (!tmpfs_page_limit_enabled(sb) || count == 0) {
        return;
    }
    auto* const data = static_cast<TmpfsSuperData*>(sb->fs_priv);
    (void)data->pages_used.fetch_sub(count, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void destroy_tmpfs_super_data(Superblock* sb) {
    if (!sb) {
        return;
    }
    delete static_cast<TmpfsSuperData*>(sb->fs_priv);
    sb->fs_priv = nullptr;
}

bool tmpfs_charge_inode(Superblock* sb) {
    if (!sb || !sb->fs_priv) {
        return true;
    }
    auto* const data = static_cast<TmpfsSuperData*>(sb->fs_priv);
    const auto previous = data->inodes_used.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    if (data->max_inodes != 0 && previous >= data->max_inodes) {
        data->inodes_used.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return false;
    }
    return true;
}

void tmpfs_uncharge_inode(Superblock* sb) {
    if (!sb || !sb->fs_priv) {
        return;
    }
    auto* const data = static_cast<TmpfsSuperData*>(sb->fs_priv);
    (void)data->inodes_used.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool tmpfs_inode_limit_reached(const Superblock* sb) {
    if (!sb || !sb->fs_priv) {
        return false;
    }
    const auto* const data = static_cast<const TmpfsSuperData*>(sb->fs_priv);
    if (data->max_inodes == 0) {
        return false;
    }
    return data->inodes_used.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) >= data->max_inodes;
}

bool tmp_page_exists_locked(const TmpInodeData* data, u64 page_idx) {
    if (!data->index || page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return false;
    }
    const auto* const table = data->index->tables[page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES];
    return table != nullptr && table->pages[page_idx % MINIOS_FS_TMPFS_TABLE_ENTRIES] != 0;
}

TmpReservation** find_reservation_slot(TmpInodeData* data, u64 page_idx) {
    auto** slot = &data->reservations;
    while (*slot) {
        if ((*slot)->page_index == page_idx) {
            return slot;
        }
        slot = &(*slot)->next;
    }
    return nullptr;
}

void drop_reservation_locked(TmpInodeData* data, TmpReservation** slot) {
    auto* const node = *slot;
    *slot = node->next;
    delete node;
    if (data->reserved_pages > 0) {
        --data->reserved_pages;
    }
}

u32 drop_reservations_beyond_locked(TmpInodeData* data, u64 keep_pages) {
    u32 dropped = 0;
    auto** slot = &data->reservations;
    while (*slot) {
        if ((*slot)->page_index >= keep_pages) {
            drop_reservation_locked(data, slot);
            ++dropped;
        } else {
            slot = &(*slot)->next;
        }
    }
    return dropped;
}

u32 drop_table_reservations_locked(TmpInodeData* data, u64 table_index) {
    u32 dropped = 0;
    auto** slot = &data->reservations;
    while (*slot) {
        if ((*slot)->page_index / MINIOS_FS_TMPFS_TABLE_ENTRIES == table_index) {
            drop_reservation_locked(data, slot);
            ++dropped;
        } else {
            slot = &(*slot)->next;
        }
    }
    return dropped;
}

u32 count_table_reservations_locked(const TmpInodeData* data, u64 table_index) {
    u32 count = 0;
    for (const auto* node = data->reservations; node; node = node->next) {
        if (node->page_index / MINIOS_FS_TMPFS_TABLE_ENTRIES == table_index) {
            ++count;
        }
    }
    return count;
}

FileError tmp_reserve_page(Inode* ino, u64 page_idx) {
    using enum FileError;
    if (!ino || page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (!tmpfs_page_limit_enabled(ino->sb)) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    auto* const data = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(data->lock);
    if (tmp_page_covered_locked(data, page_idx) || find_reservation_slot(data, page_idx)) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    auto* const node = new TmpReservation();
    if (!node) {
        return MINIOS_FS_ERROR_MEMORY_CODE;
    }
    if (!tmpfs_charge_pages(ino->sb, 1)) {
        delete node;
        return MINIOS_FS_ERROR_FULL_CODE;
    }
    node->page_index = page_idx;
    node->next = data->reservations;
    data->reservations = node;
    ++data->reserved_pages;
    return MINIOS_FS_ERROR_NONE_CODE;
}

void tmp_cancel_reserved_page(Inode* ino, u64 page_idx) {
    if (!ino || !tmpfs_page_limit_enabled(ino->sb)) {
        return;
    }
    auto* const data = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(data->lock);
    auto** const slot = find_reservation_slot(data, page_idx);
    if (!slot) {
        return;
    }
    drop_reservation_locked(data, slot);
    tmpfs_uncharge_pages(ino->sb, 1);
}

lib::Atomic<u64> g_tmp_next_ino{1};

extern const InodeOps MINIOS_FS_TMPFS_INODE_OPS;
extern const InodeOps MINIOS_FS_HUGETLB_INODE_OPS;
void tmp_destroy_inode(Inode* ino);

isize huge_read(File* file, void* buffer, usize length) {
    const auto* const data = static_cast<const TmpInodeData*>(file->inode->fs_priv);
    const auto bytes = data->huge_file.read(file->offset, buffer, length);
    file->offset += bytes;
    return static_cast<isize>(bytes);
}

isize huge_write(File*, const void*, usize) {
    return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
}

const FileOps MINIOS_FS_HUGETLB_FILE_OPS = {
    .read = huge_read,
    .write = huge_write,
    .write_returns_errno = true,
};

bool huge_truncate(Inode* inode, u64 bytes) {
    if (bytes > inode->max_bytes || bytes % mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES) {
        return false;
    }
    auto* const data = static_cast<TmpInodeData*>(inode->fs_priv);
    const auto shrinking = bytes < inode->size;
    // Publish the smaller fault boundary first. Never hold the backing
    // object lock while acquiring an address space lock.
    data->huge_file.resize(bytes);
    inode->size = bytes;
    if (shrinking) {
        mm::detail::invalidate_huge_mappings(*inode, bytes, UINT64_MAX);
    }
    return true;
}

FileError huge_allocate_range(Inode& inode, RangeOperation operation, u64 start, u64 end) {
    using enum FileError;
    auto& storage = static_cast<TmpInodeData*>(inode.fs_priv)->huge_file;
    if (operation == RangeOperation::MINIOS_FS_RANGE_PUNCH_HOLE) {
        storage.punch(inode, start, end);
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    auto* const task = sched::current();
    if (!task || !task->mm) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto keep = operation == RangeOperation::MINIOS_FS_RANGE_KEEP_SIZE;
    if (!storage.allocate(*task->mm, start, end, keep)) {
        return MINIOS_FS_ERROR_FULL_CODE;
    }
    if (!keep && end > inode.size) {
        inode.size = end;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

Inode* make_tmp_inode(Superblock* sb, InodeType type) {
    auto* ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = g_tmp_next_ino.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ino->type = type;
    ino->size = 0;
    ino->nlink = 1;
    ino->sb = sb;
    const auto now = current_time_ns();
    ino->atime_ns = now;
    ino->mtime_ns = now;
    ino->ctime_ns = now;
    ino->iops = &MINIOS_FS_TMPFS_INODE_OPS;
    ino->max_bytes = MINIOS_FS_TMPFS_PAGE_LIMIT * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    if (type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        ino->mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    } else if (type == InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
        ino->mode = MINIOS_FS_MODE_SYMLINK_DEFAULT;
    } else {
        ino->mode = MINIOS_FS_MODE_REGULAR_DEFAULT;
    }
    ino->fops = &MINIOS_FS_CACHE_FILE_OPS;
    if (type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        ino->verity_capable = true;
    }
    ino->fs_priv = new TmpInodeData();
    if (!ino->fs_priv) {
        delete ino;
        return nullptr;
    }
    const auto huge = sb && !strcmp(sb->fs_type, detail::MINIOS_FS_HUGETLB_MOUNT_TYPE);
    if (huge && type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        auto* const data = static_cast<TmpInodeData*>(ino->fs_priv);
        const auto& super = *static_cast<const TmpfsSuperData*>(sb->fs_priv);
        if (!data->huge_file.create(0, super.subpool.get())) {
            delete data;
            delete ino;
            return nullptr;
        }
        ino->iops = &MINIOS_FS_HUGETLB_INODE_OPS;
        ino->fops = &MINIOS_FS_HUGETLB_FILE_OPS;
        ino->verity_capable = false;
    }
    if (!tmpfs_charge_inode(sb)) {
        delete static_cast<TmpInodeData*>(ino->fs_priv);
        ino->fs_priv = nullptr;
        delete ino;
        return nullptr;
    }
    ino->init_lists();
    return ino;
}

LookupResult lookup_locked(TmpInodeData* d, const char* name) {
    for (lib::ListHead* cur = d->entries.next; cur != &d->entries; cur = cur->next) {
        TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
        if (strcmp(e->name, name) == 0) {
            return {e->inode};
        }
    }
    return {};
}

LookupResult tmp_lookup(Inode* dir, const char* name, Inode*) {
    auto* const d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    return lookup_locked(d, name);
}

Inode* tmp_create_common(Inode* dir, const char* name, InodeType type, const InodeAttributes* attributes,
                         FileError& error, Inode* stage = nullptr) {
    auto* const d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    if (lookup_locked(d, name).inode) {
        error = FileError::MINIOS_FS_ERROR_EXISTS_CODE;
        return nullptr;
    }
    lib::ScopedOwner<TmpDirEntry> ent(new TmpDirEntry());
    if (!ent) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    auto* const child = make_tmp_inode(dir->sb, type);
    if (!child) {
        error = tmpfs_inode_limit_reached(dir->sb) ? FileError::MINIOS_FS_ERROR_FULL_CODE
                                                   : FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    if (attributes) {
        child->mode = attributes->mode;
        child->uid = attributes->uid;
        child->gid = attributes->gid;
    }
    if (stage) {
        auto* const prepared = static_cast<TmpInodeData*>(stage->fs_priv);
        auto* const target = static_cast<TmpInodeData*>(child->fs_priv);
        const auto pages = static_cast<u64>(prepared->allocated_pages);
        if (!tmpfs_charge_pages(child->sb, pages)) {
            tmp_destroy_inode(child);
            error = FileError::MINIOS_FS_ERROR_FULL_CODE;
            return nullptr;
        }
        target->index = prepared->index;
        prepared->index = nullptr;
        target->allocated_pages = prepared->allocated_pages;
        prepared->allocated_pages = 0;
        child->size = stage->size;
        stage->size = 0;
    }
    memcpy(ent->name, name, strlen(name) + 1);
    ent->inode = child;
    ent->link.init();

    d->entries.push_back(&ent.release()->link);
    return child;
}

Inode* tmp_create(Inode* dir, const char* name, Inode* stage, FileError& error, const InodeAttributes& attributes) {
    if (stage && !strcmp(dir->sb->fs_type, detail::MINIOS_FS_HUGETLB_MOUNT_TYPE)) {
        error = FileError::MINIOS_FS_ERROR_UNSUPPORTED_CODE;
        return nullptr;
    }
    return tmp_create_common(dir, name, InodeType::MINIOS_FS_INODE_REGULAR_TYPE, &attributes, error, stage);
}

Inode* tmp_mkdir(Inode* dir, const char* name, const InodeAttributes& attributes, FileError& error) {
    return tmp_create_common(dir, name, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE, &attributes, error);
}

Inode* tmp_create_socket(Inode* dir, const char* name, const InodeAttributes& attributes, FileError& error) {
    return tmp_create_common(dir, name, InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &attributes, error);
}

Inode* tmp_symlink(Inode* dir, const char* name, const char* target, FileError& error) {
    auto* const d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    if (lookup_locked(d, name).inode) {
        error = FileError::MINIOS_FS_ERROR_EXISTS_CODE;
        return nullptr;
    }
    lib::ScopedOwner<TmpDirEntry> ent(new TmpDirEntry());
    if (!ent) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    auto* const child = make_tmp_inode(dir->sb, InodeType::MINIOS_FS_INODE_SYMLINK_TYPE);
    if (!child) {
        error = tmpfs_inode_limit_reached(dir->sb) ? FileError::MINIOS_FS_ERROR_FULL_CODE
                                                   : FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    const auto length = strlen(target);
    auto* const copy = new char[length + 1];
    if (!copy) {
        tmp_destroy_inode(child);
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    memcpy(copy, target, length + 1);
    auto* const data = static_cast<TmpInodeData*>(child->fs_priv);
    data->target = copy;
    child->size = length;
    child->nlink = 1;
    memcpy(ent->name, name, strlen(name) + 1);
    ent->inode = child;
    ent->link.init();
    d->entries.push_back(&ent.release()->link);
    return child;
}

isize tmp_readlink(Inode* ino, char* out, usize capacity) {
    auto* const data = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(data->lock);
    if (!data->target) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    const auto length = strlen(data->target);
    const auto copied = length < capacity ? length : capacity;
    if (copied) {
        memcpy(out, data->target, copied);
    }
    return static_cast<isize>(copied);
}

bool tmp_set_metadata(Inode*, u32, u32, u32) {
    return true;
}

bool tmp_link(Inode* dir, const char* name, Inode* target) {
    auto* const d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    if (dir->sb != target->sb || lookup_locked(d, name).inode) {
        return false;
    }
    auto* ent = new TmpDirEntry();
    if (!ent) {
        return false;
    }
    strncpy(ent->name, name, sizeof(ent->name) - 1);
    ent->inode = target;
    ent->link.init();
    ++target->nlink;

    d->entries.push_back(&ent->link);
    return true;
}

bool tmp_unlink(Inode* dir, const char* name, Inode* target) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    TmpDirEntry* found = nullptr;
    {
        sync::IrqLockGuard g(d->lock);
        for (lib::ListHead* cur = d->entries.next; cur != &d->entries; cur = cur->next) {
            TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
            if (strcmp(e->name, name) == 0) {
                if (e->inode != target) {
                    return false;
                }
                if (target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                    auto* const child = static_cast<TmpInodeData*>(target->fs_priv);
                    sync::IrqLockGuard guard(child->lock);
                    if (!child->entries.empty() || !child->whiteouts.empty()) {
                        return false;
                    }
                }
                e->link.unlink();
                found = e;
                break;
            }
        }
    }
    if (!found) {
        return false;
    }
    if (found->inode && found->inode->nlink > 0) {
        --found->inode->nlink;
    }
    delete found;
    return true;
}

TmpDirEntry* find_tmp_entry(TmpInodeData& directory, const char* name) {
    auto& head = directory.entries;
    for (auto* link = head.next; link != &head; link = link->next) {
        auto* const entry = lib::container_of(link, &TmpDirEntry::link);
        if (!strcmp(name, entry->name)) {
            return entry;
        }
    }
    return nullptr;
}

FileError move_tmp_entry(TmpInodeData& source, TmpInodeData& dest, const RenameEntry& from, const RenameEntry& to) {
    using enum FileError;
    auto* const item = find_tmp_entry(source, from.name);
    if (!item || item->inode != from.inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    auto* const victim = find_tmp_entry(dest, to.name);
    if ((victim ? victim->inode : nullptr) != to.inode) {
        return MINIOS_FS_ERROR_IO_CODE;
    }
    if (victim) {
        if (to.inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            auto& child = *static_cast<TmpInodeData*>(to.inode->fs_priv);
            sync::IrqLockGuard guard(child.lock);
            if (!child.entries.empty() || !child.whiteouts.empty()) {
                return MINIOS_FS_ERROR_NOT_EMPTY_CODE;
            }
        }
        victim->link.unlink();
        --to.inode->nlink;
        delete victim;
    }
    item->link.unlink();
    memcpy(item->name, to.name, strlen(to.name) + 1);
    dest.entries.push_back(&item->link);
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError tmp_rename(const RenameEntry& from, const RenameEntry& to) {
    auto& source = *static_cast<TmpInodeData*>(from.directory->fs_priv);
    auto& dest = *static_cast<TmpInodeData*>(to.directory->fs_priv);
    sync::IrqLockGuard guard(source.lock);
    if (&source == &dest) {
        return move_tmp_entry(source, dest, from, to);
    }
    sync::IrqLockGuard other(dest.lock);
    return move_tmp_entry(source, dest, from, to);
}

isize tmp_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    usize count = 0;
    sync::IrqLockGuard g(d->lock);
    for (lib::ListHead* cur = d->entries.next; cur != &d->entries && count < max_entries; cur = cur->next) {
        if (skip) {
            --skip;
            continue;
        }
        TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
        memcpy(out[count].name, e->name, sizeof(e->name));
        out[count].ino = e->inode->ino;
        out[count].type = e->inode->type;
        out[count].size = e->inode->size;
        ++count;
    }
    return count;
}

bool tmp_read_page(Inode* ino, u64 page_idx, void* buf) {
    if (page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return false;
    }
    auto* const d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    const auto* table = d->index ? d->index->tables[page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES] : nullptr;
    const paddr_t page = table ? table->pages[page_idx % MINIOS_FS_TMPFS_TABLE_ENTRIES] : 0;
    if (!page) {
        memset(buf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    } else {
        memcpy(buf, arch::direct_ptr<const void>(page), mm::MINIOS_MM_PAGE_SIZE_BYTES);
    }
    return true;
}

bool tmp_write_page(Inode* ino, u64 page_idx, const void* buf) {
    if (page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return false;
    }
    auto* const d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    const auto table_index = page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES;
    const auto table_offset = page_idx % MINIOS_FS_TMPFS_TABLE_ENTRIES;
    if (tmp_page_exists_locked(d, page_idx)) {
        const auto* const existing_table = d->index->tables[table_index];
        const auto existing_page = existing_table->pages[table_offset];
        memcpy(arch::direct_ptr<void>(existing_page), buf, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    }
    // 第一次写入前把两级索引和数据页一起备好，分配失败不留下空表。
    PageIndex* pending_index = nullptr;
    if (!d->index) {
        pending_index = new PageIndex();
    }
    lib::ScopedOwner<PageIndex> fresh(pending_index);
    auto* const index = d->index ? d->index : fresh.get();
    if (!index) {
        return false;
    }
    auto*& slot = index->tables[table_index];
    const auto new_table = slot == nullptr;
    PageTable* pending_leaf = nullptr;
    if (new_table) {
        pending_leaf = new PageTable();
    }
    lib::ScopedOwner<PageTable> leaf(pending_leaf);
    auto* const table = new_table ? leaf.get() : slot;
    if (!table) {
        return false;
    }
    if (table->huge_base != 0) {
        if (new_table) {
            slot = leaf.release();
        }
        if (fresh) {
            d->index = fresh.release();
        }
        auto& page = table->pages[table_offset];
        page = table->huge_base + static_cast<u64>(table_offset) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        memcpy(arch::direct_ptr<void>(page), buf, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    }
    if (new_table && tmpfs_huge_policy_allows(ino, page_idx)) {
        const auto reserved_in_table = count_table_reservations_locked(d, table_index);
        const auto huge_base = mm::buddy::alloc_kernel_pages(MINIOS_FS_TMPFS_HUGE_ORDER, false,
                                                             mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SHMEM_HUGE);
        if (huge_base == 0) {
            record_tmpfs_huge_fallback();
        } else {
            const auto remaining_charge = reserved_in_table < MINIOS_FS_TMPFS_HUGE_BLOCK_PAGES
                                              ? MINIOS_FS_TMPFS_HUGE_BLOCK_PAGES - reserved_in_table
                                              : 0;
            auto charged = true;
            if (tmpfs_page_limit_enabled(ino->sb) && remaining_charge != 0) {
                charged = tmpfs_charge_pages(ino->sb, remaining_charge);
            }
            if (!charged) {
                mm::buddy::free_pages(huge_base, MINIOS_FS_TMPFS_HUGE_ORDER);
                record_tmpfs_huge_fallback();
            } else {
                (void)drop_table_reservations_locked(d, table_index);
                table->huge_base = huge_base;
                table->pages[table_offset] = huge_base + static_cast<u64>(table_offset) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
                slot = leaf.release();
                if (fresh) {
                    d->index = fresh.release();
                }
                d->allocated_pages += MINIOS_FS_TMPFS_HUGE_BLOCK_PAGES;
                record_tmpfs_huge_allocated();
                memcpy(arch::direct_ptr<void>(table->pages[table_offset]), buf, mm::MINIOS_MM_PAGE_SIZE_BYTES);
                return true;
            }
        }
    }
    auto** reserved = find_reservation_slot(d, page_idx);
    auto charged = false;
    if (!reserved && tmpfs_page_limit_enabled(ino->sb)) {
        if (!tmpfs_charge_pages(ino->sb, 1)) {
            return false;
        }
        charged = true;
    }
    const auto page = mm::buddy::alloc_kernel_pages(0, false, mm::KernelPageKind::MINIOS_MM_KERNEL_PAGE_SHMEM_BACKING);
    if (!page) {
        if (charged) {
            tmpfs_uncharge_pages(ino->sb, 1);
        }
        return false;
    }
    if (new_table) {
        slot = leaf.release();
    }
    if (fresh) {
        d->index = fresh.release();
    }
    if (reserved) {
        drop_reservation_locked(d, reserved);
    }
    ++d->allocated_pages;
    table->pages[table_offset] = page;
    memcpy(arch::direct_ptr<void>(page), buf, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    return true;
}

// 锁内只遍历已分配的二级表，保留边界页的前缀，释放不再使用的页和表。
u32 trim_index(PageIndex* index, u64 size) {
    const auto first = size / mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto tail = size % mm::MINIOS_MM_PAGE_SIZE_BYTES;
    u32 freed = 0;
    for (usize i = first / MINIOS_FS_TMPFS_TABLE_ENTRIES; i < MINIOS_FS_TMPFS_TABLE_ENTRIES; ++i) {
        auto*& table = index->tables[i];
        if (!table) {
            continue;
        }
        bool used = false;
        for (usize j = 0; j < MINIOS_FS_TMPFS_TABLE_ENTRIES; ++j) {
            auto& pa = table->pages[j];
            if (!pa) {
                continue;
            }
            const auto page = i * MINIOS_FS_TMPFS_TABLE_ENTRIES + j;
            if (page == first && tail) {
                memset(arch::direct_ptr<u8>(pa) + tail, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES - tail);
                used = true;
            } else if (page >= first) {
                if (table->huge_base == 0) {
                    mm::buddy::free_page(pa);
                    ++freed;
                }
                pa = 0;
            } else {
                used = true;
            }
        }
        if (!used) {
            if (table->huge_base != 0) {
                mm::buddy::free_pages(table->huge_base, MINIOS_FS_TMPFS_HUGE_ORDER);
                record_tmpfs_huge_freed();
                freed += MINIOS_FS_TMPFS_HUGE_BLOCK_PAGES;
            }
            delete table;
            table = nullptr;
        }
    }
    return freed;
}

bool tmp_truncate_impl(Inode* ino, u64 new_size, bool destroying) {
    if (ino->verity_active && !destroying) {
        return false;
    }
    if (new_size > ino->max_bytes) {
        return false;
    }
    sync::IrqLockGuard io(ino->io_lock);
    mm::unmap_cached_pages(ino);
    if (new_size) {
        const auto synced = page_cache::sync_inode(ino);
        if (!synced) {
            return false;
        }
    }
    sync::IrqLockGuard writer(ino->writeback_lock);
    auto* const d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    u32 freed_pages = 0;
    u32 dropped_reservations = 0;
    if (new_size <= ino->size) {
        if (d->index) {
            freed_pages = trim_index(d->index, new_size);
        }
        const auto keep_pages = (new_size + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1) / mm::MINIOS_MM_PAGE_SIZE_BYTES;
        dropped_reservations = drop_reservations_beyond_locked(d, keep_pages);
        if (freed_pages <= d->allocated_pages) {
            d->allocated_pages -= freed_pages;
        }
        tmpfs_uncharge_pages(ino->sb, static_cast<u64>(freed_pages) + dropped_reservations);
    }
    if (!new_size) {
        delete d->index;
        d->index = nullptr;
    }
    ino->size = new_size;
    page_cache::discard_inode(ino);
    return true;
}

bool tmp_truncate(Inode* ino, u64 new_size) {
    return tmp_truncate_impl(ino, new_size, false);
}

void tmp_destroy_inode(Inode* ino) {
    if (!ino) {
        return;
    }
    // 销毁必须释放只读 verity 文件的缓存页和数据，不能因只读保护遗留悬空页。
    if (ino->iops != &MINIOS_FS_HUGETLB_INODE_OPS) {
        (void)tmp_truncate_impl(ino, 0, true);
    }
    auto* const data = static_cast<TmpInodeData*>(ino->fs_priv);
    // 私有挂载整体释放时，子 inode 由各自的 VFS 名字清理，只需释放目录记录。
    while (!data->entries.empty()) {
        auto* const link = data->entries.pop_front();
        delete lib::container_of(link, &TmpDirEntry::link);
    }
    while (!data->whiteouts.empty()) {
        auto* const link = data->whiteouts.pop_front();
        delete lib::container_of(link, &TmpWhiteout::link);
    }
    delete[] data->target;
    delete data;
    ino->fs_priv = nullptr;
    tmpfs_uncharge_inode(ino->sb);
    delete ino;
}

abi::PublishResult tmp_replace(Inode* target, Inode* stage) {
    auto* const current = static_cast<TmpInodeData*>(target->fs_priv);
    auto* const pending = static_cast<TmpInodeData*>(stage->fs_priv);
    sync::IrqLockGuard io(target->io_lock);
    mm::unmap_cached_pages(target);
    sync::IrqLockGuard writer(target->writeback_lock);
    sync::IrqLockGuard guard(current->lock);
    const auto old_charged = static_cast<u64>(current->allocated_pages) + current->reserved_pages;
    const auto new_pages = static_cast<u64>(pending->allocated_pages);
    const auto accounting = tmpfs_page_limit_enabled(target->sb);
    if (accounting && new_pages > old_charged) {
        if (!tmpfs_charge_pages(target->sb, new_pages - old_charged)) {
            return MINIOS_ABI_FILE_NOT_PUBLISHED;
        }
    }
    (void)drop_reservations_beyond_locked(current, 0);
    // 只交换页索引，不替换 inode。已有打开句柄和硬链接仍指向同一文件。
    auto* const previous = current->index;
    const auto old_allocated = current->allocated_pages;
    current->index = pending->index;
    current->allocated_pages = pending->allocated_pages;
    current->reserved_pages = 0;
    pending->index = previous;
    pending->allocated_pages = old_allocated;
    pending->reserved_pages = 0;
    if (accounting && old_charged > new_pages) {
        tmpfs_uncharge_pages(target->sb, old_charged - new_pages);
    }
    target->size = stage->size;
    page_cache::discard_inode(target);
    return MINIOS_ABI_FILE_PUBLISH_COMPLETE;
}

// 不经过目标文件的页缓存，避免脏页回写把半份新内容发布出去。
bool stage_contents(File* source, Inode* stage, u8* buffer) {
    constexpr usize MINIOS_FS_COPY_PAGE_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    auto used = static_cast<usize>(stage->size % MINIOS_FS_COPY_PAGE_BYTES);
    auto index = stage->size / MINIOS_FS_COPY_PAGE_BYTES;
    if (used) {
        const auto loaded = tmp_read_page(stage, index, buffer);
        if (!loaded) {
            return false;
        }
    }
    for (;;) {
        const auto space = MINIOS_FS_COPY_PAGE_BYTES - used;
        const auto count = read(source, buffer + used, space);
        if (count < 0 || static_cast<usize>(count) > space) {
            return false;
        }
        stage->size += static_cast<usize>(count);
        used += static_cast<usize>(count);
        if (!count && !used) {
            return true;
        }
        if (count && used < MINIOS_FS_COPY_PAGE_BYTES) {
            continue;
        }
        // 尾页的填充字节不计入文件长度。
        memset(buffer + used, 0, MINIOS_FS_COPY_PAGE_BYTES - used);
        const auto stored = tmp_write_page(stage, index, buffer);
        if (!stored) {
            return false;
        }
        if (!count) {
            return true;
        }
        ++index;
        used = 0;
    }
}

bool stage_file(File* file, Inode* stage, u8* buffer) {
    const auto saved = file->offset;
    file->offset = 0;
    const auto complete = stage_contents(file, stage, buffer);
    file->offset = saved;
    return complete;
}

bool is_regular_file(const File* file) {
    if (!file || !file->inode) {
        return false;
    }
    return file->inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
}

// Only the directory machinery is shared with tmpfs. A huge file never
// acquires a base-page cache, a staging index or a generic write path.
const InodeOps MINIOS_FS_HUGETLB_INODE_OPS = {
    .truncate = huge_truncate,
    .allocate_range = huge_allocate_range,
    .set_metadata = tmp_set_metadata,
    .destroy = tmp_destroy_inode,
};

const InodeOps MINIOS_FS_TMPFS_INODE_OPS = {
    .lookup = tmp_lookup,
    .create = tmp_create,
    .mkdir = tmp_mkdir,
    .create_socket = tmp_create_socket,
    .unlink = tmp_unlink,
    .rename = tmp_rename,
    .link = tmp_link,
    .readdir = tmp_readdir,
    .read_page = tmp_read_page,
    .write_page = tmp_write_page,
    .reserve_page = tmp_reserve_page,
    .cancel_reserved_page = tmp_cancel_reserved_page,
    .truncate = tmp_truncate,
    .replace = tmp_replace,
    .set_metadata = tmp_set_metadata,
    .symlink = tmp_symlink,
    .readlink = tmp_readlink,
    .destroy = tmp_destroy_inode,
};

TmpInodeData* tmp_directory(Inode& dir) {
    if (dir.iops != &MINIOS_FS_TMPFS_INODE_OPS || dir.type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }
    return static_cast<TmpInodeData*>(dir.fs_priv);
}

TmpWhiteout* find_whiteout_locked(TmpInodeData& dir, const char* name) {
    for (auto* it = dir.whiteouts.next; it != &dir.whiteouts; it = it->next) {
        auto* const entry = lib::container_of(it, &TmpWhiteout::link);
        if (strcmp(entry->name, name) == 0) {
            return entry;
        }
    }
    return nullptr;
}

constexpr usize MINIOS_FS_TMPFS_HANDLE_BYTES = 12;
constexpr usize MINIOS_FS_TMPFS_HANDLE_ENTRY_BYTES = 4;
constexpr i32 MINIOS_FS_TMPFS_HANDLE_TYPE = 1;
constexpr u32 MINIOS_FS_TMPFS_HANDLE_MAGIC = 0x544d5046U;
constexpr usize MINIOS_FS_TMPFS_HANDLE_SEARCH_DEPTH = 64;
constexpr i64 MINIOS_FS_TMPFS_EXPORT_ESTALE = -116;
constexpr i64 MINIOS_FS_TMPFS_EXPORT_EINVAL = -22;

void store_u32_le(u8* out, u32 value) {
    out[0] = static_cast<u8>(value);
    out[1] = static_cast<u8>(value >> 8);
    out[2] = static_cast<u8>(value >> 16);
    out[3] = static_cast<u8>(value >> 24);
}

u32 load_u32_le(const u8* data) {
    return static_cast<u32>(data[0]) | (static_cast<u32>(data[1]) << 8) | (static_cast<u32>(data[2]) << 16) |
           (static_cast<u32>(data[3]) << 24);
}

u32 tmpfs_handle_generation(u64 ino) {
    const auto low = static_cast<u32>(ino);
    const auto high = static_cast<u32>(ino >> 32);
    return MINIOS_FS_TMPFS_HANDLE_MAGIC ^ low ^ (high * 33U);
}

Inode* tmpfs_find_by_ino(Inode* dir, u64 ino, usize depth) {
    if (!dir || depth > MINIOS_FS_TMPFS_HANDLE_SEARCH_DEPTH) {
        return nullptr;
    }
    if (dir->ino == ino) {
        inode_get_ref(dir);
        return dir;
    }
    if (dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }
    auto* const data = tmp_directory(*dir);
    if (!data) {
        return nullptr;
    }
    sync::IrqLockGuard guard(data->lock);
    for (auto* it = data->entries.next; it != &data->entries; it = it->next) {
        auto* const entry = lib::container_of(it, &TmpDirEntry::link);
        if (entry->inode && entry->inode->ino == ino) {
            inode_get_ref(entry->inode);
            return entry->inode;
        }
    }
    for (auto* it = data->entries.next; it != &data->entries; it = it->next) {
        auto* const entry = lib::container_of(it, &TmpDirEntry::link);
        if (entry->inode && entry->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            auto* const found = tmpfs_find_by_ino(entry->inode, ino, depth + 1);
            if (found) {
                return found;
            }
        }
    }
    return nullptr;
}

bool tmpfs_export_encode(Inode& inode, u8* out, usize capacity, usize& length, i32& type) {
    if (!out || capacity < MINIOS_FS_TMPFS_HANDLE_BYTES) {
        return false;
    }
    const auto low = static_cast<u32>(inode.ino);
    const auto high = static_cast<u32>(inode.ino >> 32);
    store_u32_le(out, tmpfs_handle_generation(inode.ino));
    store_u32_le(out + MINIOS_FS_TMPFS_HANDLE_ENTRY_BYTES, low);
    store_u32_le(out + MINIOS_FS_TMPFS_HANDLE_ENTRY_BYTES * 2, high);
    length = MINIOS_FS_TMPFS_HANDLE_BYTES;
    type = MINIOS_FS_TMPFS_HANDLE_TYPE;
    return true;
}

i64 tmpfs_export_decode(Superblock& sb, i32 type, const u8* data, usize length, Inode*& out) {
    out = nullptr;
    if (type != MINIOS_FS_TMPFS_HANDLE_TYPE || length != MINIOS_FS_TMPFS_HANDLE_BYTES) {
        return MINIOS_FS_TMPFS_EXPORT_ESTALE;
    }
    if (!data) {
        return MINIOS_FS_TMPFS_EXPORT_EINVAL;
    }
    const auto low = load_u32_le(data + MINIOS_FS_TMPFS_HANDLE_ENTRY_BYTES);
    const auto high = load_u32_le(data + MINIOS_FS_TMPFS_HANDLE_ENTRY_BYTES * 2);
    const auto ino = (static_cast<u64>(high) << 32) | low;
    const auto generation = load_u32_le(data);
    if (generation != tmpfs_handle_generation(ino)) {
        return MINIOS_FS_TMPFS_EXPORT_ESTALE;
    }
    if (!sb.root) {
        return MINIOS_FS_TMPFS_EXPORT_ESTALE;
    }
    auto* const root = sb.root->inode.load();
    auto* const found = tmpfs_find_by_ino(root, ino, 0);
    if (!found) {
        return MINIOS_FS_TMPFS_EXPORT_ESTALE;
    }
    out = found;
    return 0;
}

const ExportOps MINIOS_FS_TMPFS_EXPORT_OPS = {.encode = tmpfs_export_encode, .decode = tmpfs_export_decode};
}  // namespace

const mm::detail::SharedHugeRef* detail::hugetlb_storage(const Inode& inode) {
    if (inode.iops != &MINIOS_FS_HUGETLB_INODE_OPS) {
        return nullptr;
    }
    return &static_cast<const TmpInodeData*>(inode.fs_priv)->huge_file;
}

namespace tmpfs {
bool supports_whiteouts(Inode& directory) {
    return tmp_directory(directory) != nullptr;
}

bool probe_whiteout(Inode& directory, const char* name, bool& hidden) {
    auto* const dir = tmp_directory(directory);
    if (!dir) {
        return false;
    }
    sync::IrqLockGuard guard(dir->lock);
    hidden = find_whiteout_locked(*dir, name) != nullptr;
    return true;
}

bool add_whiteout(Inode& directory, const char* name) {
    auto* const dir = tmp_directory(directory);
    if (!dir) {
        return false;
    }
    const auto length = strlen(name);
    if (!length || length > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
        return false;
    }
    // 与从父目录删除此目录的顺序一致，不能把新记录放到已摘除的目录中。
    sync::IrqLockGuard links(directory.links_lock);
    if (!directory.nlink) {
        return false;
    }
    sync::IrqLockGuard guard(dir->lock);
    if (find_whiteout_locked(*dir, name)) {
        return false;
    }
    auto* const entry = new TmpWhiteout();
    if (!entry) {
        return false;
    }
    memcpy(entry->name, name, length + 1);
    dir->whiteouts.push_back(&entry->link);
    return true;
}

bool remove_whiteout(Inode& directory, const char* name) {
    auto* const dir = tmp_directory(directory);
    if (!dir) {
        return false;
    }
    sync::IrqLockGuard guard(dir->lock);
    auto* const entry = find_whiteout_locked(*dir, name);
    if (!entry) {
        return false;
    }
    entry->link.unlink();
    delete entry;
    return true;
}
}  // namespace tmpfs

usize shm_resident_pages(const Inode& inode) {
    if (!inode.shm_segment || inode.iops != &MINIOS_FS_TMPFS_INODE_OPS) {
        return 0;
    }
    constexpr usize MINIOS_FS_TMPFS_SHM_MASK_BITS = sizeof(u64) * __CHAR_BIT__;
    auto* const data = static_cast<TmpInodeData*>(inode.fs_priv);
    sync::IrqLockGuard guard(data->lock);
    const auto cached = page_cache::cached_offset_mask(inode);
    const auto pages = inode.size / mm::MINIOS_MM_PAGE_SIZE_BYTES;
    usize resident = 0;
    for (usize offset = 0; offset < pages && offset < MINIOS_FS_TMPFS_SHM_MASK_BITS; ++offset) {
        if ((cached & (1ULL << offset)) || tmp_page_covered_locked(data, offset)) {
            ++resident;
        }
    }
    return resident;
}

File* open_temporary() {
    lib::ScopedOwner<File> file(new File());
    if (!file) {
        return nullptr;
    }
    auto* const inode = make_tmp_inode(nullptr, InodeType::MINIOS_FS_INODE_REGULAR_TYPE);
    if (!inode) {
        return nullptr;
    }
    inode->nlink = 0;
    file->inode = inode;
    file->flags = MINIOS_FS_OPEN_RDWR_MODE;
    file->fops = inode->fops;
    return file.release();
}

abi::PublishResult replace_contents(File* source, File* destination, bool append) {
    if (!is_regular_file(source) || !is_regular_file(destination)) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    if (source->flags & MINIOS_FS_OPEN_WRONLY_MODE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    constexpr u32 MINIOS_FS_COPY_WRITABLE_MASK = MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_WRONLY_MODE;
    if (!(destination->flags & MINIOS_FS_COPY_WRITABLE_MASK)) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    auto* const from = source->inode;
    auto* const target = destination->inode;
    if (same_file(*from, *target)) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    if (!target->iops || !target->iops->replace) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    lib::ScopedOwner<Inode, tmp_destroy_inode> stage(make_tmp_inode(nullptr, InodeType::MINIOS_FS_INODE_REGULAR_TYPE));
    if (!stage) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto scratch = mm::buddy::alloc_kernel_pages(0, false);
    if (!scratch) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    auto* const buffer = arch::direct_ptr<u8>(scratch);
    sync::IrqLockGuard position(source->position_lock);
    sync::IrqLockGuard mutation(target->mutation_lock);
    bool complete = true;
    if (append) {
        complete = stage_file(destination, stage.get(), buffer);
    }
    if (complete) {
        complete = stage_file(source, stage.get(), buffer);
    }
    mm::buddy::free_page(scratch);
    if (!complete || stage->size > target->max_bytes) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    return target->iops->replace(target, stage.get());
}

Superblock* create_tmpfs(proc::userns::UserNamespace* owner, const TmpfsMountConfig* config) {
    lib::ScopedOwner<Superblock> sb(new Superblock());
    lib::ScopedOwner<Dentry> root_d(new Dentry());
    if (!sb || !root_d) {
        return nullptr;
    }
    const auto* const fs_type = config && config->fs_type ? config->fs_type : "tmpfs";
    const auto fs_type_bytes = strlen(fs_type) + 1;
    if (fs_type_bytes > sizeof(sb->fs_type)) {
        return nullptr;
    }
    auto* const super_data = new TmpfsSuperData();
    if (!super_data) {
        return nullptr;
    }
    super_data->max_inodes = config ? config->max_inodes : 0;
    super_data->max_pages = config ? config->max_pages : 0;
    if (config) {
        super_data->noswap = config->noswap;
        super_data->huge_policy = config->huge_policy;
        super_data->mpol_policy = config->mpol_policy;
    }
    memcpy(sb->fs_type, fs_type, fs_type_bytes);
    constexpr char MINIOS_FS_TMPFS_RAMFS_TYPE[] = "ramfs";
    sb->magic =
        !strcmp(fs_type, MINIOS_FS_TMPFS_RAMFS_TYPE) ? MINIOS_FS_RAMFS_SUPER_MAGIC : MINIOS_FS_TMPFS_SUPER_MAGIC;
    if (config && !strcmp(fs_type, detail::MINIOS_FS_HUGETLB_MOUNT_TYPE)) {
        sb->magic = MINIOS_FS_HUGETLBFS_SUPER_MAGIC;
        if (config->max_huge_pages != UINT64_MAX || config->min_huge_pages != UINT64_MAX) {
            const auto minimum = config->min_huge_pages == UINT64_MAX ? 0 : config->min_huge_pages;
            super_data->subpool.reset(mm::buddy::create_hugetlb_subpool(config->max_huge_pages, minimum));
            if (!super_data->subpool) {
                delete super_data;
                return nullptr;
            }
            super_data->max_pages = config->max_huge_pages == UINT64_MAX ? 0 : config->max_huge_pages;
        }
    }
    if (config && !describe_options(*sb, *super_data, *config)) {
        delete super_data;
        return nullptr;
    }
    sb->read_usage = tmpfs_usage;
    sb->mount_release = true;
    sb->fs_priv = super_data;
    sb->destroy_fs_priv = destroy_tmpfs_super_data;
    sb->export_ops = &MINIOS_FS_TMPFS_EXPORT_OPS;
    auto* const root_ino = make_tmp_inode(sb.get(), InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    if (!root_ino) {
        delete super_data;
        sb->fs_priv = nullptr;
        sb->destroy_fs_priv = nullptr;
        return nullptr;
    }
    if (config) {
        root_ino->mode = config->mode & MINIOS_FS_PERMISSION_MODE_MASK;
    }
    const auto* const task = sched::current();
    if (config && config->has_uid) {
        root_ino->uid = config->uid;
    } else if (task && task->process) {
        root_ino->uid = task->credentials.fsuid;
    }
    if (config && config->has_gid) {
        root_ino->gid = config->gid;
    } else if (task && task->process) {
        root_ino->gid = task->credentials.fsgid;
    }
    if (owner) {
        proc::userns::get(owner);
        sb->user_ns = owner;
    }
    strncpy(root_d->name, "/", sizeof(root_d->name) - 1);
    root_d->parent = root_d.get();
    root_d->inode.store(root_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d.release();
    return sb.release();
}

TmpfsHugeStats get_tmpfs_huge_stats() {
    TmpfsHugeStats stats{};
    stats.active_blocks = g_tmpfs_huge_active_blocks.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    stats.total_allocations = g_tmpfs_huge_total_allocations.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    stats.fallback_allocations =
        g_tmpfs_huge_fallback_allocations.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    return stats;
}

}  // namespace fs
