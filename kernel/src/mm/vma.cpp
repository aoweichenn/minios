#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <fs/detail/hugetlbfs.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/detail/hugetlb.hpp>
#include <mm/detail/vma_flags.hpp>
#include <mm/page.hpp>
#include <mm/vma.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <proc/ipc.hpp>

namespace mm {
void MappingStats::change_range(u32 flags, usize bytes, bool added) {
    const auto pages = bytes >> MINIOS_MM_PAGE_OFFSET_BITS;
    const auto change = [&](u64& total) {
        if (added) {
            total += pages;
        } else {
            KASSERT(total >= pages, "mapping count underflow");
            total -= pages;
        }
    };
    change(this->virtual_pages);
    if (this->virtual_pages > this->peak_virtual_pages) {
        this->peak_virtual_pages = this->virtual_pages;
    }
    if (flags & (MINIOS_MM_VMA_STACK_MASK | MINIOS_MM_VMA_GROWSDOWN_MASK)) {
        change(this->stack_pages);
    } else if ((flags & MINIOS_MM_VMA_WRITE_MASK) && !(flags & MINIOS_MM_VMA_SHARED_MASK)) {
        change(this->data_pages);
    } else if ((flags & MINIOS_MM_VMA_EXEC_MASK) && !(flags & (MINIOS_MM_VMA_ANON_MASK | MINIOS_MM_VMA_FILE_MASK))) {
        // ELF load segments are installed directly, unlike the anonymous
        // signal trampoline and later mmap() regions.
        change(this->text_pages);
    }
}

MappedInode::MappedInode(fs::Inode* inode) : inode_(inode) {
    fs::inode_get_ref(this->inode_);
}
MappedInode::MappedInode(const MappedInode& other) : MappedInode(other.get()) {
    this->set_path(other.path());
}
MappedInode& MappedInode::operator=(const MappedInode& other) {
    if (this == &other) {
        return *this;
    }
    if (this->inode_ != other.get()) {
        fs::inode_get_ref(other.get());
        fs::inode_put_ref(this->inode_);
        this->inode_ = other.get();
    }
    this->set_path(other.path());
    return *this;
}
void MappedInode::set_path(const char* path) {
    delete[] this->path_;
    this->path_ = nullptr;
    if (!path || !path[0]) {
        return;
    }
    const auto bytes = strlen(path) + 1;
    if (bytes > abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return;
    }
    auto* const copy = new char[bytes];
    if (!copy) {
        return;
    }
    memcpy(copy, path, bytes);
    this->path_ = copy;
}
MappedInode::~MappedInode() {
    delete[] this->path_;
    fs::inode_put_ref(this->inode_);
}

namespace {

sync::IrqSpinLock g_spaces_lock;
lib::ListHead g_spaces;

void open_shm_mapping(const VmArea& area) {
    const auto* const inode = area.vm_inode.get();
    if (inode && inode->shm_owner) {
        inode->shm_owner->open_mapping();
    }
}

void close_shm_mapping(const VmArea& area, bool record_detach) {
    const auto* const inode = area.vm_inode.get();
    if (inode && inode->shm_owner) {
        inode->shm_owner->close_mapping(record_detach);
    }
}

// Last close can destroy a tmpfs inode and revisit the address space
// registry. Use removed VMA links to defer that work past the mm lock.
class RetiredMappings {
public:
    RetiredMappings() = default;
    RetiredMappings(const RetiredMappings&) = delete;
    RetiredMappings& operator=(const RetiredMappings&) = delete;
    ~RetiredMappings() {
        while (auto* const link = this->areas_.pop_front()) {
            auto* const area = lib::container_of(link, &VmArea::link);
            close_shm_mapping(*area, true);
            delete area;
        }
    }
    void remove_locked(MmStruct& mm, VmArea& area) {
        mm.mappings.change_range(area.flags, area.end - area.start, false);
        area.link.unlink();
        this->areas_.push_back(&area.link);
    }

private:
    lib::ListHead areas_{};
};

inline u64 align_up_page(u64 v) {
    return (v + mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL) & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

inline u64 align_down_page(u64 v) {
    return v & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL);
}

inline u64 align_down_mega(u64 v) {
    return v & ~(sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES - 1ULL);
}

}  // namespace

void MmStruct::change_cache_mapping_locked(u32 flags, bool added) {
    const auto shmem = (flags & MINIOS_MM_VMA_SHMEM_MASK) != 0;
    auto& mapped = this->mappings.mapped;
    auto& count = shmem ? mapped.shmem_pages : mapped.file_pages;
    if (added) {
        ++count;
    } else {
        KASSERT(count, "cache mapping count underflow");
        --count;
    }
    if (this->group) {
        this->group->change_mapped_pages({.file_pages = !shmem, .shmem_pages = shmem}, added);
    }
}

void MmStruct::change_thp_locked(usize leaves, bool added) {
    const auto pages = leaves * sv39::MINIOS_MM_SV39_TABLE_ENTRIES;
    auto& count = this->mappings.mapped.thp_pages;
    if (added) {
        count += pages;
    } else {
        KASSERT(count >= pages, "THP mapping count underflow");
        count -= pages;
    }
    if (this->group) {
        this->group->change_mapped_pages({.thp_pages = pages}, added);
    }
}

void MmStruct::note_thp_splits_locked(usize leaves) {
    if (leaves) {
        this->change_thp_locked(leaves, false);
        this->huge_splits += leaves;
        vmscan::note_huge_split(leaves);
    }
}

namespace {
constexpr usize MINIOS_MM_AUXV_ENTRY_WORDS = 2;
static_assert(abi::MINIOS_ABI_EXEC_AUXV_WORDS % MINIOS_MM_AUXV_ENTRY_WORDS == 0);
}  // namespace

AuxiliaryVector* AuxiliaryVector::retain() {
    this->refs_.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    return this;
}

void AuxiliaryVector::put(AuxiliaryVector* vector) {
    if (vector && vector->refs_.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) == 1) {
        delete vector;
    }
}

AuxiliaryVector* AuxiliaryVector::clone() const {
    auto* const copy = new AuxiliaryVector();
    if (copy) {
        sync::IrqLockGuard guard(this->lock_);
        memcpy(copy->words_, this->words_, sizeof(this->words_));
    }
    return copy;
}

bool AuxiliaryVector::replace(const void* data, usize bytes) {
    if (bytes > sizeof(this->words_) || (!data && bytes)) {
        return false;
    }
    constexpr usize MINIOS_MM_AUXV_PAYLOAD_BYTES =
        (abi::MINIOS_ABI_EXEC_AUXV_WORDS - MINIOS_MM_AUXV_ENTRY_WORDS) * sizeof(u64);
    const auto prefix = bytes < MINIOS_MM_AUXV_PAYLOAD_BYTES ? bytes : MINIOS_MM_AUXV_PAYLOAD_BYTES;
    if (prefix) {
        sync::IrqLockGuard guard(this->lock_);
        memcpy(this->words_, data, prefix);
    }
    return true;
}

usize AuxiliaryVector::read(void* out, usize capacity, u64 offset, bool full) const {
    sync::IrqLockGuard guard(this->lock_);
    auto size = sizeof(this->words_);
    if (!full) {
        for (usize i = 0; i < abi::MINIOS_ABI_EXEC_AUXV_WORDS; i += MINIOS_MM_AUXV_ENTRY_WORDS) {
            if (!this->words_[i]) {
                size = (i + MINIOS_MM_AUXV_ENTRY_WORDS) * sizeof(u64);
                break;
            }
        }
    }
    if (!capacity || offset >= size) {
        return 0;
    }
    const auto remaining = size - offset;
    const auto bytes = capacity < remaining ? capacity : remaining;
    memcpy(out, reinterpret_cast<const u8*>(this->words_) + offset, bytes);
    return bytes;
}

MmStruct* mm_create() {
    lib::ScopedOwner<MmStruct> mm(new MmStruct());
    if (!mm) {
        return nullptr;
    }
    mm->page_table = sv39::create_user_page_table();
    if (!mm->page_table) {
        return nullptr;
    }
    mm->vmas.init();
    sync::IrqLockGuard registry(g_spaces_lock);
    g_spaces.push_back(&mm->registry_link);
    return mm.release();
}

void mm_get(MmStruct* mm) {
    if (mm) {
        mm->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void mm_put(MmStruct* mm) {
    if (!mm) {
        return;
    }
    const auto previous = mm->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        mm_destroy(mm);
    }
}

void mm_destroy(MmStruct* mm) {
    if (!mm) {
        return;
    }

    {
        sync::IrqLockGuard registry(g_spaces_lock);
        mm->registry_link.unlink();
    }
    // Remove all rmap references to `mm` BEFORE freeing page tables & MmStruct
    vmscan::rmap_remove_all_mm(mm);
    detail::discard_hugetlb_locked(*mm, 0, MINIOS_MM_USER_SPACE_END);
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
    mm->vma_index.clear();
#else
    mm->lookup_root = nullptr;
#endif

    while (!mm->vmas.empty()) {
        lib::ListHead* node = mm->vmas.pop_front();
        VmArea* vma = lib::container_of(node, &VmArea::link);
        // A failed fork can leave a partially cloned, unpublished space.
        close_shm_mapping(*vma, false);
        delete vma;
    }
    if (mm->page_table) {
        sv39::destroy_user_page_table(mm->page_table);
        mm->page_table = nullptr;
    }
    if (mm->group) {
        mm->group->change_mapped_pages(mm->mappings.mapped, false);
        mm->group->uncharge_memory(mm->rss_pages);
        proc::container::destroy_cgroup(mm->group);
    }
    delete mm;
}

static bool track_cloned_pages_locked(MmStruct& dst) {
    // 私有文件映射写时复制后也由匿名页回收器管理。
    for (lib::ListHead* cur = dst.vmas.next; cur != &dst.vmas; cur = cur->next) {
        VmArea* dvma = lib::container_of(cur, &VmArea::link);
        if (dvma->flags & MINIOS_MM_VMA_HUGETLB_MASK) {
            continue;
        }
        for (auto va = dvma->start; va < dvma->end; va += MINIOS_MM_PAGE_SIZE_BYTES) {
            va = sv39::next_populated(dst.page_table, va, dvma->end);
            if (va >= dvma->end) {
                break;
            }
            i32 level = 0;
            u64* pte = sv39::lookup_pte_raw(dst.page_table, va, &level);
            const auto base_page = pte && level == 0;
            if (base_page && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
                const auto pa = sv39::pte_to_pa(*pte);
                if (!(buddy::pa_to_page(pa)->flags & MINIOS_MM_PAGE_CACHE_MASK)) {
                    const auto tracked = vmscan::rmap_add(pa, &dst, va);
                    if (!tracked) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

MmStruct* mm_clone_cow(MmStruct* src, proc::Cgroup* placement) {
    lib::ScopedOwner<MmStruct, mm_destroy> dst(mm_create());
    if (!dst) {
        return nullptr;
    }
    {
        // 克隆期间不允许失效扫描越过尚未填充的新地址空间。
        sync::IrqLockGuard registry(g_spaces_lock);
        sync::IrqLockGuard g(src->lock);
        // A PR_SET_MM_MAP update can replace all three image components.
        // Sample the vector under the same lock as the layout and file.
        if (src->auxv) {
            dst->auxv.reset(src->auxv->clone());
            if (!dst->auxv) {
                return nullptr;
            }
        }
        dst->linux_abi = src->linux_abi;
        dst->mdwe_flags = src->inherited_mdwe_locked();
        dst->thp_disable_flags = src->thp_disable_flags;
        dst->layout = src->layout;
        fs::file_get(src->executable.get());
        dst->executable.reset(src->executable.get());
        dst->rss_pages = src->rss_pages;
        dst->mappings = src->mappings;
        // clone_user_cow splits every THP it visits, including on partial
        // failure. Only the parent can retain unsplit leaves.
        dst->mappings.mapped.thp_pages = 0;
        dst->mappings.peak_virtual_pages = dst->mappings.virtual_pages;
        dst->peak_rss_pages.store(dst->rss_pages);
        dst->hugetlb_pages.store(src->hugetlb_pages.load());
        dst->swap_pages = src->swap_pages;
        auto* const owner = placement ? placement : src->group;
        const auto charged = bind_memory_group(dst.get(), owner == proc::container::root_cgroup() ? nullptr : owner);
        if (!charged) {
            return nullptr;
        }

        // Clone all VMAs (including file backing metadata)
        for (lib::ListHead* cur = src->vmas.next; cur != &src->vmas; cur = cur->next) {
            VmArea* svma = lib::container_of(cur, &VmArea::link);
            auto* dvma = new VmArea();
            if (!dvma) {
                return nullptr;
            }
            dvma->start = svma->start;
            dvma->end = svma->end;
            dvma->flags = svma->flags;
            dvma->vm_inode = svma->vm_inode;
            dvma->shared_huge = svma->shared_huge;
            dvma->vm_pgoff = svma->vm_pgoff;
            dvma->anon_name_set = svma->anon_name_set;
            memcpy(dvma->anon_name, svma->anon_name, sizeof(dvma->anon_name));
            dvma->link.init();
            dst->vmas.push_back(&dvma->link);
            open_shm_mapping(*dvma);
        }

        sync::IrqLockGuard child_guard(dst->lock);
        usize splits = 0;
        const auto cloned = sv39::clone_user_cow(dst->page_table, src->page_table, splits);
        src->note_thp_splits_locked(splits);
        // 失败前也可能已写保护父页或拆分大页。返回父进程前不能留下可写的旧翻译。
        arch::smp::tlb_shootdown_mask(src->cpu_mask);
        if (!cloned) {
            return nullptr;
        }
        const auto tracked = track_cloned_pages_locked(*dst.get());
        if (!tracked) {
            return nullptr;
        }
    }
    return dst.release();
}

namespace {
constexpr u32 MINIOS_MM_VMA_PERMISSION_MASK =
    MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_EXEC_MASK;
constexpr vaddr_t MINIOS_MM_VMA_MAP_END =
    MINIOS_MM_USER_STACK_TOP - MINIOS_MM_USER_STACK_BYTES - MINIOS_MM_PAGE_SIZE_BYTES;
constexpr vaddr_t MINIOS_MM_VMA_STACK_GUARD_GAP_BYTES = 256ULL * MINIOS_MM_PAGE_SIZE_BYTES;

bool valid_permissions(u32 flags) {
    const auto readable = (flags & MINIOS_MM_VMA_READ_MASK) != 0;
    const auto executable = (flags & MINIOS_MM_VMA_EXEC_MASK) != 0;
    if (flags & MINIOS_MM_VMA_WRITE_MASK) {
        // Sv39 要求写页可读，课程禁止同时写入和执行。
        return readable && !executable;
    }
    return readable || executable || !(flags & (MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_EXEC_MASK));
}

bool valid_range(vaddr_t start, usize bytes) {
    if (start < MINIOS_MM_USER_SPACE_START || start >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (start != align_down_page(start)) {
        return false;
    }
    return bytes != 0 && bytes <= MINIOS_MM_USER_SPACE_END - start;
}

// vmas 按起点升序，不重叠。持有 mm->lock 才能保存或使用迭代位置。
VmArea* area_of(lib::ListHead* link) {
    return lib::container_of(link, &VmArea::link);
}

bool same_anon_name(const VmArea& left, const VmArea& right) {
    if (left.anon_name_set != right.anon_name_set) {
        return false;
    }
    if (!left.anon_name_set) {
        return true;
    }
    return strcmp(left.anon_name, right.anon_name) == 0;
}

bool mergeable(const VmArea& left, const VmArea& right) {
    if (left.flags & MINIOS_MM_VMA_HUGETLB_MASK) {
        return false;
    }
    if (left.end != right.start || left.flags != right.flags) {
        return false;
    }
    if (!same_anon_name(left, right)) {
        return false;
    }
    if (left.flags & MINIOS_MM_VMA_FILE_MASK) {
        return left.vm_inode == right.vm_inode &&
               left.vm_pgoff + ((left.end - left.start) >> MINIOS_MM_PAGE_OFFSET_BITS) == right.vm_pgoff;
    }
    return (left.flags & MINIOS_MM_VMA_ANON_MASK) != 0;
}

void merge_neighbors(MmStruct* mm) {
    auto* cur = mm->vmas.next;
    while (cur != &mm->vmas && cur->next != &mm->vmas) {
        auto* const left = area_of(cur);
        auto* const right = area_of(cur->next);
        if (mergeable(*left, *right)) {
            left->end = right->end;
            right->link.unlink();
            close_shm_mapping(*right, true);
            delete right;
        } else {
            cur = cur->next;
        }
    }
}

// 显式地址必须可用，不覆盖旧映射。自动分配从头找第一个能放下的空隙。
// 找到可用区间后才分配描述符，失败时不改变原地址空间。
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
void clear_index(MmStruct& mm) {
    mm.vma_index.clear();
}

void ensure_index(MmStruct* mm) {
    if (!mm->vma_index.empty()) {
        return;
    }
    for (auto* it = mm->vmas.next; it != &mm->vmas; it = it->next) {
        const auto inserted = mm->vma_index.insert(*area_of(it));
        KASSERT(inserted, "duplicate VMA index key");
    }
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    if (!mm->vmas.empty()) {
        ++mm->index_builds;
    }
#endif
}

// 定位第一个结束地址超过 hint 的区域。顺序构建只查链表两端，乱序时才启用索引。
lib::ListHead* insertion_position(MmStruct* mm, vaddr_t hint) {
    if (mm->vmas.empty()) {
        return mm->vmas.next;
    }
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    ++mm->insertion_visits;
#endif
    if (hint < area_of(mm->vmas.next)->end) {
        return mm->vmas.next;
    }
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    ++mm->insertion_visits;
#endif
    if (hint >= area_of(mm->vmas.prev)->end) {
        return &mm->vmas;
    }
    ensure_index(mm);
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    auto* const visits = &mm->insertion_visits;
#else
    auto* const visits = static_cast<usize*>(nullptr);
#endif
    auto* const floor = mm->vma_index.floor(hint, visits);
    if (floor != nullptr && floor->end > hint) {
        return &floor->link;
    }
    auto* const next = mm->vma_index.upper_bound(hint, visits);
    if (next != nullptr) {
        return &next->link;
    }
    return &mm->vmas;
}
#else
i32 height(const VmArea* node) {
    return node ? node->height : 0;
}
void update_height(VmArea& node) {
    const auto left = height(node.lower);
    const auto right = height(node.higher);
    node.height = static_cast<u8>(1 + (left > right ? left : right));
}

VmArea* rotate_left(VmArea* root) {
    auto* const pivot = root->higher;
    root->higher = pivot->lower;
    pivot->lower = root;
    update_height(*root);
    update_height(*pivot);
    return pivot;
}
VmArea* rotate_right(VmArea* root) {
    auto* const pivot = root->lower;
    root->lower = pivot->higher;
    pivot->higher = root;
    update_height(*root);
    update_height(*pivot);
    return pivot;
}

// 每层至多两次旋转，不移动链表节点，不分配额外内存。
VmArea* index_insert(VmArea* root, VmArea* node) {
    if (!root) {
        node->lower = nullptr;
        node->higher = nullptr;
        node->height = 1;
        return node;
    }
    if (node->start < root->start) {
        root->lower = index_insert(root->lower, node);
    } else {
        root->higher = index_insert(root->higher, node);
    }
    update_height(*root);
    const auto balance = height(root->lower) - height(root->higher);
    if (balance > 1) {
        if (node->start > root->lower->start) {
            root->lower = rotate_left(root->lower);
        }
        return rotate_right(root);
    }
    if (balance < -1) {
        if (node->start < root->higher->start) {
            root->higher = rotate_right(root->higher);
        }
        return rotate_left(root);
    }
    return root;
}

// 按中序读取已排序的链表，递归深度由地址空间页数的对数限定。
static VmArea* build_index(lib::ListHead*& next, usize count) {
    if (!count) {
        return nullptr;
    }
    auto* const left = build_index(next, count / 2);
    auto* const node = area_of(next);
    next = next->next;
    node->lower = left;
    node->higher = build_index(next, count - count / 2 - 1);
    update_height(*node);
    return node;
}

void clear_index(MmStruct& mm) {
    mm.lookup_root = nullptr;
}

void ensure_index(MmStruct* mm) {
    if (!mm->lookup_root) {
        usize count = 0;
        for (auto* it = mm->vmas.next; it != &mm->vmas; it = it->next) {
            ++count;
        }
        auto* next = mm->vmas.next;
        mm->lookup_root = build_index(next, count);
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
        ++mm->index_builds;
#endif
    }
}

// 定位第一个结束地址超过 hint 的区域。顺序构建只查链表两端，乱序时才启用索引。
lib::ListHead* insertion_position(MmStruct* mm, vaddr_t hint) {
    if (mm->vmas.empty()) {
        return mm->vmas.next;
    }
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    ++mm->insertion_visits;
#endif
    if (hint < area_of(mm->vmas.next)->end) {
        return mm->vmas.next;
    }
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    ++mm->insertion_visits;
#endif
    if (hint >= area_of(mm->vmas.prev)->end) {
        return &mm->vmas;
    }
    ensure_index(mm);
    auto* candidate = &mm->vmas;
    auto* node = mm->lookup_root;
    while (node) {
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
        ++mm->insertion_visits;
#endif
        if (node->end <= hint) {
            node = node->higher;
        } else {
            candidate = &node->link;
            node = node->lower;
        }
    }
    return candidate;
}
#endif

bool fits_before(const VmArea& next, vaddr_t start, usize bytes) {
    return next.start >= start && bytes <= next.start - start;
}

// 自动选址从低处复用空洞，显式地址冲突时不能改选另一处。
lib::ListHead* first_gap(MmStruct* mm, vaddr_t& start, usize bytes, usize alignment) {
    for (auto* pos = mm->vmas.next; pos != &mm->vmas; pos = pos->next) {
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
        ++mm->insertion_visits;
#endif
        const auto* const next = area_of(pos);
        if (next->end <= start) {
            continue;
        }
        if (fits_before(*next, start, bytes)) {
            return pos;
        }
        start = (next->end + alignment - 1) & ~(alignment - 1);
    }
    return &mm->vmas;
}

vaddr_t link_area_locked(MmStruct* mm, lib::ListHead* pos, VmArea* node, vaddr_t start, usize bytes);

vaddr_t insert_locked(MmStruct* mm, const VmArea& area, vaddr_t hint, usize bytes, usize alignment, vaddr_t limit) {
    auto start = hint ? hint : MINIOS_MM_USER_MMAP_BASE;
    lib::ListHead* pos = nullptr;
    if (hint) {
        pos = insertion_position(mm, hint);
        if (pos != &mm->vmas && !fits_before(*area_of(pos), hint, bytes)) {
            return 0;
        }
    } else {
        pos = first_gap(mm, start, bytes, alignment);
    }
    if (!valid_range(start, bytes)) {
        return 0;
    }
    if (start >= limit) {
        return 0;
    }
    if (bytes > limit - start) {
        return 0;
    }
    auto* const node = new VmArea(area);
    if (!node) {
        return 0;
    }
    return link_area_locked(mm, pos, node, start, bytes);
}

// All failure points precede this ownership transfer, including any
// splitting and removal of mappings displaced by MAP_FIXED.
vaddr_t link_area_locked(MmStruct* mm, lib::ListHead* pos, VmArea* node, vaddr_t start, usize bytes) {
    node->start = start;
    node->end = start + bytes;
    pos->push_back(&node->link);
    open_shm_mapping(*node);
    mm->mappings.change_range(node->flags, bytes, true);
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
    const auto index_active = !mm->vma_index.empty();
#endif
    // 插入只改变两条相邻边，无需重新扫描整张链表。
    auto* joined = node;
    bool inserted = true;
    if (node->link.prev != &mm->vmas) {
        auto* const left = area_of(node->link.prev);
        if (mergeable(*left, *node)) {
            left->end = node->end;
            node->link.unlink();
            close_shm_mapping(*node, true);
            delete node;
            joined = left;
            inserted = false;
        }
    }
    if (pos != &mm->vmas) {
        auto* const right = area_of(pos);
        if (mergeable(*joined, *right)) {
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
            if (index_active) {
                const auto removed = mm->vma_index.erase(right->start);
                KASSERT(removed == right, "VMA index erase mismatch");
            }
#else
            mm->lookup_root = nullptr;  // 即将释放索引中的已有节点。
#endif
            joined->end = right->end;
            right->link.unlink();
            close_shm_mapping(*right, true);
            delete right;
        }
    }
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
    if (inserted && index_active) {
        const auto inserted_index = mm->vma_index.insert(*joined);
        KASSERT(inserted_index, "duplicate VMA index key");
    }
#else
    if (inserted && mm->lookup_root) {
        mm->lookup_root = index_insert(mm->lookup_root, joined);
    }
#endif
    return start;
}

bool erase_locked(MmStruct* mm, vaddr_t start, vaddr_t end, RetiredMappings& retired);

vaddr_t map_area(MmStruct* mm, const VmArea& area, vaddr_t hint, usize length, usize alignment, bool fixed = false,
                 bool no_replace = false) {
    if (!mm) {
        return 0;
    }
    if (!length || length > MINIOS_MM_VMA_MAP_END) {
        return 0;
    }
    if (!valid_permissions(area.flags)) {
        return 0;
    }
    if (hint && hint < MINIOS_MM_USER_SPACE_START) {
        return 0;
    }
    if (hint >= MINIOS_MM_VMA_MAP_END) {
        return 0;
    }
    if (fixed || no_replace) {
        if (!hint || hint != align_down_page(hint)) {
            return 0;
        }
    }
    const auto bytes = (length + alignment - 1) & ~(alignment - 1);
    RetiredMappings retired;
    sync::IrqLockGuard guard(mm->lock);
    if (fixed) {
        if (no_replace || bytes > MINIOS_MM_VMA_MAP_END - hint) {
            return 0;
        }
        // Reserve the replacement before splitting or removing the old VMAs.
        lib::ScopedOwner<VmArea> node(new VmArea(area));
        if (!node || !erase_locked(mm, hint, hint + bytes, retired)) {
            return 0;
        }
        return link_area_locked(mm, insertion_position(mm, hint), node.release(), hint, bytes);
    }
    return insert_locked(mm, area, align_down_page(hint), bytes, alignment, MINIOS_MM_VMA_MAP_END);
}

void unmap_range_locked(MmStruct* mm, vaddr_t start, vaddr_t end, const VmArea* whole_area = nullptr) {
    // 在旧翻译从相关 CPU 失效之前不能把物理页交还分配器。
    for (auto va = start; (va = sv39::next_populated(mm->page_table, va, end)) < end;) {
        i32 level = 0;
        auto* const pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
        KASSERT(pte != nullptr, "populated PTE disappeared");
        const auto old = *pte;
        *pte = 0;
        const auto bytes = level == 1 ? sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES : MINIOS_MM_PAGE_SIZE_BYTES;
        if (sv39::is_swap_pte(old)) {
            vmscan::swap_free_slot(sv39::swap_pte_slot(old));
            if (mm->swap_pages) {
                --mm->swap_pages;
            }
        } else {
            arch::smp::tlb_shootdown_mask(mm->cpu_mask, va, bytes);
            const auto pa = sv39::pte_to_pa(old);
            if (level == 1) {
                if (buddy::pa_to_page(pa)->is_hugetlb()) {
                    mm->hugetlb_pages.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
                    buddy::put_huge_page(pa);
                    va += bytes;
                    continue;
                }
                mm->change_thp_locked(1, false);
                for (usize offset = 0; offset < bytes; offset += MINIOS_MM_PAGE_SIZE_BYTES) {
                    vmscan::rmap_remove(pa + offset, mm, va + offset);
                }
                buddy::put_huge_page(pa);
            } else {
                if (buddy::pa_to_page(pa)->flags & MINIOS_MM_PAGE_CACHE_MASK) {
                    const auto* const area = whole_area ? whole_area : mm_find_vma(mm, va);
                    KASSERT(area, "cache page without a mapping");
                    mm->change_cache_mapping_locked(area->flags, false);
                }
                vmscan::rmap_remove(pa, mm, va);
                buddy::put_page(pa);
            }
            const auto pages = bytes >> MINIOS_MM_PAGE_OFFSET_BITS;
            if (mm->group) {
                mm->group->uncharge_memory(pages);
            }
            mm->rss_pages = mm->rss_pages >= pages ? mm->rss_pages - pages : 0;
        }
        va += bytes;
    }
}

bool prepare_boundary(MmStruct* mm, vaddr_t va) {
    if (align_down_mega(va) == va) {
        return true;
    }
    const auto* const area = mm_find_vma(mm, va);
    if (area && (area->flags & MINIOS_MM_VMA_HUGETLB_MASK)) {
        return false;
    }
    i32 level = 0;
    auto* const pte = sv39::lookup_pte_raw(mm->page_table, va, &level);
    if (!pte) {
        return true;
    }
    if (level != 1) {
        return true;
    }
    if (!sv39::pte_is_leaf(*pte)) {
        return true;
    }
    if (!sv39::split_huge_page(mm->page_table, va)) {
        return false;
    }
    mm->note_thp_splits_locked();
    arch::smp::tlb_shootdown_mask(mm->cpu_mask, align_down_mega(va), sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
    return true;
}

// 一个范围最多切开两条边界。先备齐两份描述符再改链表，避免内存不足时只改一半。
void split_area(VmArea* left, vaddr_t boundary, VmArea* right) {
    right->start = boundary;
    right->end = left->end;
    right->flags = left->flags;
    right->vm_inode = left->vm_inode;
    right->shared_huge = left->shared_huge;
    right->anon_name_set = left->anon_name_set;
    memcpy(right->anon_name, left->anon_name, sizeof(right->anon_name));
    if (left->flags & (MINIOS_MM_VMA_FILE_MASK | MINIOS_MM_VMA_IMAGE_MASK)) {
        right->vm_pgoff = left->vm_pgoff + ((boundary - left->start) >> MINIOS_MM_PAGE_OFFSET_BITS);
    }
    left->end = boundary;
    left->link.push_front(&right->link);
    open_shm_mapping(*right);
}

bool prepare_boundaries(MmStruct* mm, vaddr_t start, vaddr_t end) {
    if (!prepare_boundary(mm, start)) {
        return false;
    }
    return prepare_boundary(mm, end);
}

bool isolate_locked(MmStruct* mm, vaddr_t start, vaddr_t end) {
    auto* const first = mm_find_vma(mm, start);
    auto* const last = mm_find_vma(mm, end - 1);
    const bool cut_left = first && first->start < start;
    const bool cut_right = last && last->end > end;
    VmArea* left = nullptr;
    VmArea* right = nullptr;
    if (cut_left) {
        left = new VmArea();
        if (!left) {
            return false;
        }
    }
    if (cut_right) {
        right = new VmArea();
        if (!right) {
            delete left;
            return false;
        }
    }
    if (!prepare_boundaries(mm, start, end)) {
        delete left;
        delete right;
        return false;
    }
    // 先切右边，让两条边界落在同一 VMA 的情况也保留原 first。
    clear_index(*mm);
    if (right) {
        split_area(last, end, right);
    }
    if (left) {
        split_area(first, start, left);
    }
    return true;
}

bool erase_locked(MmStruct* mm, vaddr_t start, vaddr_t end, RetiredMappings& retired) {
    if (!isolate_locked(mm, start, end)) {
        return false;
    }
    detail::discard_hugetlb_locked(*mm, start, end);
    unmap_range_locked(mm, start, end);
    // Looking up cache pages during unmap may have rebuilt the index.
    clear_index(*mm);
    auto* cur = mm->vmas.next;
    while (cur != &mm->vmas) {
        auto* const vma = area_of(cur);
        cur = cur->next;
        if (vma->start >= start && vma->end <= end) {
            retired.remove_locked(*mm, *vma);
        }
    }
    return true;
}
}  // namespace

static void discard_cache_translations(MmStruct* space, const VmArea& area) {
    auto va = area.start;
    while (va < area.end) {
        va = sv39::next_populated(space->page_table, va, area.end);
        if (va >= area.end) {
            break;
        }
        const auto* const entry = sv39::lookup_pte_raw(space->page_table, va);
        if (entry && (*entry & sv39::MINIOS_MM_PTE_VALID_MASK)) {
            const auto pa = sv39::pte_to_pa(*entry);
            if (buddy::pa_to_page(pa)->flags & MINIOS_MM_PAGE_CACHE_MASK) {
                unmap_range_locked(space, va, va + MINIOS_MM_PAGE_SIZE_BYTES);
            }
        }
        va += MINIOS_MM_PAGE_SIZE_BYTES;
    }
}

static void protect_alias(MmStruct& space, const VmArea& area, u64 index, paddr_t pa) {
    if (!(area.flags & MINIOS_MM_VMA_SHARED_MASK) || index < area.vm_pgoff) {
        return;
    }
    const auto offset = index - area.vm_pgoff;
    if (offset >= ((area.end - area.start) >> MINIOS_MM_PAGE_OFFSET_BITS)) {
        return;
    }
    const auto va = area.start + (offset << MINIOS_MM_PAGE_OFFSET_BITS);
    auto* const pte = sv39::lookup_pte_raw(space.page_table, va);
    if (!pte || !(*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
        return;
    }
    if (sv39::pte_to_pa(*pte) != pa || !(*pte & sv39::MINIOS_MM_PTE_WRITE_MASK)) {
        return;
    }
    *pte &= ~(sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_DIRTY_MASK);
    arch::smp::tlb_shootdown_mask(space.cpu_mask, va, MINIOS_MM_PAGE_SIZE_BYTES);
}

void protect_cached_page(fs::Inode* inode, u64 page_index, paddr_t pa) {
    sync::IrqLockGuard registry(g_spaces_lock);
    for (auto* link = g_spaces.next; link != &g_spaces; link = link->next) {
        auto* const space = lib::container_of(link, &MmStruct::registry_link);
        sync::IrqLockGuard guard(space->lock);
        for (auto* it = space->vmas.next; it != &space->vmas; it = it->next) {
            const auto* const area = area_of(it);
            if (area->vm_inode.get() == inode) {
                protect_alias(*space, *area, page_index, pa);
            }
        }
    }
}

void detail::invalidate_huge_mappings(fs::Inode& inode, u64 first, u64 end) {
    sync::IrqLockGuard registry(g_spaces_lock);
    for (auto* link = g_spaces.next; link != &g_spaces; link = link->next) {
        auto* const space = lib::container_of(link, &MmStruct::registry_link);
        sync::IrqLockGuard guard(space->lock);
        for (auto* it = space->vmas.next; it != &space->vmas; it = it->next) {
            const auto* const area = area_of(it);
            if (area->vm_inode.get() != &inode) {
                continue;
            }
            const auto offset = area->vm_pgoff * MINIOS_MM_PAGE_SIZE_BYTES;
            const auto limit = offset + (area->end - area->start);
            if (first >= limit || end <= offset) {
                continue;
            }
            const auto from = first > offset ? area->start + (first - offset) : area->start;
            const auto to = end < limit ? area->start + (end - offset) : area->end;
            if (end == UINT64_MAX) {
                discard_hugetlb_locked(*space, from, to);
            }
            unmap_range_locked(space, from, to);
        }
    }
}

void unmap_cached_pages(fs::Inode* inode) {
    // 最后一次 inode_put 可在释放 VMA 时触发，此时没有映射，不能重入地址空间锁。
    if (!inode->refcount.load()) {
        return;
    }
    sync::IrqLockGuard registry(g_spaces_lock);
    for (auto* link = g_spaces.next; link != &g_spaces; link = link->next) {
        auto* const space = lib::container_of(link, &MmStruct::registry_link);
        sync::IrqLockGuard guard(space->lock);
        for (auto* it = space->vmas.next; it != &space->vmas; it = it->next) {
            const auto* const area = area_of(it);
            if (area->vm_inode.get() == inode) {
                discard_cache_translations(space, *area);
            }
        }
    }
}

bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags, u64 image_page) {
    if (!mm) {
        return false;
    }
    if (start >= end) {
        return false;
    }
    if (end > MINIOS_MM_USER_STACK_TOP) {
        return false;
    }
    if (!valid_permissions(flags)) {
        return false;
    }
    VmArea area{};
    area.flags = flags;
    area.vm_pgoff = image_page;
    start = align_down_page(start);
    if (start < MINIOS_MM_USER_SPACE_START) {
        return false;
    }
    sync::IrqLockGuard guard(mm->lock);
    return insert_locked(mm, area, start, align_up_page(end) - start, MINIOS_MM_PAGE_SIZE_BYTES,
                         MINIOS_MM_USER_STACK_TOP) != 0;
}

VmArea* mm_find_vma(MmStruct* mm, vaddr_t va) {
    ensure_index(mm);
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
    auto* const candidate = mm->vma_index.floor(va);
    if (candidate != nullptr && va < candidate->end) {
        return candidate;
    }
    return nullptr;
#else
    auto* node = mm->lookup_root;
    while (node) {
        if (va < node->start) {
            node = node->lower;
        } else if (va >= node->end) {
            node = node->higher;
        } else {
            return node;
        }
    }
    return nullptr;
#endif
}

VmArea* mm_find_or_grow_vma_locked(MmStruct* mm, vaddr_t page_va) {
    auto* const existing = mm_find_vma(mm, page_va);
    if (existing) {
        return existing;
    }
    for (auto* it = mm->vmas.next; it != &mm->vmas; it = it->next) {
        auto* const candidate = area_of(it);
        if (candidate->start <= page_va) {
            continue;
        }
        if (!(candidate->flags & MINIOS_MM_VMA_GROWSDOWN_MASK)) {
            return nullptr;
        }
        if (page_va < MINIOS_MM_USER_SPACE_START) {
            return nullptr;
        }
        if (it->prev != &mm->vmas) {
            const auto* const previous = area_of(it->prev);
            const auto accessible =
                (previous->flags & (MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_EXEC_MASK)) != 0;
            const auto growsdown = (previous->flags & MINIOS_MM_VMA_GROWSDOWN_MASK) != 0;
            if (accessible && !growsdown) {
                if (previous->end > page_va) {
                    return nullptr;
                }
                if (page_va - previous->end < MINIOS_MM_VMA_STACK_GUARD_GAP_BYTES) {
                    return nullptr;
                }
            }
        }
        clear_index(*mm);
        mm->mappings.change_range(candidate->flags, candidate->start - page_va, true);
        candidate->start = page_va;
        return candidate;
    }
    return nullptr;
}

i64 mm_set_vma_anon_name(MmStruct* mm, vaddr_t start, usize length, const char* name) {
    if (!mm) {
        return MINIOS_MM_VMA_ANON_NAME_ENOMEM_CODE;
    }
    if (!length) {
        return 0;
    }
    const auto end = start + length;
    if (end <= start) {
        return MINIOS_MM_VMA_ANON_NAME_ENOMEM_CODE;
    }
    sync::IrqLockGuard guard(mm->lock);
    auto covered = start;
    for (auto* it = mm->vmas.next; it != &mm->vmas && covered < end; it = it->next) {
        const auto* const area = area_of(it);
        if (area->end <= covered) {
            continue;
        }
        if (area->start > covered) {
            return MINIOS_MM_VMA_ANON_NAME_ENOMEM_CODE;
        }
        if (area->flags & MINIOS_MM_VMA_FILE_MASK) {
            return MINIOS_MM_VMA_ANON_NAME_EBADF_CODE;
        }
        if (!(area->flags & MINIOS_MM_VMA_ANON_MASK)) {
            return MINIOS_MM_VMA_ANON_NAME_EBADF_CODE;
        }
        covered = area->end > covered ? area->end : covered;
    }
    if (covered < end) {
        return MINIOS_MM_VMA_ANON_NAME_ENOMEM_CODE;
    }
    if (!isolate_locked(mm, start, end)) {
        return MINIOS_MM_VMA_ANON_NAME_ENOMEM_CODE;
    }
    for (auto* it = mm->vmas.next; it != &mm->vmas; it = it->next) {
        auto* const area = area_of(it);
        if (area->start < start || area->end > end) {
            continue;
        }
        area->anon_name_set = name != nullptr;
        if (!name) {
            area->anon_name[0] = '\0';
            continue;
        }
        const auto bytes = strlen(name);
        if (bytes >= MINIOS_MM_VMA_ANON_NAME_BYTES) {
            return MINIOS_MM_VMA_ANON_NAME_EBADF_CODE;
        }
        memcpy(area->anon_name, name, bytes + 1);
    }
    return 0;
}

vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags, bool fixed, bool no_replace,
                     bool growsdown) {
    VmArea area{};
    area.flags = (prot_flags & (MINIOS_MM_VMA_PERMISSION_MASK | MINIOS_MM_VMA_SHARED_MASK)) | MINIOS_MM_VMA_ANON_MASK;
    if (growsdown) {
        area.flags |= MINIOS_MM_VMA_GROWSDOWN_MASK;
    }
    return map_area(mm, area, hint, length, MINIOS_MM_PAGE_SIZE_BYTES, fixed, no_replace);
}

bool mm_munmap(MmStruct* mm, vaddr_t start, usize length) {
    if (!mm || !valid_range(start, length)) {
        return false;
    }
    RetiredMappings retired;
    sync::IrqLockGuard guard(mm->lock);
    return erase_locked(mm, start, align_up_page(start + length), retired);
}

bool mm_madvise_dontneed(MmStruct* mm, vaddr_t start, usize length) {
    if (!mm) {
        return false;
    }
    if (!length) {
        return true;
    }
    if (start < MINIOS_MM_USER_SPACE_START || start >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (length > MINIOS_MM_USER_SPACE_END - start) {
        return false;
    }
    const auto end = align_up_page(start + length);
    sync::IrqLockGuard guard(mm->lock);
    auto covered = start;
    for (auto* cur = mm->vmas.next; cur != &mm->vmas && covered < end; cur = cur->next) {
        const auto* const area = area_of(cur);
        if (area->end <= covered) {
            continue;
        }
        if (area->start > covered) {
            return false;
        }
        covered = area->end > covered ? area->end : covered;
    }
    if (covered < end || !prepare_boundaries(mm, start, end)) {
        return false;
    }
    unmap_range_locked(mm, start, end);
    return true;
}

bool mm_madvise_hugepage(MmStruct* mm, vaddr_t start, usize length, bool enabled) {
    if (!mm) {
        return false;
    }
    if (!length) {
        return true;
    }
    if (start < MINIOS_MM_USER_SPACE_START || start >= MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (length > MINIOS_MM_USER_SPACE_END - start) {
        return false;
    }
    const auto end = align_up_page(start + length);
    sync::IrqLockGuard guard(mm->lock);
    auto covered = start;
    for (auto* cur = mm->vmas.next; cur != &mm->vmas && covered < end; cur = cur->next) {
        const auto* const area = area_of(cur);
        if (area->end <= covered) {
            continue;
        }
        if (area->start > covered || (area->flags & MINIOS_MM_VMA_HUGETLB_MASK)) {
            return false;
        }
        covered = area->end > covered ? area->end : covered;
    }
    if (covered < end) {
        return false;
    }
    if (!isolate_locked(mm, start, end)) {
        return false;
    }
    for (auto* cur = mm->vmas.next; cur != &mm->vmas; cur = cur->next) {
        auto* const area = area_of(cur);
        if (area->start < start || area->end > end) {
            continue;
        }
        if (enabled) {
            area->flags |= MINIOS_MM_VMA_HUGEPAGE_MASK;
        } else {
            area->flags &= ~MINIOS_MM_VMA_HUGEPAGE_MASK;
        }
        auto* const inode = area->vm_inode.get();
        if (inode) {
            inode->hugepage_advised.store(enabled, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        }
    }
    return true;
}

bool mm_range_overlaps(MmStruct* mm, vaddr_t start, usize length) {
    if (!mm || !valid_range(start, length)) {
        return true;
    }
    const auto end = align_up_page(start + length);
    sync::IrqLockGuard guard(mm->lock);
    for (auto* cur = mm->vmas.next; cur != &mm->vmas; cur = cur->next) {
        const auto* const area = area_of(cur);
        if (area->start < end && area->end > start) {
            return true;
        }
    }
    return false;
}

namespace {
// Zero is outside user space and selects all attachments on exit or exec.
bool detach_shm(MmStruct* mm, vaddr_t start) {
    RetiredMappings retired;
    const fs::Inode* detached_inode = nullptr;
    sync::IrqLockGuard guard(mm->lock);
    // A surviving fragment can identify its original base even if the first
    // page has been unmapped. Never span holes, aliases or a replacement VMA.
    auto* cur = mm->vmas.next;
    while (cur != &mm->vmas) {
        auto* const area = area_of(cur);
        cur = cur->next;
        const auto* const inode = area->vm_inode.get();
        if (!inode || !inode->shm_owner) {
            continue;
        }
        const auto matches =
            area->start >= start && area->vm_pgoff == ((area->start - start) >> MINIOS_MM_PAGE_OFFSET_BITS);
        if (start && !matches) {
            continue;
        }
        if (!detached_inode) {
            detached_inode = inode;
            clear_index(*mm);
        }
        if (!start || inode == detached_inode) {
            unmap_range_locked(mm, area->start, area->end, area);
            retired.remove_locked(*mm, *area);
        }
    }
    return detached_inode != nullptr;
}
}  // namespace

bool mm_detach_shm_mapping(MmStruct* mm, vaddr_t start) {
    if (!mm || !valid_range(start, MINIOS_MM_PAGE_SIZE_BYTES)) {
        return false;
    }
    return detach_shm(mm, start);
}

void mm_leave_process(MmStruct& space) {
    const auto previous = space.live_processes.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    KASSERT(previous, "address space owner underflow");
    if (previous == 1) {
        (void)detach_shm(&space, 0);
    }
}

bool mm_range_mapped(MmStruct* mm, vaddr_t start, usize length) {
    if (!mm || !valid_range(start, length)) {
        return false;
    }
    const auto end = align_up_page(start + length);
    sync::IrqLockGuard guard(mm->lock);
    auto covered = start;
    for (auto* cur = mm->vmas.next; cur != &mm->vmas && covered < end; cur = cur->next) {
        const auto* const area = area_of(cur);
        if (area->start > covered) {
            return false;
        }
        if (area->end > covered) {
            covered = area->end;
        }
    }
    return covered >= end;
}

vaddr_t mm_mmap_file(MmStruct* mm, fs::File* file, u64 file_offset, usize length, u32 prot_flags, bool shared,
                     vaddr_t hint, bool fixed, bool no_replace) {
    if (!file) {
        return 0;
    }
    if (!file->inode) {
        return 0;
    }
    const auto* const ino = file->inode;
    if (ino->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return 0;
    }
    if (!ino->iops || !ino->iops->read_page) {
        return 0;
    }
    if (file->flags & fs::MINIOS_FS_OPEN_WRONLY_MODE) {
        return 0;
    }
    const auto writable = ino->iops->write_page && (file->flags & fs::MINIOS_FS_OPEN_RDWR_MODE);
    // The segment's internal file is always RDWR. SHM_RDONLY is a ceiling
    // on this attachment, including all of its future VMA fragments.
    const auto readonly_attach = ino->shm_segment && !(prot_flags & MINIOS_MM_VMA_WRITE_MASK);
    const auto readonly_shared = shared && (!writable || readonly_attach);
    if (readonly_shared && (prot_flags & MINIOS_MM_VMA_WRITE_MASK)) {
        return 0;
    }
    if (file_offset > ino->max_bytes || length > ino->max_bytes - file_offset) {
        return 0;
    }
    if (file_offset != align_down_page(file_offset)) {
        return 0;
    }
    if (length > ~0ULL - file_offset) {
        return 0;
    }
    VmArea area{};
    area.flags = (prot_flags & MINIOS_MM_VMA_PERMISSION_MASK) | MINIOS_MM_VMA_FILE_MASK |
                 (shared ? MINIOS_MM_VMA_SHARED_MASK : 0U);
    constexpr char MINIOS_MM_VMA_SHMEM_TYPE[] = "tmpfs";
    const auto tmpfs = ino->sb && !strcmp(ino->sb->fs_type, MINIOS_MM_VMA_SHMEM_TYPE);
    if (ino->shm_segment || tmpfs) {
        area.flags |= MINIOS_MM_VMA_SHMEM_MASK;
    }
    if (readonly_shared) {
        area.flags |= MINIOS_MM_VMA_READONLY_SHARED_MASK;
    }
    const auto restricted_shm = ino->shm_segment && !(prot_flags & MINIOS_MM_VMA_EXEC_MASK);
    if (restricted_shm || fs::mount_noexec(*ino)) {
        area.flags |= MINIOS_MM_VMA_NOEXEC_MASK;
    }
    area.vm_inode = MappedInode(file->inode);
    auto* const file_path = new char[abi::MINIOS_ABI_FILE_PATH_BYTES]();
    if (file_path) {
        if (file->dentry &&
            fs::get_dentry_path(file->dentry.get(), file_path, abi::MINIOS_ABI_FILE_PATH_BYTES, file->mount.id)) {
            area.vm_inode.set_path(file_path);
        }
        delete[] file_path;
    }
    area.vm_pgoff = file_offset >> MINIOS_MM_PAGE_OFFSET_BITS;
    return map_area(mm, area, hint, length, MINIOS_MM_PAGE_SIZE_BYTES, fixed, no_replace);
}

vaddr_t mm_mmap_huge(MmStruct* mm, usize length, u32 prot_flags) {
    VmArea area{};
    area.flags = (prot_flags & MINIOS_MM_VMA_PERMISSION_MASK) | MINIOS_MM_VMA_ANON_MASK | MINIOS_MM_VMA_HUGEPAGE_MASK;
    return map_area(mm, area, 0, length, sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES);
}

namespace {
constexpr i64 MINIOS_MM_HUGETLB_MAP_INVALID = -22;
constexpr i64 MINIOS_MM_HUGETLB_MAP_CONFLICT = -17;
constexpr i64 MINIOS_MM_HUGETLB_MAP_NO_MEMORY = -12;

i64 huge_address_locked(MmStruct& space, const HugeMapRequest& request, usize bytes) {
    using enum HugePlacement;
    const auto fixed = request.placement != MINIOS_MM_HUGETLB_PLACEMENT_HINT;
    const auto address = request.address;
    if (fixed && (!address || address != align_down_mega(address))) {
        return MINIOS_MM_HUGETLB_MAP_INVALID;
    }
    constexpr auto MINIOS_MM_HUGETLB_MAP_ALIGNMENT = sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    const auto last = MINIOS_MM_VMA_MAP_END - bytes;
    if (address && address <= last) {
        const auto aligned = align_down_mega(address + MINIOS_MM_HUGETLB_MAP_ALIGNMENT - 1);
        if (aligned <= last) {
            auto* const pos = insertion_position(&space, aligned);
            if (pos == &space.vmas || fits_before(*area_of(pos), aligned, bytes)) {
                return static_cast<i64>(aligned);
            }
            if (fixed) {
                return request.placement == MINIOS_MM_HUGETLB_PLACEMENT_REPLACE ? static_cast<i64>(aligned)
                                                                                : MINIOS_MM_HUGETLB_MAP_CONFLICT;
            }
        }
    }
    if (fixed) {
        return MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
    }
    auto start = MINIOS_MM_USER_MMAP_BASE;
    (void)first_gap(&space, start, bytes, MINIOS_MM_HUGETLB_MAP_ALIGNMENT);
    return start <= last ? static_cast<i64>(start) : MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
}
}  // namespace

i64 mm_mmap_hugetlb(MmStruct& space, const HugeMapRequest& request) {
    constexpr auto MINIOS_MM_VMA_HUGETLB_BYTES = sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES;
    if (!request.length || !valid_permissions(request.prot_flags)) {
        return MINIOS_MM_HUGETLB_MAP_INVALID;
    }
    if (request.length > align_down_mega(MINIOS_MM_VMA_MAP_END)) {
        return MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
    }
    const auto bytes = align_down_mega(request.length + MINIOS_MM_VMA_HUGETLB_BYTES - 1);
    RetiredMappings retired;
    sync::IrqLockGuard guard(space.lock);
    const auto selected = huge_address_locked(space, request, bytes);
    if (selected < 0) {
        return selected;
    }
    const auto start = static_cast<vaddr_t>(selected);
    lib::ScopedOwner<VmArea> area(new VmArea{});
    if (!area) {
        return MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
    }
    area->flags =
        (request.prot_flags & MINIOS_MM_VMA_PERMISSION_MASK) | MINIOS_MM_VMA_ANON_MASK | MINIOS_MM_VMA_HUGETLB_MASK;
    if (request.file) {
        auto* const inode = request.file->inode;
        const auto* const backing = inode ? fs::detail::hugetlb_storage(*inode) : nullptr;
        if (!backing || request.offset != align_down_mega(request.offset)) {
            return MINIOS_MM_HUGETLB_MAP_INVALID;
        }
        if (request.offset > inode->size || bytes > inode->size - request.offset) {
            return MINIOS_MM_HUGETLB_MAP_INVALID;
        }
        area->vm_inode = MappedInode(inode);
        area->vm_inode.set_path(request.path);
        area->vm_pgoff = request.offset >> MINIOS_MM_PAGE_OFFSET_BITS;
        area->flags = (area->flags & ~MINIOS_MM_VMA_ANON_MASK) | MINIOS_MM_VMA_FILE_MASK;
        area->shared_huge = *backing;
        const auto readonly = !(request.file->flags & fs::MINIOS_FS_OPEN_RDWR_MODE) || fs::mount_readonly(*inode);
        if (request.shared && readonly) {
            area->flags |= MINIOS_MM_VMA_READONLY_SHARED_MASK;
        }
        if (fs::mount_noexec(*inode)) {
            area->flags |= MINIOS_MM_VMA_NOEXEC_MASK;
        }
    } else if (request.shared && !area->shared_huge.create()) {
        return MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
    }
    if (request.shared) {
        area->flags |= MINIOS_MM_VMA_SHARED_MASK;
    }
    detail::HugeReservations reservations;
    auto* const shared = request.shared ? area->shared_huge.get() : nullptr;
    const auto base = request.file && shared ? request.offset : start;
    if (request.reserve && !reservations.prepare(space, base, base + bytes, area->shared_huge.get(), request.shared)) {
        return MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
    }
    if (request.placement == HugePlacement::MINIOS_MM_HUGETLB_PLACEMENT_REPLACE &&
        !erase_locked(&space, start, start + bytes, retired)) {
        return MINIOS_MM_HUGETLB_MAP_NO_MEMORY;
    }
    auto* const pos = insertion_position(&space, start);
    reservations.commit(space, shared);
    return static_cast<i64>(link_area_locked(&space, pos, area.release(), start, bytes));
}

namespace {
void change_leaf_permissions(MmStruct& space, const VmArea& area, u32 prot) {
    for (auto va = area.start; (va = sv39::next_populated(space.page_table, va, area.end)) < area.end;) {
        i32 level = 0;
        auto* const pte = sv39::lookup_pte_raw(space.page_table, va, &level);
        if (pte && (*pte & sv39::MINIOS_MM_PTE_VALID_MASK)) {
            auto flags = detail::vma_to_pte_flags(prot);
            // Keep the first write fault for shared files and COW pages.
            const auto file_trap = level == 0 && (*pte & sv39::MINIOS_MM_PTE_SHARED_FILE_MASK);
            if (file_trap || (*pte & sv39::MINIOS_MM_PTE_COW_MASK)) {
                flags &= ~sv39::MINIOS_MM_PTE_WRITE_MASK;
            }
            *pte = (*pte &
                    ~(sv39::MINIOS_MM_PTE_READ_MASK | sv39::MINIOS_MM_PTE_WRITE_MASK | sv39::MINIOS_MM_PTE_EXEC_MASK)) |
                   flags;
        }
        va += level == 1 ? sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES : MINIOS_MM_PAGE_SIZE_BYTES;
    }
}
}  // namespace

bool mm_mprotect(MmStruct* mm, vaddr_t start, usize length, u32 new_prot, bool* policy_denied, bool read_implies_exec) {
    if (policy_denied) {
        *policy_denied = false;
    }
    if (!mm) {
        return false;
    }
    if (!valid_range(start, length)) {
        return false;
    }
    const auto end = align_up_page(start + length);
    const auto requested = new_prot & MINIOS_MM_VMA_PERMISSION_MASK;
    const auto imply_exec = read_implies_exec && (requested & MINIOS_MM_VMA_READ_MASK);
    const auto effective = [&](const VmArea& area) {
        return imply_exec && !(area.flags & MINIOS_MM_VMA_NOEXEC_MASK) ? requested | MINIOS_MM_VMA_EXEC_MASK
                                                                       : requested;
    };
    sync::IrqLockGuard guard(mm->lock);
    const auto mdwe = (mm->mdwe_flags & MINIOS_MM_MDWE_REFUSE_EXEC_GAIN) != 0;
    if (!valid_permissions(new_prot)) {
        if (policy_denied && (mdwe && (requested & MINIOS_MM_VMA_EXEC_MASK))) {
            *policy_denied = true;
        }
        return false;
    }
    // 整段必须已映射，跨空洞时保留原权限。
    auto covered = start;
    for (auto* cur = mm->vmas.next; cur != &mm->vmas && covered < end; cur = cur->next) {
        const auto* const area = area_of(cur);
        if (area->start > covered) {
            return false;
        }
        if (area->end > covered) {
            const auto prot = effective(*area);
            const auto gains_exec = (prot & MINIOS_MM_VMA_EXEC_MASK) && !(area->flags & MINIOS_MM_VMA_EXEC_MASK);
            if (!valid_permissions(prot) || (mdwe && gains_exec)) {
                if (policy_denied) {
                    *policy_denied = true;
                }
                return false;
            }
            const auto deny_exec = (prot & MINIOS_MM_VMA_EXEC_MASK) && (area->flags & MINIOS_MM_VMA_NOEXEC_MASK);
            const auto deny_write =
                (prot & MINIOS_MM_VMA_WRITE_MASK) && (area->flags & MINIOS_MM_VMA_READONLY_SHARED_MASK);
            if (deny_exec || deny_write) {
                if (policy_denied) {
                    *policy_denied = true;
                }
                return false;
            }
            covered = area->end;
        }
    }
    if (covered < end) {
        return false;
    }
    if (!isolate_locked(mm, start, end)) {
        return false;
    }
    for (auto* cur = mm->vmas.next; cur != &mm->vmas; cur = cur->next) {
        auto* const area = area_of(cur);
        if (area->start >= start && area->end <= end) {
            const auto prot = effective(*area);
            mm->mappings.change_range(area->flags, area->end - area->start, false);
            area->flags = (area->flags & ~MINIOS_MM_VMA_PERMISSION_MASK) | prot;
            mm->mappings.change_range(area->flags, area->end - area->start, true);
            change_leaf_permissions(*mm, *area, prot);
        }
    }
    merge_neighbors(mm);
    ++mm->mprotect_calls;
    vmscan::note_mprotect();
    arch::smp::tlb_shootdown_mask(mm->cpu_mask, start, end - start);
    return true;
}

bool MmStruct::executable_mapped_locked() const {
    if (!this->executable) {
        return false;
    }
    for (auto* link = this->vmas.next; link != &this->vmas; link = link->next) {
        const auto* const area = area_of(link);
        if ((area->flags & MINIOS_MM_VMA_IMAGE_MASK) || area->vm_inode.get() == this->executable->inode) {
            return true;
        }
    }
    return false;
}

bool ImageLayout::valid() const {
    const auto in_range = [](vaddr_t value) {
        return value >= MINIOS_MM_USER_SPACE_START && value < MINIOS_MM_USER_SPACE_END;
    };
    const auto interval = [&](vaddr_t start, vaddr_t end) {
        const auto bounded = in_range(start) && in_range(end);
        return bounded && start <= end;
    };
    if (!interval(this->start_code, this->end_code) || this->start_code == this->end_code) {
        return false;
    }
    if (!interval(this->start_data, this->end_data) || !in_range(this->start_stack)) {
        return false;
    }
    // brk() can erase mappings when shrinking. Keep its entire range below
    // the fixed stack guard even when a checkpoint supplies the endpoints.
    if (!interval(this->start_brk, this->brk) || this->brk >= MINIOS_MM_VMA_MAP_END) {
        return false;
    }
    return interval(this->arg_start, this->arg_end) && interval(this->env_start, this->env_end);
}

vaddr_t mm_brk(MmStruct* mm, vaddr_t new_brk) {
    if (!mm) {
        return 0;
    }
    RetiredMappings retired;
    sync::IrqLockGuard guard(mm->lock);
    auto& layout = mm->layout;
    if (new_brk < layout.start_brk || new_brk >= MINIOS_MM_VMA_MAP_END) {
        return layout.brk;
    }
    const auto old_end = align_up_page(layout.brk);
    const auto new_end = align_up_page(new_brk);
    if (new_end > old_end) {
        VmArea heap{};
        heap.flags = MINIOS_MM_VMA_READ_MASK | MINIOS_MM_VMA_WRITE_MASK | MINIOS_MM_VMA_ANON_MASK;
        if (!insert_locked(mm, heap, old_end, new_end - old_end, MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_MM_VMA_MAP_END)) {
            return layout.brk;
        }
    } else if (new_end < old_end) {
        if (!erase_locked(mm, new_end, old_end, retired)) {
            return layout.brk;
        }
    }
    layout.brk = new_brk;
    return new_brk;
}

}  // namespace mm
