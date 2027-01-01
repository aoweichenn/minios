#pragma once

#include <abi/limits.hpp>
#include <arch/cpu_set.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/rb_tree.hpp>
#include <lib/types.hpp>
#include <mm/detail/hugetlb.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <sync/spinlock.hpp>

namespace proc {
struct Cgroup;
}
namespace fs {
struct File;
struct Inode;
void file_put(File* file);
}  // namespace fs

namespace mm {

// Sv39 低 256 GiB 为各进程私有，底部 64 KiB 和栈下方一页不允许 mmap。
constexpr vaddr_t MINIOS_MM_USER_SPACE_START = 64 * 1024;
constexpr vaddr_t MINIOS_MM_USER_HEAP_BASE = 0x48000000ULL;
constexpr vaddr_t MINIOS_MM_USER_MMAP_BASE = 4ULL << 30;
constexpr vaddr_t MINIOS_MM_USER_STACK_TOP = abi::MINIOS_ABI_USER_STACK_TOP;
constexpr usize MINIOS_MM_USER_STACK_BYTES = abi::MINIOS_ABI_USER_STACK_BYTES;
constexpr vaddr_t MINIOS_MM_USER_SPACE_END = abi::MINIOS_ABI_USER_SPACE_END;

// VMA protection & type flags (analogous to Linux VM_* flags)
constexpr u32 MINIOS_MM_VMA_READ_MASK = 1U << 0;
constexpr u32 MINIOS_MM_VMA_WRITE_MASK = 1U << 1;
constexpr u32 MINIOS_MM_VMA_EXEC_MASK = 1U << 2;
constexpr u32 MINIOS_MM_VMA_ANON_MASK = 1U << 3;
constexpr u32 MINIOS_MM_VMA_SHARED_MASK = 1U << 4;
constexpr u32 MINIOS_MM_VMA_HUGEPAGE_MASK = 1U << 5;         // 2 MiB Sv39 megapage mapping
constexpr u32 MINIOS_MM_VMA_READONLY_SHARED_MASK = 1U << 7;  // File access ceiling preserved by mprotect.
constexpr u32 MINIOS_MM_VMA_FILE_MASK = 1U << 6;             // File-backed Page Cache zero-copy mmap
constexpr u32 MINIOS_MM_VMA_GROWSDOWN_MASK = 1U << 8;        // Linux MAP_GROWSDOWN 自动向下扩张
constexpr u32 MINIOS_MM_VMA_HUGETLB_MASK = 1U << 9;          // Explicit pages never fall back to base pages.
constexpr u32 MINIOS_MM_VMA_SHMEM_MASK = 1U << 10;           // tmpfs page-cache mappings, including SysV shmem.
constexpr u32 MINIOS_MM_VMA_STACK_MASK = 1U << 11;           // Initial ELF stack, preserved across splits.
constexpr u32 MINIOS_MM_VMA_NOEXEC_MASK = 1U << 12;          // Mount permission ceiling.
constexpr u32 MINIOS_MM_VMA_IMAGE_MASK = 1U << 13;           // Main ELF PT_LOAD copied from the executable file.
constexpr u64 MINIOS_MM_MDWE_REFUSE_EXEC_GAIN = 1;
constexpr u64 MINIOS_MM_MDWE_NO_INHERIT_MASK = 1U << 1;
constexpr u64 MINIOS_MM_THP_POLICY_DISABLE = 1;
constexpr u64 MINIOS_MM_THP_POLICY_EXCEPT_ADVISED = 1U << 1;
constexpr usize MINIOS_MM_VMA_ANON_NAME_BYTES = 80;  // 含结尾零字节，Linux ANON_VMA_NAME_MAX_LEN
constexpr i64 MINIOS_MM_VMA_ANON_NAME_EBADF_CODE = -9;
constexpr i64 MINIOS_MM_VMA_ANON_NAME_ENOMEM_CODE = -12;

// 复制或拆分文件映射时各持一个 inode 引用。最后一个引用释放时可能回收磁盘块。
// 复制不分配内存。修改已发布映射时由地址空间锁保护。
class MappedInode {
public:
    MappedInode() = default;
    explicit MappedInode(fs::Inode* inode);
    MappedInode(const MappedInode& other);
    MappedInode& operator=(const MappedInode& other);
    ~MappedInode();
    fs::Inode* get() const { return this->inode_; }
    const char* path() const { return this->path_; }
    void set_path(const char* path);
    bool operator==(const MappedInode& other) const { return this->inode_ == other.inode_; }

private:
    fs::Inode* inode_ = nullptr;
    char* path_ = nullptr;
};

// Virtual Memory Area (analogous to Linux `struct vm_area_struct`)
struct VmArea {
    vaddr_t start = 0;  // Page-aligned inclusive
    vaddr_t end = 0;    // Page-aligned exclusive
    u32 flags = 0;
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
    // The intrusive red-black index node is owned by the VMA and maintained by
    // MmStruct::vma_index while the index is active.
    lib::RbNode rb_node{};
#else
    // The AVL lookup index does not own nodes. Inserts maintain it on demand;
    // deletion and splitting drop the root so the next lookup rebuilds it.
    VmArea* lower = nullptr;
    VmArea* higher = nullptr;
    u8 height = 1;  // 使用原有对齐空隙。
#endif
    MappedInode vm_inode{};  // Backing VFS inode (when VM_FILE is set)
    detail::SharedHugeRef shared_huge{};
    u64 vm_pgoff = 0;  // Page offset within file (4 KiB units)
    char anon_name[MINIOS_MM_VMA_ANON_NAME_BYTES]{};
    bool anon_name_set = false;
    lib::ListHead link{};
};

#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
namespace detail {
struct VmaIndexKey {
    using Key = vaddr_t;
    static Key key(const VmArea& area) { return area.start; }
};
using VmaIndex = lib::RbTree<VmArea, &VmArea::rb_node, VmaIndexKey>;
}  // namespace detail
#endif

// Counts 4 KiB mappings, including distinct aliases of the same frame.
// Protected by MmStruct::lock after publication. Splits and merges preserve
// totals. Only committed mappings and resident pages affect high water marks.
struct MappingStats {
    u64 virtual_pages = 0;
    u64 peak_virtual_pages = 0;
    u64 data_pages = 0;
    u64 stack_pages = 0;
    u64 text_pages = 0;
    MappedPages mapped{};

    // Constant time, no allocation. Removes require a previously accounted
    // range with matching flags. Call once per change of address coverage.
    void change_range(u32 flags, usize bytes, bool added);
};

// One saved vector per Linux image. An open procfs file pins only this
// object, so an old image can release its page table and all mapped pages.
class AuxiliaryVector {
public:
    // Caller holds a reference. O(1), no allocation. Final put frees it.
    [[nodiscard]] AuxiliaryVector* retain();
    static void put(AuxiliaryVector* vector);
    // Copy one consistent snapshot into an independent fork image, or
    // return null on allocation failure. Bounded by the ABI vector size.
    [[nodiscard]] AuxiliaryVector* clone() const;
    // Kernel buffers only. Operations take only the vector lock and never
    // allocate. Replace at most the supplied prefix, keeping the final
    // AT_NULL pair zero. Oversize writes return false without modification.
    [[nodiscard]] bool replace(const void* data, usize bytes);
    // Returns bytes copied. By default include entries through the first
    // AT_NULL; full requests the entire fixed-size PR_GET_AUXV representation.
    [[nodiscard]] usize read(void* out, usize capacity, u64 offset = 0, bool full = false) const;

private:
    lib::Atomic<u32> refs_{1};
    mutable sync::IrqSpinLock lock_{};  // Serializes readers with prefix replacement.
    u64 words_[abi::MINIOS_ABI_EXEC_AUXV_WORDS]{};
};

// Byte boundaries of the main ELF image. Argument and environment ranges
// point at contiguous NUL-terminated strings, not the argv/envp pointer table.
struct ImageLayout {
    vaddr_t start_code = 0;
    vaddr_t end_code = 0;
    vaddr_t start_data = 0;
    vaddr_t end_data = 0;
    vaddr_t start_brk = 0;
    vaddr_t brk = 0;
    vaddr_t start_stack = 0;
    vaddr_t arg_start = 0;
    vaddr_t arg_end = 0;
    vaddr_t env_start = 0;
    vaddr_t env_end = 0;
    // Validate user bounds, pair ordering and heap safety without walking
    // VMAs. Caller supplies a stable copy. O(1), no locks or allocation.
    [[nodiscard]] bool valid() const;
};

// Per-process address space descriptor (analogous to Linux `struct mm_struct`)
struct MmStruct {
    // 多个非线程进程可通过 CLONE_VM 共享地址空间，最后一个引用释放页表。
    lib::Atomic<u32> refs{1};
    // Live thread groups sharing this mm. Temporary procfs references and
    // zombies keep the page table alive but do not own IPC attachments.
    lib::Atomic<u32> live_processes{1};
    sync::IrqSpinLock lock;
    sv39::PageTable* page_table = nullptr;
    lib::ListHead vmas{};
    lib::ListHead registry_link{};
    lib::ListHead hugetlb_reservations{};
#ifdef MINIOS_MM_VMA_RB_TREE_ENABLED
    detail::VmaIndex vma_index{};
#else
    VmArea* lookup_root = nullptr;
#endif
#ifdef MINIOS_MM_VMA_BENCH_ENABLED
    // 只统计定位插入点和重建查询索引的工作量。调用者独占地址空间或持有 lock。
    u64 insertion_visits = 0;
    u64 index_builds = 0;
#endif
    // 加载器在发布用户任务前选定系统调用接口。
    bool linux_abi = false;
    lib::ScopedOwner<AuxiliaryVector, AuxiliaryVector::put> auxv{nullptr};
    // PR_SET_THP_DISABLE applies to future anonymous faults in this
    // address space. It does not split existing leaves or affect HugeTLB.
    u64 thp_disable_flags = 0;
    [[nodiscard]] bool thp_enabled_locked() const { return this->thp_disable_flags != MINIOS_MM_THP_POLICY_DISABLE; }
    // Shared by all CLONE_VM users. Write-once under lock, including the
    // decision whether to propagate it when creating a new address space.
    u64 mdwe_flags = 0;
    [[nodiscard]] u64 inherited_mdwe_locked() const {
        return (this->mdwe_flags & MINIOS_MM_MDWE_NO_INHERIT_MASK) ? 0 : this->mdwe_flags;
    }
    // Guarded by lock after publication.
    ImageLayout layout{.start_brk = MINIOS_MM_USER_HEAP_BASE, .brk = MINIOS_MM_USER_HEAP_BASE};
    // The executable identity is shared by CLONE_VM. Hold lock to pin or
    // replace it; release the previous file outside the address space lock.
    lib::ScopedOwner<fs::File, fs::file_put> executable{nullptr};
    // Caller holds lock. O(VMAs), no allocation. A copied main ELF segment
    // or any mapping of the current executable inode blocks replacement.
    [[nodiscard]] bool executable_mapped_locked() const;

    // Bitmask of CPUs that have loaded this MmStruct's satp (Linux mm_cpumask)
    arch::CpuSet<> cpu_mask;

    // Per-process RSS & Deep-MM telemetry counters
    proc::Cgroup* group = nullptr;  // 持有引用，按驻留映射计费，换出后归还。
    // Guarded by the rmap lock, including before the initial cgroup bind.
    u64 inactive_anon_pages = 0;
    u64 rss_pages = 0;
    // Writers hold the address space lock. The task registry may only
    // sample this high water mark without acquiring the address space lock.
    lib::Atomic<u64> peak_rss_pages{0};
    MappingStats mappings{};
    // Update only committed translations under lock. Adds follow charge;
    // removals precede uncharge. Does not allocate or change total RSS.
    void change_cache_mapping_locked(u32 flags, bool added);
    void change_thp_locked(usize leaves, bool added);
    void note_thp_splits_locked(usize leaves = 1);
    // Called with the address space locked or before its initial publication.
    void add_resident_pages(u64 pages) {
        this->rss_pages += pages;
        if (this->rss_pages > this->peak_rss_pages.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER)) {
            this->peak_rss_pages.store(this->rss_pages, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
    }
    // Mapped explicit 2 MiB leaves; procfs reads this without taking the VMA lock.
    lib::Atomic<u64> hugetlb_pages{0};
    u64 swap_pages = 0;
    u64 demand_faults = 0;
    u64 cow_faults = 0;
    u64 swap_ins = 0;
    u64 file_faults = 0;
    u64 huge_faults = 0;
    u64 huge_splits = 0;
    u64 mprotect_calls = 0;
};

// 调用方持有 inode 的 io_lock，尚未取得后端锁。按地址空间锁顺序撤销文件缓存翻译。
// 不分配，扫描活动映射和已安装的页表项。失败的截断可从原缓存重新缺页。
void unmap_cached_pages(fs::Inode* inode);
// 调用者持有 inode 写回锁和页引用。遍历所有共享别名，撤销写许可并完成跨核 TLB 刷新。
// 不分配，耗时与 VMA 和活动处理器数量有关。
void protect_cached_page(fs::Inode* inode, u64 page_index, paddr_t pa);
// 仅用于尚未发布的地址空间。按当前 RSS 一次记账，超限时保持原所有权和计数。
// Serializes with rmap aging and swap-out. O(group depth), no allocation.
[[nodiscard]] bool bind_memory_group(MmStruct* space, proc::Cgroup* group);
MmStruct* mm_create();
// 低层释放：调用者必须拥有最后一个引用或独占新地址空间。
void mm_destroy(MmStruct* mm);
// 共享地址空间引用计数。mm_put 在最后一个引用释放时销毁。
void mm_get(MmStruct* mm);
void mm_put(MmStruct* mm);
// Clone a pinned address space. Null placement inherits its owner. An
// explicit resource domain (including the root sentinel) is pinned by the
// caller through this call. Returns one owned reference or null on failure.
// Takes the spaces and source locks; allocates VMAs and page tables.
[[nodiscard]] MmStruct* mm_clone_cow(MmStruct* src, proc::Cgroup* placement = nullptr);

// 调用方持有地址空间锁，传入独占的新页。成功时页表接管物理页，失败时由调用者释放。
// 分配反向映射和所需的页表，驻留页计数由调用方在成功后提交。
[[nodiscard]] bool map_fresh_page_locked(MmStruct& space, vaddr_t va, paddr_t pa, u64 flags);

// For copied ELF segments image_page is the file offset in base pages.
// Insertion holds the mm lock, allocates a VMA and fails on overlap.
bool mm_add_vma(MmStruct* mm, vaddr_t start, vaddr_t end, u32 flags, u64 image_page = 0);
// 返回借用指针，解锁后不得使用。
// 持有地址空间锁或独占地址空间。未建索引或删除、拆分后首次 O(n)，其余 O(log n)，不分配堆内存。
VmArea* mm_find_vma(MmStruct* mm, vaddr_t va);
// 缺页路径专用：查找包含 page_va 的 VMA；若落在 MAP_GROWSDOWN 映射上方空隙且满足 guard gap，
// 向下扩张该 VMA 的 start 并返回借用指针。调用方持有地址空间锁。
VmArea* mm_find_or_grow_vma_locked(MmStruct* mm, vaddr_t page_va);
// 为 [start, start + length) 的匿名映射设置/清除 Linux PR_SET_VMA_ANON_NAME 名称。
// start 与 length 须页对齐；返回 0 或负 errno（EBADF 文件映射、ENOMEM 未映射/内存不足）。
[[nodiscard]] i64 mm_set_vma_anon_name(MmStruct* mm, vaddr_t start, usize length, const char* name);

// Anonymous mmap (lazy demand paging — only records VMA, allocates physical
// pages on fault!)
// Nonzero hint selects the required address. Fixed placement replaces overlaps;
// exclusive placement fails on overlap. Under the address space lock, reserve
// the new VMA and at most two split nodes before removing any mapping. Failure
// returns zero and preserves the original range.
vaddr_t mm_mmap_anon(MmStruct* mm, vaddr_t hint, usize length, u32 prot_flags, bool fixed = false,
                     bool no_replace = false, bool growsdown = false);

// File-backed mmap (zero-copy Page Cache sharing for VM_SHARED, COW for
// MAP_PRIVATE). Same placement rules as anonymous mmap. The file is borrowed;
// System V attachments retain their initial write and execute ceilings.
vaddr_t mm_mmap_file(MmStruct* mm, fs::File* file, u64 file_offset, usize length, u32 prot_flags, bool shared,
                     vaddr_t hint = 0, bool fixed = false, bool no_replace = false);

// 2 MiB User-Space HugePage mmap (Sv39 Level-1 megapage on demand fault!)
vaddr_t mm_mmap_huge(MmStruct* mm, usize length, u32 prot_flags);
enum class HugePlacement : u8 {
    MINIOS_MM_HUGETLB_PLACEMENT_HINT,
    MINIOS_MM_HUGETLB_PLACEMENT_REPLACE,
    MINIOS_MM_HUGETLB_PLACEMENT_EXCLUSIVE,
};
struct HugeMapRequest {
    usize length;
    u32 prot_flags;
    bool reserve;
    vaddr_t address = 0;
    HugePlacement placement = HugePlacement::MINIOS_MM_HUGETLB_PLACEMENT_HINT;
    bool shared = false;
    fs::File* file = nullptr;
    u64 offset = 0;
    const char* path = nullptr;  // Borrowed only during mapping.
};
// Anonymous or hugetlbfs HugeTLB. Caller pins file and holds its inode's
// mutation lock for named mappings. Serialized by the space lock. Scans the VMA
// list and optionally reserves an order-9 block per rounded 2 MiB. Fixed
// addresses must be aligned. Returns an address or negative errno. Failure
// leaves old mappings and reservations intact, including on replacement.
// Shared mappings retain one anonymous object across splits and fork.
[[nodiscard]] i64 mm_mmap_hugetlb(MmStruct& space, const HugeMapRequest& request);

// Change memory protection on [start, start + length) with W^X enforcement,
// automatic VMA splitting, HugePage splitting, and mm_cpumask TLB shootdown
// If supplied, policy_denied distinguishes MDWE or access ceilings from invalid
// input. The whole interval is checked before changing any VMA or leaf.
// READ_IMPLIES_EXEC is evaluated per VMA, respecting noexec and W^X.
bool mm_mprotect(MmStruct* mm, vaddr_t start, usize length, u32 new_prot, bool* policy_denied = nullptr,
                 bool read_implies_exec = false);

// Linux-style brk() heap grow/shrink (returns current/new brk address)
vaddr_t mm_brk(MmStruct* mm, vaddr_t new_brk);

enum class ImageText : u8 {
    MINIOS_MM_IMAGE_COMMAND_LINE,
    MINIOS_MM_IMAGE_ENVIRONMENT,
    MINIOS_MM_IMAGE_CORE_ARGUMENTS,
};
// Caller holds an authorized mm reference. Copy at most capacity bytes
// into kernel memory, stopping at the first inaccessible page. Holds the
// mm lock and can restore swapped anonymous pages. No file I/O. Linear
// in bytes copied plus one VMA lookup per page.
[[nodiscard]] usize read_image_text(MmStruct& space, ImageText kind, char* out, usize capacity);

bool mm_munmap(MmStruct* mm, vaddr_t start, usize length);
// MADV_DONTNEED：要求范围被现有 VMA 完全覆盖；撤销页表映射并释放驻留页，VMA 保留。
[[nodiscard]] bool mm_madvise_dontneed(MmStruct* mm, vaddr_t start, usize length);
// MADV_HUGEPAGE/MADV_NOHUGEPAGE：整段必须已映射；匿名 VMA 记录 HUGEPAGE 标志，
// 文件映射设置/清除 inode 级 hugepage_advised 提示（tmpfs huge=advise 使用）。
[[nodiscard]] bool mm_madvise_hugepage(MmStruct* mm, vaddr_t start, usize length, bool enabled);
// 检查范围是否与现有 VMA 重叠或完全被 VMA 覆盖；用于 Linux mmap/msync 参数校验。
[[nodiscard]] bool mm_range_overlaps(MmStruct* mm, vaddr_t start, usize length);
[[nodiscard]] bool mm_range_mapped(MmStruct* mm, vaddr_t start, usize length);
// Detach all surviving System V fragments with the original base start.
// Under the address space lock, scan VMAs once and unmap matching leaves
// without allocation. On failure all mappings are intact. Final file and
// namespace releases occur outside that lock.
[[nodiscard]] bool mm_detach_shm_mapping(MmStruct* mm, vaddr_t start);
// Called once per departing thread group at exit or exec, before dropping
// its mm reference. Last owner detaches all System V VMAs in one pass.
void mm_leave_process(MmStruct& space);

constexpr u32 MINIOS_MM_PAGE_FAULT_SIGBUS = 7;
constexpr u32 MINIOS_MM_PAGE_FAULT_SIGSEGV = 11;

// Core page fault handler (Swap-In + COW + File Page Cache + 2 MiB HugePage +
// Anonymous Demand Paging) Returns true if fault was resolved and instruction
// should be retried; false otherwise，并在 fault_signal 写入 SIGSEGV 或校验失败时的 SIGBUS。
// Optional refused receives the borrowed memory.max domain on a rejected
// resident charge, null otherwise. Caller pins mm through any use of it.
bool do_page_fault(MmStruct* mm, vaddr_t fault_va, u64 scause, u32* fault_signal = nullptr,
                   proc::Cgroup** refused = nullptr);

// 调试器访问另一地址空间的用户内存。读取按需缺页并复制；写入遵循 FOLL_FORCE
// 语义：私有只读映射会先打破 COW，共享只读映射拒绝写入。可睡眠，调用方不得持锁。
[[nodiscard]] bool ptrace_read_memory(MmStruct* mm, vaddr_t addr, void* dst, usize len);
[[nodiscard]] bool ptrace_write_memory(MmStruct* mm, vaddr_t addr, const void* src, usize len);

}  // namespace mm
