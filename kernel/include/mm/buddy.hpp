#pragma once

#include <lib/types.hpp>
#include <mm/layout.hpp>
#include <mm/page_descriptor.hpp>

namespace mm {

constexpr usize MINIOS_MM_BUDDY_MAX_ORDER = 10;  // 最高阶包含 1024 个连续物理页

struct BuddyStats {
    u64 metadata_bytes;
    u64 total_pages;
    u64 managed_pages;
    u64 free_pages;
    u64 free_blocks[MINIOS_MM_BUDDY_MAX_ORDER + 1];
};

struct HugePoolStats {
    u64 persistent = 0;
    u64 overcommit = 0;
    u64 total = 0;
    u64 idle = 0;
    u64 resident = 0;
};

namespace buddy {

// 仅由启动核调用。预留内核与页描述符，跳过固件、DTB 和内存空洞。
// 每个 RAM 段独立申请一块描述符存储，规划失败时中止启动。
void init(const MemoryLayout& layout, paddr_t kernel_end_pa);

/// 并发安全。返回连续的 2^order 页，失败返回 0。调用者持有该块并按原阶归还。
/// 拆分最多执行最大阶数次，清零在释放锁之后进行。
/// The optional free-page floor is checked atomically with removal of the entire block.
paddr_t alloc_pages(usize order = 0, bool zeroed = false, u64 floor_pages = 0);

// 按当前任务的内核组配额保留整块，成功后 free_pages 自动归还配额。
// 仅用于独占固定阶的内核分配。匿名用户页独立按 RSS 计费。
// Category changes only memory.stat classification, never quota or ownership.
[[nodiscard]] paddr_t alloc_kernel_pages(usize order = 0, bool zeroed = true,
                                         KernelPageKind kind = KernelPageKind::MINIOS_MM_KERNEL_PAGE_SLAB);
/// 只接受已分配块的起点和原始阶。不得释放保留页，递归合并不会跨物理段。
void free_pages(paddr_t pa, usize order = 0);

// 单页分配默认清零，多页分配可按需清零。
inline paddr_t alloc_page(bool zeroed = true) {
    return alloc_pages(0, zeroed);
}
inline void free_page(paddr_t pa) {
    free_pages(pa, 0);
}

// 正向按物理段二分，空洞或保留页返回空。反向 O(1)，只接受本分配器的有效描述符。
Page* pa_to_page(paddr_t pa);
paddr_t page_to_pa(const Page* page);

// 写时复制、页缓存和大页共享引用。
u32 get_page(paddr_t pa);
u32 put_page(paddr_t pa);
u32 put_huge_page(paddr_t pa);
// Mount-owned HugeTLB quota. Creation allocates a descriptor and reserves
// minimum blocks atomically, or returns null without retaining any blocks.
// UINT64_MAX means no maximum. All counts are in huge pages. Retain and
// usage require a live reference, run in O(1), and never allocate. Last put
// returns the unused minimum to the global pool in O(minimum).
[[nodiscard]] HugeSubpool* create_hugetlb_subpool(u64 maximum, u64 minimum);
[[nodiscard]] HugeSubpool* retain_hugetlb_subpool(HugeSubpool* pool);
void put_hugetlb_subpool(HugeSubpool* pool);
[[nodiscard]] u64 hugetlb_subpool_used(const HugeSubpool& pool);
// Explicit 2 MiB blocks only. Under the buddy lock, borrow an idle block
// or grow within the surplus budget. Null on exhaustion. Caller installs
// charge metadata before publication and zeroes before mapping. Mark each
// newly resident block once; the last put_huge_page returns it to the pool.
// An optional mount pool is pinned by the block until its last put.
[[nodiscard]] Page* take_hugetlb(HugeSubpool* pool = nullptr);
void mark_hugetlb_resident();
// Resize at most MINIOS_MM_HUGETLB_POOL_LIMIT blocks. Invalid counts leave
// the pool unchanged. Growth stops at physical exhaustion; read back the
// achieved size. Outstanding blocks are never revoked. No heap allocation.
[[nodiscard]] bool set_hugetlb_persistent(u64 pages);
[[nodiscard]] bool set_hugetlb_overcommit(u64 pages);
[[nodiscard]] HugePoolStats hugetlb_pool();
// 拆分为单独的基础页，继承首页引用计数。
void split_compound_huge_page(paddr_t pa);

// 只在启动核切换最终页表时验证半开区间，支持跨越多段 RAM 的空洞。
bool has_managed_page(Range interval);

/// 关本地中断后在锁内取得一致快照，无堆分配。
BuddyStats stats();
}  // namespace buddy
}  // namespace mm
