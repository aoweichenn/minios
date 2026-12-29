#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/sv39.hpp>
#include <tests/memory.hpp>

extern "C" {
extern char __text_start[];
extern char __rodata_start[];
}

namespace tests {
namespace {
using namespace mm;

// 让编译器直接检查调用方能用的操作，测试无需执行或分配内存。
template<typename T>
concept CanIncrement = requires(lib::Atomic<T>& value, T delta) { value.fetch_add(delta); };

static_assert(CanIncrement<u64>);
static_assert(!CanIncrement<bool>);
static_assert(!CanIncrement<Page*>);
static_assert(lib::AtomicValue<void (*)()>);
static_assert(!lib::AtomicValue<Range>);
static_assert(!lib::AtomicValue<float>);

constexpr usize MINIOS_TEST_BUDDY_MAX_ORDER = 6;
constexpr u8 MINIOS_TEST_BUDDY_DIRTY_PATTERN = 0xA0;
constexpr u64 MINIOS_TEST_SV39_HIGH_PATTERN = 0xfeed0123456789abULL;
constexpr u64 MINIOS_TEST_SV39_ALIAS_PATTERN = 0xDEADBEEFCAFEBABEULL;
constexpr vaddr_t MINIOS_TEST_SV39_KERNEL_ALIAS = 0xfffffff000000000ULL;
constexpr vaddr_t MINIOS_TEST_SV39_USER_LIMIT = 1ULL << 38;
constexpr usize MINIOS_TEST_SV39_USER_ENTRIES = 256;
constexpr vaddr_t MINIOS_TEST_SV39_USER_ADDRESSES[] = {0x10000ULL,
                                                       MINIOS_TEST_SV39_USER_LIMIT - MINIOS_MM_PAGE_SIZE_BYTES};
constexpr u64 MINIOS_TEST_SV39_ACCESS_MASK = sv39::MINIOS_MM_PTE_READ_MASK | sv39::MINIOS_MM_PTE_WRITE_MASK |
                                             sv39::MINIOS_MM_PTE_EXEC_MASK | sv39::MINIOS_MM_PTE_USER_MASK;
constexpr u64 MINIOS_TEST_SV39_DATA_FLAGS = sv39::MINIOS_MM_PTE_READ_MASK | sv39::MINIOS_MM_PTE_WRITE_MASK;
constexpr u64 MINIOS_TEST_SV39_TEXT_FLAGS = sv39::MINIOS_MM_PTE_READ_MASK | sv39::MINIOS_MM_PTE_EXEC_MASK;
constexpr u64 MINIOS_TEST_SV39_USER_FLAGS = sv39::MINIOS_MM_PTE_USER_MASK | sv39::MINIOS_MM_PTE_READ_MASK;
constexpr usize MINIOS_TEST_SLUB_ALLOCATION_COUNT = 256;
constexpr usize MINIOS_TEST_SLUB_REQUEST_BYTES[] = {16, 48, 120, 250, 500, 1000, 2000, 8192};
constexpr usize MINIOS_TEST_SLUB_REQUEST_COUNT = sizeof(MINIOS_TEST_SLUB_REQUEST_BYTES) / sizeof(usize);
constexpr u64 MINIOS_TEST_CPP_FIRST_VALUE = 12345;
constexpr u64 MINIOS_TEST_CPP_SECOND_VALUE = 67890;

struct Probe {
    u64 first;
    u64 second;
    Probe(u64 a, u64 b) : first(a), second(b) {}
    u64 sum() const { return this->first + this->second; }
};

void check_buddy() {
    const auto before = buddy::stats();
    paddr_t blocks[MINIOS_TEST_BUDDY_MAX_ORDER + 1]{};
    for (usize order = 0; order <= MINIOS_TEST_BUDDY_MAX_ORDER; ++order) {
        const auto pa = buddy::alloc_pages(order, true);
        KASSERT(pa != 0, "Buddy allocation failed");
        const auto size = MINIOS_MM_PAGE_SIZE_BYTES << order;
        KASSERT((pa & (size - 1)) == 0, "Buddy block alignment");
        auto* bytes = arch::direct_ptr<u8>(pa);
        KASSERT(bytes[0] == 0 && bytes[size - 1] == 0, "Buddy zeroing");
        bytes[0] = static_cast<u8>(MINIOS_TEST_BUDDY_DIRTY_PATTERN + order);
        const auto* page = buddy::pa_to_page(pa);
        KASSERT(page != nullptr, "missing descriptor for allocated page");
        KASSERT(buddy::page_to_pa(page) == pa, "wrong sparse descriptor index");
        blocks[order] = pa;
    }
    // 逆序释放，检查分裂的块回到空闲链表。
    for (auto count = MINIOS_TEST_BUDDY_MAX_ORDER + 1; count > 0; --count) {
        const auto order = count - 1;
        buddy::free_pages(blocks[order], order);
    }
    const auto after = buddy::stats();
    for (usize i = 0; i <= MINIOS_MM_BUDDY_MAX_ORDER; ++i) {
        KASSERT(before.free_blocks[i] == after.free_blocks[i], "Buddy coalescing did not restore original orders");
    }
    const auto free_after = after.free_pages;
    KASSERT(before.free_pages == free_after, "Buddy page leak");
    lib::kprintf("[phase2] Buddy split & coalesce (orders 0..%lu): PASS (free=%lu pages)\n",
                 MINIOS_TEST_BUDDY_MAX_ORDER, free_after);
}

void check_kernel_mapping(const sv39::PageTable* root, const void* address, u64 access) {
    paddr_t pa = 0;
    u64 flags = 0;
    const auto mapped = sv39::translate(root, reinterpret_cast<vaddr_t>(address), pa, &flags);
    KASSERT(mapped, "missing direct mapping");
    KASSERT(pa == arch::physical_address(address), "direct address mismatch");
    KASSERT((flags & MINIOS_TEST_SV39_ACCESS_MASK) == access, "unexpected mapping permissions");
}

void check_kernel_permissions() {
    const auto* root = sv39::kernel_root();
    check_kernel_mapping(root, __text_start, MINIOS_TEST_SV39_TEXT_FLAGS);
    check_kernel_mapping(root, __rodata_start, sv39::MINIOS_MM_PTE_READ_MASK);
    for (usize i = 0; i < MINIOS_TEST_SV39_USER_ENTRIES; ++i) {
        KASSERT(root->entries[i] == 0, "low kernel alias after bootstrap");
    }
    paddr_t pa = 0;
    const auto mapped = sv39::translate(root, MINIOS_TEST_SV39_USER_LIMIT, pa);
    KASSERT(!mapped, "non-canonical VA translated");
}

void check_high_ram() {
    const auto high = buddy::alloc_pages(MINIOS_MM_BUDDY_MAX_ORDER);
    KASSERT(high != 0, "high RAM test allocation failed");
    const auto last = high + (MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_MM_BUDDY_MAX_ORDER) - sizeof(u64);
    auto* const word = arch::direct_ptr<volatile u64>(last);
    *word = MINIOS_TEST_SV39_HIGH_PATTERN;
    KASSERT(*word == MINIOS_TEST_SV39_HIGH_PATTERN, "high RAM readback");
    check_kernel_mapping(sv39::kernel_root(), arch::direct_ptr<void>(last), MINIOS_TEST_SV39_DATA_FLAGS);
    buddy::free_pages(high, MINIOS_MM_BUDDY_MAX_ORDER);
    lib::kprintf("[phase2] high half, low half empty, RAM readback PA=0x%016lx: PASS\n", last);
}

void check_user_tables() {
    const auto before = buddy::stats().free_pages;
    auto* const root = sv39::create_user_page_table();
    KASSERT(root != nullptr, "test root allocation");
    for (const auto va : MINIOS_TEST_SV39_USER_ADDRESSES) {
        const auto data = buddy::alloc_page();
        KASSERT(data != 0, "user data allocation failed");
        const auto mapped = sv39::map_page(root, va, data, MINIOS_TEST_SV39_USER_FLAGS);
        KASSERT(mapped, "private page mapping");
        paddr_t pa = 0;
        const auto shared = sv39::translate(sv39::kernel_root(), va, pa);
        KASSERT(!shared, "shared low leaf");
    }
    check_kernel_mapping(root, __text_start, MINIOS_TEST_SV39_TEXT_FLAGS);
    sv39::destroy_user_page_table(root);
    KASSERT(buddy::stats().free_pages == before, "private page table leak");
}

void check_address_alias() {
    const auto pa = buddy::alloc_page();
    KASSERT(pa != 0, "test page allocation");
    const auto mapped =
        sv39::map_page(sv39::kernel_root(), MINIOS_TEST_SV39_KERNEL_ALIAS, pa, MINIOS_TEST_SV39_DATA_FLAGS);
    KASSERT(mapped, "dynamic map failed");
    arch::sfence_vma_addr(MINIOS_TEST_SV39_KERNEL_ALIAS);

    *reinterpret_cast<volatile u64*>(MINIOS_TEST_SV39_KERNEL_ALIAS) = MINIOS_TEST_SV39_ALIAS_PATTERN;
    KASSERT(*arch::direct_ptr<volatile u64>(pa) == MINIOS_TEST_SV39_ALIAS_PATTERN, "alias write failed");
    const auto removed = sv39::unmap_page(sv39::kernel_root(), MINIOS_TEST_SV39_KERNEL_ALIAS);
    KASSERT(removed == pa, "unmapped wrong page");
    buddy::free_page(pa);
    lib::kprintf("[phase2] Sv39 W^X & dynamic VA/PA mapping: PASS\n");
}

void check_heap_limits() {
    constexpr usize MINIOS_TEST_HEAP_MAX_BYTES = MINIOS_MM_PAGE_SIZE_BYTES << MINIOS_MM_BUDDY_MAX_ORDER;
    constexpr usize MINIOS_TEST_HEAP_WRAPPED_BYTES = ~usize{0};
    const auto before = buddy::stats().free_pages;
    const auto* oversized = slub::kmalloc(MINIOS_TEST_HEAP_MAX_BYTES + 1);
    KASSERT(oversized == nullptr, "oversized allocation accepted");
    const auto* wrapped = slub::kmalloc(MINIOS_TEST_HEAP_WRAPPED_BYTES);
    KASSERT(wrapped == nullptr, "wrapped allocation accepted");
    KASSERT(buddy::stats().free_pages == before, "rejected allocation took pages");
}

void check_heap() {
    // 指针表用静态存储，避免挤占启动栈。测试由引导核串行执行。
    static void* objects[MINIOS_TEST_SLUB_ALLOCATION_COUNT]{};
    for (usize i = 0; i < MINIOS_TEST_SLUB_ALLOCATION_COUNT; ++i) {
        const auto size = MINIOS_TEST_SLUB_REQUEST_BYTES[i % MINIOS_TEST_SLUB_REQUEST_COUNT];
        objects[i] = slub::kmalloc(size);
        KASSERT(objects[i] != nullptr, "SLUB allocation");
        memset(objects[i], static_cast<u8>(i), size);
    }
    for (usize i = 0; i < MINIOS_TEST_SLUB_ALLOCATION_COUNT; ++i) {
        const auto* bytes = static_cast<const u8*>(objects[i]);
        KASSERT(bytes[0] == static_cast<u8>(i), "SLUB corruption");
        slub::kfree(objects[i]);
    }
    auto* probe = new Probe(MINIOS_TEST_CPP_FIRST_VALUE, MINIOS_TEST_CPP_SECOND_VALUE);
    KASSERT(probe != nullptr, "operator new failed");
    KASSERT(probe->sum() == MINIOS_TEST_CPP_FIRST_VALUE + MINIOS_TEST_CPP_SECOND_VALUE, "object construction failed");
    delete probe;
    const auto stats = slub::stats();
    KASSERT(stats.live_objects == 0, "SLUB leak");
    lib::kprintf("[phase2] Per-CPU SLUB & C++ new/delete: PASS (allocs=%lu, frees=%lu, live=%lu)\n", stats.total_allocs,
                 stats.total_frees, stats.live_objects);
}
}  // namespace

void check_memory() {
    check_buddy();
    check_kernel_permissions();
    check_high_ram();
    check_user_tables();
    check_address_alias();
    check_heap_limits();
    check_heap();
}
}  // namespace tests
