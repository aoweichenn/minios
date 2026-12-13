#include "mm/vma.hpp"
#include "mm/buddy.hpp"
#include "arch/csr.hpp"
#include "lib/panic.hpp"
#include "lib/kprintf.hpp"

namespace mm::book {
constexpr u64 BASE = USER_MMAP_BASE;
constexpr u64 SIZE = 100ULL << 20;
constexpr u32 RW = VM_READ | VM_WRITE;
extern "C" u64 scanned_slots;

struct Census {
    u64 tables = 1, leaves = 0, shared = 0;
};

Census census(MmStruct* m) {
    using namespace sv39;
    Census result;
    u64 root_slot = m->page_table->entries[1];
    if (!(root_slot & PTE_V)) return result;
    auto* l1 = reinterpret_cast<PageTable*>(pte_to_pa(root_slot));
    ++result.tables;
    for (u64 middle : l1->entries) {
        if (!(middle & PTE_V)) continue;
        KASSERT(!pte_is_leaf(middle), "expected small pages");
        auto* l0 = reinterpret_cast<PageTable*>(pte_to_pa(middle));
        ++result.tables;
        for (u64 entry : l0->entries) {
            if (!(entry & PTE_V)) continue;
            ++result.leaves;
            if ((entry & PTE_COW) && !(entry & PTE_W) &&
                buddy::pa_to_page(pte_to_pa(entry))->refcount.load()==2) ++result.shared;
        }
    }
    return result;
}

void measure(u64 n, u64 stride) {
    auto* m = mm_create();
    KASSERT(m && mm_mmap_anon(m,0,SIZE,RW) == BASE, "layout");
    u64 start = buddy::stats().free_pages;
    for (u64 i=0; i<n; ++i)
        KASSERT(do_page_fault(m, BASE+i*stride*PAGE_SIZE, arch::EXC_STORE_PAGE_FAULT), "install");
    auto p = census(m);
    u64 cost = start-buddy::stats().free_pages;
    KASSERT(cost == n+p.tables-1 && p.leaves==n && m->demand_faults==n, "first touch cost");
    scanned_slots = 0;
    auto* child = mm_clone_cow(m);
    KASSERT(child, "clone");
    auto c = census(child);
    KASSERT(c.tables==p.tables && c.leaves==n && c.shared==n && census(m).shared==n, "shared");
    KASSERT(scanned_slots == 512*p.tables, "scan geometry");
    mm_destroy(child);
    KASSERT(start-buddy::stats().free_pages == cost, "clone teardown");
    KASSERT(mm_munmap(m, BASE, SIZE), "whole unmap");
    auto empty = census(m);
    u64 kept = start-buddy::stats().free_pages;
    KASSERT(!empty.leaves && kept==p.tables-1 && !mm_find_vma(m,BASE), "empty tables");
    kprintf("[geometry] n=%lu stride=%lu used=%lu child_tables=%lu "
            "scanned=%lu paired=%lu kept=%lu\n", n,stride,cost,c.tables,scanned_slots,c.shared,kept);
    mm_destroy(m);
    KASSERT(buddy::stats().free_pages == start+1, "root not returned");
}

// This comparison handles only page-aligned, disjoint anonymous regions in
// a private, inactive address space. Its caller owns all descriptors.
void subtract(MmStruct* m, u64 lo, u64 hi) {
    auto* cur = m->vmas.next;
    while (cur != &m->vmas) {
        auto* v = lib::container_of(cur, &VmArea::link);
        cur = cur->next;
        if (hi <= v->start || lo >= v->end) continue;
        if (lo <= v->start && hi >= v->end) {
            v->link.unlink();
            delete v;
        } else if (lo <= v->start) {
            v->start = hi;
        } else if (hi >= v->end) {
            v->end = lo;
        } else {
            auto* right = new VmArea();
            KASSERT(right, "split metadata");
            right->start = hi;
            right->end = v->end;
            right->flags = v->flags;
            v->link.push_front(&right->link);
            v->end = lo;
        }
    }
    for (u64 va=lo; va<hi; va+=PAGE_SIZE) {
        u64 pa = sv39::unmap_page(m->page_table,va);
        if (pa) buddy::put_page(pa);
    }
}

void middle(bool trimmed) {
    auto* m = mm_create();
    KASSERT(m && mm_mmap_anon(m,0,3*PAGE_SIZE,RW) == BASE, "triple");
    u64 va = BASE+PAGE_SIZE;
    for (u64 i=0; i<3; ++i) {
        u64 a = BASE+i*PAGE_SIZE;
        KASSERT(do_page_fault(m,a,arch::EXC_STORE_PAGE_FAULT), "populate");
        auto e = *sv39::lookup_pte(m->page_table,a);
        *reinterpret_cast<u64*>(sv39::pte_to_pa(e)) = 40+i;
    }
    if (trimmed) subtract(m,va,va+PAGE_SIZE);
    else KASSERT(mm_munmap(m, va, PAGE_SIZE), "punch");
    KASSERT(!sv39::lookup_pte(m->page_table,va), "still mapped");
    bool covered = mm_find_vma(m,va);
    bool resolved = do_page_fault(m,va,arch::EXC_LOAD_PAGE_FAULT);
    auto* slot = sv39::lookup_pte(m->page_table,va);
    i64 value = slot ? *reinterpret_cast<i64*>(sv39::pte_to_pa(*slot)) : -1;
    KASSERT(covered == !trimmed && resolved == !trimmed && value == (trimmed?-1:0), "refault");
    for (u64 i=0; i<3; i+=2) {
        auto* pte = sv39::lookup_pte(m->page_table,BASE+i*PAGE_SIZE);
        KASSERT(pte && *reinterpret_cast<u64*>(sv39::pte_to_pa(*pte)) == 40+i,"neighbors");
    }
    kprintf("[hole] trim=%u covered=%u resolved=%u value=%ld faults=%lu\n",
            u32(trimmed),u32(covered),u32(resolved),value,m->demand_faults);
    mm_destroy(m);
}

void matrix() {
    u64 count = 0;
    for (u64 bits=0; bits<64; ++bits) {
        for (u32 begin=0; begin<6; ++begin) {
            for (u32 end=begin+1; end<=6; ++end) {
                auto* m = mm_create();
                KASSERT(m, "test mm");
                for (u32 i=0; i<6;) {
                    if (!(bits & (1UL<<i))) { ++i; continue; }
                    u32 first = i++;
                    while (i<6 && (bits & (1UL<<i))) ++i;
                    KASSERT(mm_add_vma(m,BASE+first*PAGE_SIZE,BASE+i*PAGE_SIZE,RW|VM_ANON),"run");
                }
                subtract(m,BASE+begin*PAGE_SIZE,BASE+end*PAGE_SIZE);
                u64 mask = 0, last = BASE;
                for (auto* node=m->vmas.next; node!=&m->vmas; node=node->next) {
                    auto* v=lib::container_of(node,&VmArea::link);
                    KASSERT(last <= v->start && v->start < v->end && v->end<=BASE+6*PAGE_SIZE &&
                            v->flags==(RW|VM_ANON), "range");
                    last = v->end;
                    for (u64 a=v->start;a<v->end;a+=PAGE_SIZE) mask |= 1UL<<((a-BASE)/PAGE_SIZE);
                }
                KASSERT(mask == (bits & ~((1UL<<end)-(1UL<<begin))), "mask");
                mm_destroy(m);
                ++count;
            }
        }
    }
    kprintf("[matrix] masks=64 cuts=21 cases=%lu\n",count);
}
}

extern "C" void regions() {
    using namespace mm::book;
    // First warm up the small-object caches to isolate the page allocator.
    auto* a = mm::mm_create();
    KASSERT(mm::mm_mmap_anon(a,0,SIZE,RW)==BASE,"warmup");
    auto* b = mm::mm_clone_cow(a);
    mm::mm_destroy(b);
    mm::mm_destroy(a);
    measure(0,1);
    measure(1,1);
    measure(50,1);
    measure(50,512);
    measure(25600,1);
    middle(false);
    middle(true);
    matrix();
}
