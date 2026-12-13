#pragma once
// Temporary lesson-03 build only. Requires dense hart IDs, 2 or 4 harts.
#include "arch/csr.hpp"
#include "arch/percpu.hpp"
#include "arch/sbi.hpp"
#include "arch/smp.hpp"
#include "arch/timer.hpp"
#include "lib/atomic.hpp"
#include "lib/kprintf.hpp"
#include "lib/panic.hpp"
#include "mm/buddy.hpp"
#include "mm/sv39.hpp"
#include "sync/percpu_counter.hpp"
#include "sync/rcu.hpp"
#include "sync/seqlock.hpp"

extern "C" char __boot_stack_bottom[];
namespace probe {
using namespace arch::smp;
using MO = lib::MemoryOrder;
using Flag = lib::Atomic<u32>;
inline u32 boot, peer;
inline Flag step;
inline void wait_for(const Flag& value, u32 expected) {
    const u64 t0 = arch::read_time();
    while (value.load(MO::Acquire) != expected) {
        KASSERT(arch::read_time() - t0 < 3*arch::timer::TIMEBASE_HZ, "probe handshake timeout");
        arch::cpu_relax();
    }
}
inline void publish(u32 value) { step.store(value, MO::Release); }
inline void wait(u32 value) { wait_for(step, value); }
struct alignas(64) Record {
    u64 hart, tp, sp, top, satp, n, value;
};
inline Record rows[MAX_CPUS]{};
inline void sample(u64 cpu) {
    auto& state = arch::current_cpu();
    u64 sp;
    asm volatile("mv %0, sp" : "=r"(sp));
    KASSERT(state.cpu_index == cpu && cpu < MAX_CPUS, "index mismatch");
    auto& r = rows[cpu];
    r.hart = state.hartid;
    r.tp = arch::read_tp();
    r.sp = sp;
    r.top = state.boot_stack_top;
    r.satp = arch::read_satp();
    ++r.n;
}
inline void all(CpuTaskFn fn) {
    dispatch_to_secondaries(fn);
    fn(boot);
    wait_secondaries_idle();
}
inline void topology() {
    const auto bottom = reinterpret_cast<u64>(__boot_stack_bottom);
    kprintf("[start] boot=%u cpus=%u bottom=%lx\n", boot, online_cpus(), bottom);
    for (int round = 0; round < 3; ++round) all(sample);
    for (u32 i = 0; i < online_cpus(); ++i) {
        auto& r = rows[i];
        KASSERT(r.hart == i && r.tp == reinterpret_cast<u64>(&arch::g_percpus[i]) &&
                r.top == bottom + (i+1)*16384 && r.sp < r.top && r.sp >= r.top-16384 &&
                (r.sp & 15) == 0 && r.satp == mm::sv39::kernel_satp() && r.n == 3, "bad row");
        kprintf("[cpu] i=%u tp=%lx sp=%lx top=%lx satp=%lx runs=%lu\n",
                i, r.tp, r.sp, r.top, r.satp, r.n);
    }
}

inline Flag received;
inline void ipi_peer(u64 i) {
    if (i != peer) return;
    arch::disable_irq();
    publish(1);
    wait(2);
    const u64 t0 = arch::read_time();
    u64 pending;
    do {
        asm volatile("csrr %0, sip" : "=r"(pending) :: "memory");
    } while (!(pending & 2) && arch::read_time()-t0 < arch::timer::TIMEBASE_HZ);
    received.store(unsigned(pending & 2), MO::Release);
    arch::enable_irq();
}
inline void ipi() {
    const u64 old = ipi_count(peer);
    publish(0);
    dispatch_to_secondaries(ipi_peer);
    wait(1);
    const auto mask = 1ULL << peer;
    KASSERT(sbi::send_ipi(mask, 0).error == 0, "first IPI");
    KASSERT(sbi::send_ipi(mask, 0).error == 0, "second IPI");
    // Wait for a pending notification on the peer, not just SBI return.
    publish(2);
    wait_secondaries_idle();
    const u64 t0 = arch::read_time();
    while (ipi_count(peer) == old && arch::read_time()-t0 < arch::timer::TIMEBASE_HZ)
        arch::cpu_relax();
    const auto delta = ipi_count(peer)-old;
    kprintf("[ipi] peer=%u mask=%lx sent=2 pending=%u delta=%lu\n",
            peer, u64(mask), received.load(), delta);
    KASSERT(delta >= 1 && delta <= 2 && received.load() == 2, "IPI delivery");
}
constexpr u64 va = 0x40000000;
inline void read_alias(u64 i) {
    rows[i].value = *reinterpret_cast<const volatile u64*>(va);
}
inline void shootdown() {
    using namespace mm;
    using namespace mm::sv39;
    auto before = buddy::stats().free_pages;
    const auto x = buddy::alloc_page(), y = buddy::alloc_page();
    KASSERT(x && y && x != y, "data pages");
    *reinterpret_cast<u64*>(x) = 41;
    *reinterpret_cast<u64*>(y) = 99;
    auto* pt = kernel_root();
    KASSERT(pt->entries[1] && !lookup_pte(pt, va), "expected retained tables");
    u64 mask = ((1ULL << online_cpus()) - 1) & ~(1ULL << boot);
    auto sync_all = [&]() {
        arch::fence_rw_rw();
        arch::sfence_vma_addr(va);
        auto rc = sbi::remote_sfence_vma(mask, 0, va, PAGE_SIZE);
        KASSERT(rc.error == 0, "RFENCE failed");
    };
    for (int phase = 0; phase < 2; ++phase) {
        auto data = phase ? y : x;
        KASSERT(map_page(pt, va, data, PTE_R), "map alias");
        sync_all();
        all(read_alias);
        kprintf("[remote] mask=%lx va=%lx pa=%lx rc=0 seen=", mask, va, data);
        for (u32 i = 0; i < online_cpus(); ++i) {
            KASSERT(rows[i].value == (phase ? 99 : 41), "mapping mismatch");
            kprintf("%lu%c", rows[i].value, i+1 == online_cpus() ? '\n' : ',');
        }
    }
    KASSERT(unmap_page(pt, va) == y, "alias teardown");
    sync_all();
    buddy::free_page(y);
    buddy::free_page(x);
    KASSERT(before == buddy::stats().free_pages, "unbalanced pages");
}
}  // namespace probe
