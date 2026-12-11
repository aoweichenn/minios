#include "drivers/virtio_net.hpp"

#include "arch/csr.hpp"
#include "arch/percpu.hpp"
#include "drivers/plic.hpp"
#include "lib/atomic.hpp"
#include "lib/kprintf.hpp"
#include "lib/panic.hpp"
#include "lib/string.hpp"
#include "mm/buddy.hpp"
#include "sync/spinlock.hpp"

namespace drivers::virtio_net {

namespace {

constexpr u64 REG_MAGIC          = 0x000;
constexpr u64 REG_VERSION        = 0x004;
constexpr u64 REG_DEVICE_ID      = 0x008;
constexpr u64 REG_DEV_FEATURES   = 0x010;
constexpr u64 REG_DRV_FEATURES   = 0x020;
constexpr u64 REG_GUEST_PAGE_SZ  = 0x028;
constexpr u64 REG_QUEUE_SEL      = 0x030;
constexpr u64 REG_QUEUE_NUM_MAX  = 0x034;
constexpr u64 REG_QUEUE_NUM      = 0x038;
constexpr u64 REG_QUEUE_ALIGN    = 0x03C;
constexpr u64 REG_QUEUE_PFN      = 0x040;
constexpr u64 REG_QUEUE_READY    = 0x044;
constexpr u64 REG_QUEUE_NOTIFY   = 0x050;
constexpr u64 REG_INT_STATUS     = 0x060;
constexpr u64 REG_INT_ACK        = 0x064;
constexpr u64 REG_STATUS         = 0x070;
constexpr u64 REG_QUEUE_DESC_LO  = 0x080;
constexpr u64 REG_QUEUE_DESC_HI  = 0x084;
constexpr u64 REG_QUEUE_AVAIL_LO = 0x090;
constexpr u64 REG_QUEUE_AVAIL_HI = 0x094;
constexpr u64 REG_QUEUE_USED_LO  = 0x0A0;
constexpr u64 REG_QUEUE_USED_HI  = 0x0A4;
constexpr u64 REG_CONFIG_MAC     = 0x100;

constexpr u32 VIRTIO_MAGIC       = 0x74726976U;
constexpr u32 VIRTIO_DEV_NET     = 1U;
constexpr u32 VIRTIO_NET_F_MAC   = 1U << 5;
constexpr u32 STATUS_ACK         = 1U;
constexpr u32 STATUS_DRIVER      = 2U;
constexpr u32 STATUS_DRIVER_OK   = 4U;
constexpr u32 STATUS_FEATURES_OK = 8U;

constexpr u16 DESC_F_WRITE            = 2U;
constexpr u16 AVAIL_F_NO_INTERRUPT    = 1U;  // Linux NAPI: suppress device IRQs during poll!
constexpr usize QSIZE                 = 64;  // 64 x 2 KiB = 128 KiB RX ring for burst web downloads
constexpr usize RX_BUF_SIZE           = 2048;

struct VirtqDesc {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};

struct VirtqAvail {
    u16 flags;
    u16 idx;
    u16 ring[QSIZE];
};

struct VirtqUsedElem {
    u32 id;
    u32 len;
};

struct VirtqUsed {
    u16 flags;
    u16 idx;
    VirtqUsedElem ring[QSIZE];
};

struct QueueState {
    VirtqDesc*  desc  = nullptr;
    VirtqAvail* avail = nullptr;
    VirtqUsed*  used  = nullptr;
    u16 last_used_idx = 0;
};

sync::IrqSpinLock g_rx_lock;
sync::IrqSpinLock g_tx_lock;
paddr_t g_mmio_base = 0;
u32 g_version = 0;
u32 g_plic_irq = 0;
usize g_hdr_len = 10;  // 10 bytes for v1 legacy, 12 bytes for v2 modern
bool g_available = false;
u8 g_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

void (*g_napi_cb)() = nullptr;
lib::Atomic<u64> g_rx_irqs{0};

QueueState g_rxq;
QueueState g_txq;
u8* g_rx_bufs[QSIZE]{};
u8* g_tx_buf = nullptr;

inline volatile u32& mmio32(u64 off) {
    return *reinterpret_cast<volatile u32*>(g_mmio_base + off);
}

inline volatile u8& mmio8(u64 off) {
    return *reinterpret_cast<volatile u8*>(g_mmio_base + off);
}

void setup_queue(u32 qidx, QueueState& q) {
    // 64 descriptors * 16 B = 1024 B + Avail (132 B) fits in page 0; Used (516 B) starts at page 1
    paddr_t q_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);  // 2 contiguous pages
    KASSERT(q_pa != 0, "virtio_net queue OOM");
    q.desc  = reinterpret_cast<VirtqDesc*>(q_pa);
    q.avail = reinterpret_cast<VirtqAvail*>(q_pa + QSIZE * sizeof(VirtqDesc));
    q.used  = reinterpret_cast<VirtqUsed*>(q_pa + PAGE_SIZE);
    q.last_used_idx = 0;

    mmio32(REG_QUEUE_SEL) = qidx;
    KASSERT(mmio32(REG_QUEUE_NUM_MAX) >= QSIZE, "virtio_net queue too small");
    mmio32(REG_QUEUE_NUM) = QSIZE;

    if (g_version == 1) {
        mmio32(REG_GUEST_PAGE_SZ) = PAGE_SIZE;
        mmio32(REG_QUEUE_ALIGN) = PAGE_SIZE;
        mmio32(REG_QUEUE_PFN) = static_cast<u32>(q_pa >> PAGE_SHIFT);
    } else {
        paddr_t d = reinterpret_cast<paddr_t>(q.desc);
        paddr_t a = reinterpret_cast<paddr_t>(q.avail);
        paddr_t u = reinterpret_cast<paddr_t>(q.used);
        mmio32(REG_QUEUE_DESC_LO)  = static_cast<u32>(d & 0xFFFFFFFFULL);
        mmio32(REG_QUEUE_DESC_HI)  = static_cast<u32>(d >> 32);
        mmio32(REG_QUEUE_AVAIL_LO) = static_cast<u32>(a & 0xFFFFFFFFULL);
        mmio32(REG_QUEUE_AVAIL_HI) = static_cast<u32>(a >> 32);
        mmio32(REG_QUEUE_USED_LO)  = static_cast<u32>(u & 0xFFFFFFFFULL);
        mmio32(REG_QUEUE_USED_HI)  = static_cast<u32>(u >> 32);
        mmio32(REG_QUEUE_READY)    = 1;
    }
}

}  // namespace

bool init() {
    for (paddr_t base = 0x10001000ULL; base <= 0x10008000ULL; base += 0x1000ULL) {
        auto* regs = reinterpret_cast<volatile u32*>(base);
        u32 magic = regs[REG_MAGIC / 4];
        u32 ver   = regs[REG_VERSION / 4];
        u32 devid = regs[REG_DEVICE_ID / 4];
        if (magic == VIRTIO_MAGIC && devid == VIRTIO_DEV_NET && (ver == 1 || ver == 2)) {
            g_mmio_base = base;
            g_version = ver;
            // On QEMU riscv64 virt, MMIO slots 0x10001000..0x10008000 map to PLIC IRQs 1..8
            g_plic_irq = static_cast<u32>((base - 0x10001000ULL) / 0x1000ULL) + 1U;
            break;
        }
    }

    if (g_mmio_base == 0) {
        g_available = false;
        kprintf("[virtio-net] No VirtIO-Net NIC attached; running in loopback-only mode\n");
        return false;
    }

    g_hdr_len = (g_version == 1) ? 10 : 12;

    mmio32(REG_STATUS) = 0;
    u32 status = STATUS_ACK | STATUS_DRIVER;
    mmio32(REG_STATUS) = status;

    u32 dev_feat = mmio32(REG_DEV_FEATURES);
    u32 drv_feat = dev_feat & VIRTIO_NET_F_MAC;
    mmio32(REG_DRV_FEATURES) = drv_feat;

    if (g_version == 2) {
        status |= STATUS_FEATURES_OK;
        mmio32(REG_STATUS) = status;
    }

    if (drv_feat & VIRTIO_NET_F_MAC) {
        for (usize i = 0; i < 6; ++i) {
            g_mac[i] = mmio8(REG_CONFIG_MAC + i);
        }
    }

    // Queue 0 = RX, Queue 1 = TX
    setup_queue(0, g_rxq);
    setup_queue(1, g_txq);

    // Suppress TX completion IRQs (we poll TX synchronously); keep RX IRQs enabled for NAPI!
    g_txq.avail->flags = AVAIL_F_NO_INTERRUPT;
    g_rxq.avail->flags = 0;

    // Allocate 32 pages (128 KiB, Buddy order 5) for 64 x 2048 B RX buffers + 1 page for TX
    paddr_t rx_pool = mm::buddy::alloc_pages(5, /*zeroed=*/true);
    KASSERT(rx_pool != 0, "virtio_net rx_pool OOM");
    for (usize i = 0; i < QSIZE; ++i) {
        g_rx_bufs[i] = reinterpret_cast<u8*>(rx_pool + i * RX_BUF_SIZE);
        g_rxq.desc[i].addr  = reinterpret_cast<paddr_t>(g_rx_bufs[i]);
        g_rxq.desc[i].len   = RX_BUF_SIZE;
        g_rxq.desc[i].flags = DESC_F_WRITE;
        g_rxq.desc[i].next  = 0;
        g_rxq.avail->ring[i] = static_cast<u16>(i);
    }
    arch::fence_iorw_iorw();
    g_rxq.avail->idx = QSIZE;

    g_tx_buf = reinterpret_cast<u8*>(mm::buddy::alloc_page(/*zeroed=*/true));

    status |= STATUS_DRIVER_OK;
    mmio32(REG_STATUS) = status;
    arch::fence_iorw_iorw();
    mmio32(REG_QUEUE_NOTIFY) = 0;  // Notify device that RX buffers are posted

    // Wire PLIC IRQ for Linux-style NAPI receive wakeup on current hart
    u64 hartid = arch::current_cpu().hartid;
    plic::set_priority(g_plic_irq, 1);
    plic::init_hart(hartid);
    plic::enable_irq(hartid, g_plic_irq);
    arch::write_sie(arch::read_sie() | arch::SIE_SEIE);

    g_available = true;
    kprintf("[virtio-net] Found VirtIO-Net v%u at 0x%016lx (PLIC IRQ %u, 64-desc NAPI, MAC %02x:%02x:%02x:%02x:%02x:%02x)\n",
            g_version, g_mmio_base, g_plic_irq,
            g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);
    return true;
}

bool is_available() { return g_available; }
u32  irq_num()      { return g_plic_irq; }
u64  irq_count()    { return g_rx_irqs.load(lib::MemoryOrder::Relaxed); }

void get_mac(u8 out_mac[6]) {
    memcpy(out_mac, g_mac, 6);
}

void set_napi_callback(void (*cb)()) {
    g_napi_cb = cb;
}

void set_rx_irq_enabled(bool enable) {
    if (!g_available) return;
    g_rxq.avail->flags = enable ? 0U : AVAIL_F_NO_INTERRUPT;
    arch::fence_iorw_iorw();
}

bool has_pending_rx() {
    if (!g_available) return false;
    arch::fence_iorw_iorw();
    return g_rxq.used->idx != g_rxq.last_used_idx;
}

void on_irq() {
    if (!g_available) return;
    u32 isr = mmio32(REG_INT_STATUS);
    if (isr) {
        mmio32(REG_INT_ACK) = isr;
    }
    // Linux NAPI: mask further RX IRQs while softirq/kthread drains burst in polling mode!
    g_rxq.avail->flags = AVAIL_F_NO_INTERRUPT;
    arch::fence_iorw_iorw();
    g_rx_irqs.fetch_add(1, lib::MemoryOrder::Relaxed);
    if (g_napi_cb != nullptr) {
        g_napi_cb();
    }
}

bool send_frame(const u8* frame, usize len) {
    if (!g_available || !frame || len == 0 || len + g_hdr_len > PAGE_SIZE) {
        return false;
    }

    sync::IrqLockGuard g(g_tx_lock);

    memset(g_tx_buf, 0, g_hdr_len);
    memcpy(g_tx_buf + g_hdr_len, frame, len);

    g_txq.desc[0].addr  = reinterpret_cast<paddr_t>(g_tx_buf);
    g_txq.desc[0].len   = static_cast<u32>(g_hdr_len + len);
    g_txq.desc[0].flags = 0;
    g_txq.desc[0].next  = 0;

    g_txq.avail->ring[g_txq.avail->idx % QSIZE] = 0;
    arch::fence_iorw_iorw();
    g_txq.avail->idx = static_cast<u16>(g_txq.avail->idx + 1);
    arch::fence_iorw_iorw();

    mmio32(REG_QUEUE_NOTIFY) = 1;

    while (g_txq.used->idx == g_txq.last_used_idx) {
        arch::cpu_relax();
    }
    arch::fence_iorw_iorw();
    g_txq.last_used_idx = g_txq.used->idx;
    return true;
}

usize recv_frame(u8* out_buf, usize max_len) {
    if (!g_available) return 0;

    sync::IrqLockGuard g(g_rx_lock);
    arch::fence_iorw_iorw();
    if (g_rxq.used->idx == g_rxq.last_used_idx) {
        return 0;
    }

    u16 slot = g_rxq.last_used_idx % QSIZE;
    u32 desc_id = g_rxq.used->ring[slot].id;
    u32 total_len = g_rxq.used->ring[slot].len;
    ++g_rxq.last_used_idx;

    usize frame_len = 0;
    if (desc_id < QSIZE && total_len > g_hdr_len) {
        frame_len = total_len - g_hdr_len;
        if (frame_len > max_len) frame_len = max_len;
        memcpy(out_buf, g_rx_bufs[desc_id] + g_hdr_len, frame_len);
    }

    // Re-post descriptor back into RX Avail ring
    if (desc_id < QSIZE) {
        g_rxq.avail->ring[g_rxq.avail->idx % QSIZE] = static_cast<u16>(desc_id);
        arch::fence_iorw_iorw();
        g_rxq.avail->idx = static_cast<u16>(g_rxq.avail->idx + 1);
        arch::fence_iorw_iorw();
        mmio32(REG_QUEUE_NOTIFY) = 0;
    }

    return frame_len;
}

}  // namespace drivers::virtio_net
