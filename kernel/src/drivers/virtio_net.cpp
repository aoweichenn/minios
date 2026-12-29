#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/timer.hpp>
#include <drivers/plic.hpp>
#include <drivers/virtio.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace drivers::virtio_net {

namespace {
// 同步队列最多等待一秒。超时后保留原 DMA 页，设备确认复位才重新发布。
constexpr u64 MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES = arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;
bool g_queue_stalled = false;
bool g_drop_next = false;

constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_MAGIC_OFFSET = 0x000;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_VERSION_OFFSET = 0x004;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_DEVICE_ID_OFFSET = 0x008;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_DEV_FEATURES_OFFSET = 0x010;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_DRV_FEATURES_OFFSET = 0x020;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_GUEST_PAGE_SZ_OFFSET = 0x028;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SEL_OFFSET = 0x030;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NUM_MAX_OFFSET = 0x034;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NUM_OFFSET = 0x038;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_ALIGN_OFFSET = 0x03C;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_PFN_OFFSET = 0x040;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_READY_OFFSET = 0x044;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NOTIFY_OFFSET = 0x050;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_INT_STATUS_OFFSET = 0x060;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_INT_ACK_OFFSET = 0x064;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET = 0x070;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_DESC_LO_OFFSET = 0x080;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_DESC_HI_OFFSET = 0x084;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_AVAIL_LO_OFFSET = 0x090;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_AVAIL_HI_OFFSET = 0x094;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_USED_LO_OFFSET = 0x0A0;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_QUEUE_USED_HI_OFFSET = 0x0A4;
constexpr u64 MINIOS_DRIVERS_VIRTIO_NET_CONFIG_MAC_OFFSET = 0x100;

constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_DEVICE_MAGIC = 0x74726976U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_DEVICE_ID = 1U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_MAC_MASK = 1U << 5;
constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_ACK_MASK = 1U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_DRIVER_MASK = 2U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_DRIVER_OK_MASK = 4U;

constexpr u16 MINIOS_DRIVERS_VIRTIO_NET_WRITE_MASK = 2U;
constexpr u16 MINIOS_DRIVERS_VIRTIO_NET_NO_INTERRUPT_MASK = 1U;  // Linux NAPI: suppress device IRQs during poll!
constexpr usize MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE = 64;       // 64 x 2 KiB = 128 KiB RX ring for burst web downloads
constexpr usize MINIOS_DRIVERS_VIRTIO_NET_RX_BUFFER_BYTES = 2048;

struct VirtqDesc {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};

struct VirtqAvail {
    u16 flags;
    u16 idx;
    u16 ring[MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE];
};

struct VirtqUsedElem {
    u32 id;
    u32 len;
};

struct VirtqUsed {
    u16 flags;
    u16 idx;
    VirtqUsedElem ring[MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE];
};

struct QueueState {
    VirtqDesc* desc = nullptr;
    VirtqAvail* avail = nullptr;
    VirtqUsed* used = nullptr;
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
u8* g_rx_bufs[MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE]{};
u8* g_tx_buf = nullptr;

inline volatile u32& mmio32(u64 off) {
    return *arch::direct_ptr<volatile u32>(g_mmio_base + off);
}

inline volatile u8& mmio8(u64 off) {
    return *arch::direct_ptr<volatile u8>(g_mmio_base + off);
}

bool queue_supported(u32 index) {
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SEL_OFFSET) = index;
    return mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NUM_MAX_OFFSET) >= MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE;
}

// 两个队列每个占两页，RX 池占 32 页，TX 占一页。全部成功才向设备发布地址。
bool allocate_dma() {
    if (g_tx_buf) {
        return true;
    }
    constexpr usize MINIOS_DRIVERS_NET_RX_POOL_ORDER = 5;
    const auto rx_pool = mm::buddy::alloc_pages(MINIOS_DRIVERS_NET_RX_POOL_ORDER, true);
    if (!rx_pool) {
        return false;
    }
    const auto rx = mm::buddy::alloc_pages(1, true);
    const auto tx = mm::buddy::alloc_pages(1, true);
    const auto buffer = mm::buddy::alloc_page(true);
    const auto queues = rx && tx;
    if (!queues || !buffer) {
        mm::buddy::free_pages(rx_pool, MINIOS_DRIVERS_NET_RX_POOL_ORDER);
        if (rx) {
            mm::buddy::free_pages(rx, 1);
        }
        if (tx) {
            mm::buddy::free_pages(tx, 1);
        }
        if (buffer) {
            mm::buddy::free_page(buffer);
        }
        return false;
    }
    g_rxq.desc = arch::direct_ptr<VirtqDesc>(rx);
    g_txq.desc = arch::direct_ptr<VirtqDesc>(tx);
    g_tx_buf = arch::direct_ptr<u8>(buffer);
    for (usize i = 0; i < MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE; ++i) {
        g_rx_bufs[i] = arch::direct_ptr<u8>(rx_pool + i * MINIOS_DRIVERS_VIRTIO_NET_RX_BUFFER_BYTES);
    }
    return true;
}

void setup_queue(u32 qidx, QueueState& q) {
    const auto q_pa = arch::physical_address(q.desc);
    memset(q.desc, 0, 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES);
    q.avail = arch::direct_ptr<VirtqAvail>(q_pa + MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE * sizeof(VirtqDesc));
    q.used = arch::direct_ptr<VirtqUsed>(q_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES);
    q.last_used_idx = 0;

    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SEL_OFFSET) = qidx;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NUM_OFFSET) = MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE;

    if (g_version == 1) {
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_GUEST_PAGE_SZ_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_ALIGN_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_PFN_OFFSET) = static_cast<u32>(q_pa >> mm::MINIOS_MM_PAGE_OFFSET_BITS);
    } else {
        paddr_t d = arch::physical_address(q.desc);
        paddr_t a = arch::physical_address(q.avail);
        paddr_t u = arch::physical_address(q.used);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_DESC_LO_OFFSET) = static_cast<u32>(d & 0xFFFFFFFFULL);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_DESC_HI_OFFSET) = static_cast<u32>(d >> 32);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_AVAIL_LO_OFFSET) = static_cast<u32>(a & 0xFFFFFFFFULL);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_AVAIL_HI_OFFSET) = static_cast<u32>(a >> 32);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_USED_LO_OFFSET) = static_cast<u32>(u & 0xFFFFFFFFULL);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_USED_HI_OFFSET) = static_cast<u32>(u >> 32);
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_READY_OFFSET) = 1;
    }
}

bool configure_queues() {
    const auto reset =
        virtio::reset_device(mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET), MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES);
    if (!reset) {
        return false;
    }
    virtio::select_low_features(mmio32);
    u32 status = MINIOS_DRIVERS_VIRTIO_NET_ACK_MASK | MINIOS_DRIVERS_VIRTIO_NET_DRIVER_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET) = status;

    u32 dev_feat = mmio32(MINIOS_DRIVERS_VIRTIO_NET_DEV_FEATURES_OFFSET);
    u32 drv_feat = dev_feat & MINIOS_DRIVERS_VIRTIO_NET_MAC_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_DRV_FEATURES_OFFSET) = drv_feat;

    if (g_version == virtio::MINIOS_DRIVERS_VIRTIO_MODERN_VERSION) {
        const auto accepted = virtio::negotiate_modern(mmio32, status);
        if (!accepted) {
            return false;
        }
    }

    if (drv_feat & MINIOS_DRIVERS_VIRTIO_NET_MAC_MASK) {
        for (usize i = 0; i < 6; ++i) {
            const auto octet = mmio8(MINIOS_DRIVERS_VIRTIO_NET_CONFIG_MAC_OFFSET + i);
            if (g_available) {
                if (octet != g_mac[i]) {
                    return false;
                }
            } else {
                g_mac[i] = octet;
            }
        }
    }

    for (u32 index = 0; index < 2; ++index) {
        const auto supported = queue_supported(index);
        if (!supported) {
            return false;
        }
    }
    const auto prepared = allocate_dma();
    if (!prepared) {
        return false;
    }
    // Queue 0 = RX, Queue 1 = TX
    setup_queue(0, g_rxq);
    setup_queue(1, g_txq);

    // Suppress TX completion IRQs (we poll TX synchronously); keep RX IRQs
    // enabled for NAPI!
    g_txq.avail->flags = MINIOS_DRIVERS_VIRTIO_NET_NO_INTERRUPT_MASK;
    g_rxq.avail->flags = 0;

    for (usize i = 0; i < MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE; ++i) {
        g_rxq.desc[i].addr = arch::physical_address(g_rx_bufs[i]);
        g_rxq.desc[i].len = MINIOS_DRIVERS_VIRTIO_NET_RX_BUFFER_BYTES;
        g_rxq.desc[i].flags = MINIOS_DRIVERS_VIRTIO_NET_WRITE_MASK;
        g_rxq.desc[i].next = 0;
        g_rxq.avail->ring[i] = static_cast<u16>(i);
    }
    arch::fence_iorw_iorw();
    g_rxq.avail->idx = MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE;

    status |= MINIOS_DRIVERS_VIRTIO_NET_DRIVER_OK_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET) = status;
    arch::fence_iorw_iorw();
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NOTIFY_OFFSET) = 0;  // Notify device that RX buffers are posted

    return true;
}

// 锁顺序固定为 TX 再 RX。中断路径只获取 RX，回调在释放 RX 后运行。
bool recover_locked() {
    sync::IrqLockGuard receive(g_rx_lock);
    const auto ready = configure_queues();
    g_queue_stalled = !ready;
    return ready;
}
}  // namespace

void drop_next_completion() {
    sync::IrqLockGuard guard(g_tx_lock);
    g_drop_next = true;
}

bool init() {
    for (paddr_t base = 0x10001000ULL; base <= 0x10008000ULL; base += 0x1000ULL) {
        auto* regs = arch::direct_ptr<volatile u32>(base);
        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        u32 magic = regs[MINIOS_DRIVERS_VIRTIO_NET_MAGIC_OFFSET / 4];
        u32 ver = regs[MINIOS_DRIVERS_VIRTIO_NET_VERSION_OFFSET / 4];
        u32 devid = regs[MINIOS_DRIVERS_VIRTIO_NET_DEVICE_ID_OFFSET / 4];
        if (!virtio::supports_version(ver)) {
            continue;
        }
        if (magic == MINIOS_DRIVERS_VIRTIO_NET_DEVICE_MAGIC && devid == MINIOS_DRIVERS_VIRTIO_NET_DEVICE_ID) {
            g_mmio_base = base;
            g_version = ver;
            // On QEMU riscv64 virt, MMIO slots 0x10001000..0x10008000 map to
            // PLIC IRQs 1..8
            g_plic_irq = static_cast<u32>((base - 0x10001000ULL) / 0x1000ULL) + 1U;
            break;
        }
    }

    if (g_mmio_base == 0) {
        g_available = false;
        lib::kprintf(
            "[virtio-net] No VirtIO-Net NIC attached; running in loopback-only "
            "mode\n");
        return false;
    }

    g_hdr_len = (g_version == 1) ? 10 : 12;

    const auto ready = configure_queues();
    if (!ready) {
        return false;
    }

    // Wire PLIC IRQ for Linux-style NAPI receive wakeup on current hart
    u64 hartid = arch::current_cpu().hartid;
    plic::set_priority(g_plic_irq, 1);
    plic::init_hart(hartid);
    plic::enable_irq(hartid, g_plic_irq);
    arch::write_sie(arch::read_sie() | arch::MINIOS_ARCH_SIE_SEIE_MASK);

    g_available = true;
    lib::kprintf(
        "[virtio-net] Found VirtIO-Net v%u at 0x%016lx (PLIC IRQ %u, 64-desc "
        "NAPI, MAC %02x:%02x:%02x:%02x:%02x:%02x)\n",
        g_version, g_mmio_base, g_plic_irq, g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);
    return true;
}

bool is_available() {
    return g_available;
}
u32 irq_num() {
    return g_plic_irq;
}
u64 irq_count() {
    return g_rx_irqs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void get_mac(u8 out_mac[6]) {
    memcpy(out_mac, g_mac, 6);
}

void set_napi_callback(void (*cb)()) {
    sync::IrqLockGuard guard(g_rx_lock);
    g_napi_cb = cb;
}

void set_rx_irq_enabled(bool enable) {
    if (!g_available) {
        return;
    }
    sync::IrqLockGuard guard(g_rx_lock);
    if (g_queue_stalled) {
        return;
    }
    g_rxq.avail->flags = enable ? 0U : MINIOS_DRIVERS_VIRTIO_NET_NO_INTERRUPT_MASK;
    arch::fence_iorw_iorw();
}

bool has_pending_rx() {
    if (!g_available) {
        return false;
    }
    sync::IrqLockGuard guard(g_rx_lock);
    if (g_queue_stalled) {
        return false;
    }
    arch::fence_iorw_iorw();
    return g_rxq.used->idx != g_rxq.last_used_idx;
}

void on_irq() {
    if (!g_available) {
        return;
    }
    void (*callback)() = nullptr;
    {
        sync::IrqLockGuard guard(g_rx_lock);
        u32 isr = mmio32(MINIOS_DRIVERS_VIRTIO_NET_INT_STATUS_OFFSET);
        if (isr) {
            mmio32(MINIOS_DRIVERS_VIRTIO_NET_INT_ACK_OFFSET) = isr;
        }
        if (g_queue_stalled) {
            return;
        }
        // Linux NAPI: mask further RX IRQs while softirq/kthread drains burst in
        // polling mode!
        g_rxq.avail->flags = MINIOS_DRIVERS_VIRTIO_NET_NO_INTERRUPT_MASK;
        arch::fence_iorw_iorw();
        g_rx_irqs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        callback = g_napi_cb;
    }
    if (callback) {
        callback();
    }
}

bool send_frame(const u8* frame, usize len) {
    if (!g_available || !frame) {
        return false;
    }
    if (len == 0 || len > mm::MINIOS_MM_PAGE_SIZE_BYTES - g_hdr_len) {
        return false;
    }

    sync::IrqLockGuard g(g_tx_lock);
    if (g_queue_stalled) {
        const auto ready = recover_locked();
        if (!ready) {
            return false;
        }
    }

    memset(g_tx_buf, 0, g_hdr_len);
    memcpy(g_tx_buf + g_hdr_len, frame, len);

    g_txq.desc[0].addr = arch::physical_address(g_tx_buf);
    g_txq.desc[0].len = static_cast<u32>(g_hdr_len + len);
    g_txq.desc[0].flags = 0;
    g_txq.desc[0].next = 0;

    g_txq.avail->ring[g_txq.avail->idx % MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE] = 0;
    arch::fence_iorw_iorw();
    g_txq.avail->idx = static_cast<u16>(g_txq.avail->idx + 1);
    arch::fence_iorw_iorw();

    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NOTIFY_OFFSET) = 1;

    const auto completed = virtio::wait_used(g_txq.used->idx, g_txq.last_used_idx, MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES,
                                             arch::read_time, arch::cpu_relax);
    if (!completed || g_drop_next) {
        g_drop_next = false;
        recover_locked();
        return false;
    }
    arch::fence_iorw_iorw();
    g_txq.last_used_idx = g_txq.used->idx;
    return true;
}

usize recv_frame(u8* out_buf, usize max_len) {
    if (!g_available) {
        return 0;
    }

    sync::IrqLockGuard g(g_rx_lock);
    if (g_queue_stalled || !out_buf) {
        return 0;
    }
    arch::fence_iorw_iorw();
    if (g_rxq.used->idx == g_rxq.last_used_idx) {
        return 0;
    }

    u16 slot = g_rxq.last_used_idx % MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE;
    u32 desc_id = g_rxq.used->ring[slot].id;
    u32 total_len = g_rxq.used->ring[slot].len;
    ++g_rxq.last_used_idx;

    usize frame_len = 0;
    const auto valid_size = total_len > g_hdr_len && total_len <= MINIOS_DRIVERS_VIRTIO_NET_RX_BUFFER_BYTES;
    if (desc_id < MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE && valid_size) {
        frame_len = total_len - g_hdr_len;
        if (frame_len > max_len) {
            frame_len = max_len;
        }
        memcpy(out_buf, g_rx_bufs[desc_id] + g_hdr_len, frame_len);
    }

    // Re-post descriptor back into RX Avail ring
    if (desc_id < MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE) {
        g_rxq.avail->ring[g_rxq.avail->idx % MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE] = static_cast<u16>(desc_id);
        arch::fence_iorw_iorw();
        g_rxq.avail->idx = static_cast<u16>(g_rxq.avail->idx + 1);
        arch::fence_iorw_iorw();
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NOTIFY_OFFSET) = 0;
    }

    return frame_len;
}

}  // namespace drivers::virtio_net
