#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <drivers/virtio.hpp>
#include <drivers/virtio_net.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace drivers::virtio_net {

namespace {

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
constexpr u32 MINIOS_DRIVERS_VIRTIO_NET_FEATURES_OK_MASK = 8U;

constexpr u16 MINIOS_DRIVERS_VIRTIO_NET_WRITE_MASK = 2U;
constexpr usize MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE = 8;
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

sync::IrqSpinLock g_net_lock;
paddr_t g_mmio_base = 0;
u32 g_version = 0;
usize g_hdr_len = 10;  // 10 bytes for v1 legacy (without num_buffers), 12 bytes for v2 modern
bool g_available = false;
u8 g_mac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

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

void setup_queue(u32 qidx, QueueState& q) {
    paddr_t q_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);  // 2 contiguous pages
    KASSERT(q_pa != 0, "virtio_net queue OOM");
    q.desc = arch::direct_ptr<VirtqDesc>(q_pa);
    q.avail = arch::direct_ptr<VirtqAvail>(q_pa + MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE * sizeof(VirtqDesc));
    q.used = arch::direct_ptr<VirtqUsed>(q_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES);
    q.last_used_idx = 0;

    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SEL_OFFSET) = qidx;
    KASSERT(mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NUM_MAX_OFFSET) >= MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE,
            "virtio_net queue too small");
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

}  // namespace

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
            break;
        }
    }

    if (g_mmio_base == 0) {
        g_available = false;
        lib::kprintf("[virtio-net] No VirtIO-Net NIC attached; running in loopback-only mode\n");
        return false;
    }

    g_hdr_len = (g_version == 1) ? 10 : 12;

    mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET) = 0;
    u32 status = MINIOS_DRIVERS_VIRTIO_NET_ACK_MASK | MINIOS_DRIVERS_VIRTIO_NET_DRIVER_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET) = status;

    u32 dev_feat = mmio32(MINIOS_DRIVERS_VIRTIO_NET_DEV_FEATURES_OFFSET);
    u32 drv_feat = dev_feat & MINIOS_DRIVERS_VIRTIO_NET_MAC_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_DRV_FEATURES_OFFSET) = drv_feat;

    if (g_version == 2) {
        status |= MINIOS_DRIVERS_VIRTIO_NET_FEATURES_OK_MASK;
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET) = status;
    }

    if (drv_feat & MINIOS_DRIVERS_VIRTIO_NET_MAC_MASK) {
        for (usize i = 0; i < 6; ++i) {
            g_mac[i] = mmio8(MINIOS_DRIVERS_VIRTIO_NET_CONFIG_MAC_OFFSET + i);
        }
    }

    // Queue 0 = RX, Queue 1 = TX
    setup_queue(0, g_rxq);
    setup_queue(1, g_txq);

    // Allocate 4 pages (16 KiB) for 8 x 2048B RX buffers + 1 page for TX buffer
    paddr_t rx_pool = mm::buddy::alloc_pages(2, /*zeroed=*/true);
    for (usize i = 0; i < MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE; ++i) {
        g_rx_bufs[i] = arch::direct_ptr<u8>(rx_pool + i * MINIOS_DRIVERS_VIRTIO_NET_RX_BUFFER_BYTES);
        g_rxq.desc[i].addr = arch::physical_address(g_rx_bufs[i]);
        g_rxq.desc[i].len = MINIOS_DRIVERS_VIRTIO_NET_RX_BUFFER_BYTES;
        g_rxq.desc[i].flags = MINIOS_DRIVERS_VIRTIO_NET_WRITE_MASK;
        g_rxq.desc[i].next = 0;
        g_rxq.avail->ring[i] = static_cast<u16>(i);
    }
    arch::fence_iorw_iorw();
    g_rxq.avail->idx = MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE;

    g_tx_buf = arch::direct_ptr<u8>(mm::buddy::alloc_page(/*zeroed=*/true));

    status |= MINIOS_DRIVERS_VIRTIO_NET_DRIVER_OK_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_STATUS_OFFSET) = status;
    arch::fence_iorw_iorw();
    mmio32(MINIOS_DRIVERS_VIRTIO_NET_QUEUE_NOTIFY_OFFSET) = 0;  // Notify device that RX buffers are posted

    g_available = true;
    lib::kprintf("[virtio-net] Found VirtIO-Net v%u at 0x%016lx (MAC %02x:%02x:%02x:%02x:%02x:%02x)\n", g_version,
                 g_mmio_base, g_mac[0], g_mac[1], g_mac[2], g_mac[3], g_mac[4], g_mac[5]);
    return true;
}

bool is_available() {
    return g_available;
}

void get_mac(u8 out_mac[6]) {
    memcpy(out_mac, g_mac, 6);
}

bool send_frame(const u8* frame, usize len) {
    if (!g_available || !frame) {
        return false;
    }
    if (len == 0 || len > mm::MINIOS_MM_PAGE_SIZE_BYTES - g_hdr_len) {
        return false;
    }

    sync::IrqLockGuard g(g_net_lock);

    // Zero VirtioNetHdr (no offloads requested) + copy raw Ethernet frame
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

    while (g_txq.used->idx == g_txq.last_used_idx) {
        arch::cpu_relax();
    }
    arch::fence_iorw_iorw();
    g_txq.last_used_idx = g_txq.used->idx;

    u32 isr = mmio32(MINIOS_DRIVERS_VIRTIO_NET_INT_STATUS_OFFSET);
    if (isr) {
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_INT_ACK_OFFSET) = isr;
    }
    return true;
}

usize recv_frame(u8* out_buf, usize max_len) {
    if (!g_available) {
        return 0;
    }

    sync::IrqLockGuard g(g_net_lock);
    arch::fence_iorw_iorw();
    if (g_rxq.used->idx == g_rxq.last_used_idx) {
        return 0;
    }

    u16 slot = g_rxq.last_used_idx % MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE;
    u32 desc_id = g_rxq.used->ring[slot].id;
    u32 total_len = g_rxq.used->ring[slot].len;
    ++g_rxq.last_used_idx;

    usize frame_len = 0;
    if (desc_id < MINIOS_DRIVERS_VIRTIO_NET_QUEUE_SIZE && total_len > g_hdr_len) {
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

    u32 isr = mmio32(MINIOS_DRIVERS_VIRTIO_NET_INT_STATUS_OFFSET);
    if (isr) {
        mmio32(MINIOS_DRIVERS_VIRTIO_NET_INT_ACK_OFFSET) = isr;
    }
    return frame_len;
}

}  // namespace drivers::virtio_net
