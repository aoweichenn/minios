#include "drivers/virtio_blk.hpp"

#include "arch/csr.hpp"
#include "lib/kprintf.hpp"
#include "lib/panic.hpp"
#include "lib/string.hpp"
#include "mm/buddy.hpp"
#include "sync/spinlock.hpp"

namespace drivers::virtio_blk {

namespace {

// VirtIO MMIO register offsets (v1 legacy & v2 modern)
constexpr u64 REG_MAGIC          = 0x000;
constexpr u64 REG_VERSION        = 0x004;
constexpr u64 REG_DEVICE_ID      = 0x008;
constexpr u64 REG_DEV_FEATURES   = 0x010;
constexpr u64 REG_DRV_FEATURES   = 0x020;
constexpr u64 REG_GUEST_PAGE_SZ  = 0x028;  // v1 only
constexpr u64 REG_QUEUE_SEL      = 0x030;
constexpr u64 REG_QUEUE_NUM_MAX  = 0x034;
constexpr u64 REG_QUEUE_NUM      = 0x038;
constexpr u64 REG_QUEUE_ALIGN    = 0x03C;  // v1 only
constexpr u64 REG_QUEUE_PFN      = 0x040;  // v1 only
constexpr u64 REG_QUEUE_READY    = 0x044;  // v2 only
constexpr u64 REG_QUEUE_NOTIFY   = 0x050;
constexpr u64 REG_INT_STATUS     = 0x060;
constexpr u64 REG_INT_ACK        = 0x064;
constexpr u64 REG_STATUS         = 0x070;
constexpr u64 REG_QUEUE_DESC_LO  = 0x080;  // v2 only
constexpr u64 REG_QUEUE_DESC_HI  = 0x084;
constexpr u64 REG_QUEUE_AVAIL_LO = 0x090;
constexpr u64 REG_QUEUE_AVAIL_HI = 0x094;
constexpr u64 REG_QUEUE_USED_LO  = 0x0A0;
constexpr u64 REG_QUEUE_USED_HI  = 0x0A4;
constexpr u64 REG_CONFIG_CAP_LO  = 0x100;
constexpr u64 REG_CONFIG_CAP_HI  = 0x104;

constexpr u32 VIRTIO_MAGIC      = 0x74726976U;  // "virt"
constexpr u32 VIRTIO_DEV_BLK    = 2U;
constexpr u32 STATUS_ACK        = 1U;
constexpr u32 STATUS_DRIVER     = 2U;
constexpr u32 STATUS_DRIVER_OK  = 4U;
constexpr u32 STATUS_FEATURES_OK = 8U;

constexpr u16 DESC_F_NEXT       = 1U;
constexpr u16 DESC_F_WRITE      = 2U;

constexpr u32 BLK_T_IN          = 0U;  // Read from device
constexpr u32 BLK_T_OUT         = 1U;  // Write to device

constexpr usize QSIZE = 8;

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

struct VirtioBlkReq {
    u32 type;
    u32 reserved;
    u64 sector;
};

sync::IrqSpinLock g_blk_lock;
paddr_t g_mmio_base = 0;
u32 g_version = 0;
bool g_real_virtio = false;
u64 g_total_blocks = 0;

// DMA Virtqueue memory (two contiguous 4 KiB pages for v1 compatibility & v2 simplicity)
VirtqDesc*  g_desc  = nullptr;
VirtqAvail* g_avail = nullptr;
VirtqUsed*  g_used  = nullptr;
u16 g_last_used_idx = 0;

// DMA request header + bounce buffer (aligned in physical RAM)
VirtioBlkReq* g_req_hdr = nullptr;
u8* g_dma_buf = nullptr;
volatile u8* g_req_status = nullptr;

// Fallback RAM disk (when QEMU has no -drive attached)
u8* g_ramdisk = nullptr;
constexpr u64 RAMDISK_BLOCKS = 512;  // 2 MiB

// Fault injection state for WAL crash testing
u32 g_crash_countdown = 0;
bool g_crashed = false;

inline volatile u32& mmio32(u64 off) {
    return *reinterpret_cast<volatile u32*>(g_mmio_base + off);
}

bool do_virtio_io(u64 block_no, void* buf, bool is_write) {
    if (is_write) {
        memcpy(g_dma_buf, buf, BLOCK_SIZE);
    }

    g_req_hdr->type = is_write ? BLK_T_OUT : BLK_T_IN;
    g_req_hdr->reserved = 0;
    g_req_hdr->sector = block_no * (BLOCK_SIZE / 512ULL);
    *g_req_status = 0xFF;

    // 3-descriptor chain: [0] req header (RO) -> [1] 4 KiB data -> [2] 1B status (WO)
    g_desc[0].addr  = reinterpret_cast<paddr_t>(g_req_hdr);
    g_desc[0].len   = sizeof(VirtioBlkReq);
    g_desc[0].flags = DESC_F_NEXT;
    g_desc[0].next  = 1;

    g_desc[1].addr  = reinterpret_cast<paddr_t>(g_dma_buf);
    g_desc[1].len   = BLOCK_SIZE;
    g_desc[1].flags = DESC_F_NEXT | (is_write ? 0U : DESC_F_WRITE);
    g_desc[1].next  = 2;

    g_desc[2].addr  = reinterpret_cast<paddr_t>(const_cast<u8*>(g_req_status));
    g_desc[2].len   = 1;
    g_desc[2].flags = DESC_F_WRITE;
    g_desc[2].next  = 0;

    g_avail->ring[g_avail->idx % QSIZE] = 0;
    arch::fence_iorw_iorw();
    g_avail->idx = static_cast<u16>(g_avail->idx + 1);
    arch::fence_iorw_iorw();

    mmio32(REG_QUEUE_NOTIFY) = 0;

    // Poll Used ring for DMA completion
    while (g_used->idx == g_last_used_idx) {
        arch::cpu_relax();
    }
    arch::fence_iorw_iorw();
    g_last_used_idx = g_used->idx;

    // Ack interrupt status
    u32 isr = mmio32(REG_INT_STATUS);
    if (isr) {
        mmio32(REG_INT_ACK) = isr;
    }

    if (*g_req_status != 0) {
        return false;
    }
    if (!is_write) {
        memcpy(buf, g_dma_buf, BLOCK_SIZE);
    }
    return true;
}

}  // namespace

bool init() {
    // Scan QEMU virt VirtIO MMIO slots 0x10001000 .. 0x10008000
    for (paddr_t base = 0x10001000ULL; base <= 0x10008000ULL; base += 0x1000ULL) {
        auto* regs = reinterpret_cast<volatile u32*>(base);
        u32 magic = regs[REG_MAGIC / 4];
        u32 ver   = regs[REG_VERSION / 4];
        u32 devid = regs[REG_DEVICE_ID / 4];
        if (magic == VIRTIO_MAGIC && devid == VIRTIO_DEV_BLK && (ver == 1 || ver == 2)) {
            g_mmio_base = base;
            g_version = ver;
            break;
        }
    }

    if (g_mmio_base != 0) {
        // Reset & negotiate minimal VirtIO features
        mmio32(REG_STATUS) = 0;
        u32 status = STATUS_ACK | STATUS_DRIVER;
        mmio32(REG_STATUS) = status;

        (void)mmio32(REG_DEV_FEATURES);
        mmio32(REG_DRV_FEATURES) = 0;  // Request simplest baseline feature set

        if (g_version == 2) {
            status |= STATUS_FEATURES_OK;
            mmio32(REG_STATUS) = status;
        }

        // Allocate 2 contiguous zeroed pages for Virtqueue (page 0: desc+avail, page 1: used)
        paddr_t q_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
        KASSERT(q_pa != 0, "virtio_blk queue OOM");
        g_desc  = reinterpret_cast<VirtqDesc*>(q_pa);
        g_avail = reinterpret_cast<VirtqAvail*>(q_pa + QSIZE * sizeof(VirtqDesc));
        g_used  = reinterpret_cast<VirtqUsed*>(q_pa + PAGE_SIZE);
        g_last_used_idx = 0;

        // Allocate DMA bounce buffer (2 pages: page 0 = 4 KiB data, page 1 = req hdr + status)
        paddr_t dma_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
        g_dma_buf    = reinterpret_cast<u8*>(dma_pa);
        g_req_hdr    = reinterpret_cast<VirtioBlkReq*>(dma_pa + PAGE_SIZE);
        g_req_status = reinterpret_cast<volatile u8*>(dma_pa + PAGE_SIZE + 64);

        mmio32(REG_QUEUE_SEL) = 0;
        KASSERT(mmio32(REG_QUEUE_NUM_MAX) >= QSIZE, "virtio_blk queue too small");
        mmio32(REG_QUEUE_NUM) = QSIZE;

        if (g_version == 1) {
            mmio32(REG_GUEST_PAGE_SZ) = PAGE_SIZE;
            mmio32(REG_QUEUE_ALIGN) = PAGE_SIZE;
            mmio32(REG_QUEUE_PFN) = static_cast<u32>(q_pa >> PAGE_SHIFT);
        } else {
            paddr_t desc_pa  = reinterpret_cast<paddr_t>(g_desc);
            paddr_t avail_pa = reinterpret_cast<paddr_t>(g_avail);
            paddr_t used_pa  = reinterpret_cast<paddr_t>(g_used);
            mmio32(REG_QUEUE_DESC_LO)  = static_cast<u32>(desc_pa & 0xFFFFFFFFULL);
            mmio32(REG_QUEUE_DESC_HI)  = static_cast<u32>(desc_pa >> 32);
            mmio32(REG_QUEUE_AVAIL_LO) = static_cast<u32>(avail_pa & 0xFFFFFFFFULL);
            mmio32(REG_QUEUE_AVAIL_HI) = static_cast<u32>(avail_pa >> 32);
            mmio32(REG_QUEUE_USED_LO)  = static_cast<u32>(used_pa & 0xFFFFFFFFULL);
            mmio32(REG_QUEUE_USED_HI)  = static_cast<u32>(used_pa >> 32);
            mmio32(REG_QUEUE_READY)    = 1;
        }

        status |= STATUS_DRIVER_OK;
        mmio32(REG_STATUS) = status;

        u64 sectors = static_cast<u64>(mmio32(REG_CONFIG_CAP_LO)) |
                      (static_cast<u64>(mmio32(REG_CONFIG_CAP_HI)) << 32);
        g_total_blocks = sectors / (BLOCK_SIZE / 512ULL);
        g_real_virtio = true;

        kprintf("[virtio-blk] Found VirtIO-MMIO v%u at 0x%016lx (%lu blocks = %lu KiB)\n",
                g_version, g_mmio_base, g_total_blocks, g_total_blocks * 4ULL);
        return true;
    }

    // Fallback: allocate a 2 MiB RAM disk (order 9 = 512 pages) so VFS/minifs works without -drive
    paddr_t rd_pa = mm::buddy::alloc_pages(9, /*zeroed=*/true);
    KASSERT(rd_pa != 0, "ramdisk OOM");
    g_ramdisk = reinterpret_cast<u8*>(rd_pa);
    g_total_blocks = RAMDISK_BLOCKS;
    g_real_virtio = false;
    kprintf("[virtio-blk] No VirtIO disk attached; using 2 MiB RAM-disk fallback (%lu blocks)\n",
            g_total_blocks);
    return true;
}

bool is_real_virtio() { return g_real_virtio; }
u64 total_blocks()    { return g_total_blocks; }

bool read_block(u64 block_no, void* buf) {
    if (block_no >= g_total_blocks) return false;
    sync::IrqLockGuard g(g_blk_lock);
    if (g_real_virtio) {
        return do_virtio_io(block_no, buf, /*is_write=*/false);
    }
    memcpy(buf, g_ramdisk + block_no * BLOCK_SIZE, BLOCK_SIZE);
    return true;
}

bool write_block(u64 block_no, const void* buf) {
    if (block_no >= g_total_blocks) return false;
    sync::IrqLockGuard g(g_blk_lock);

    if (g_crashed) {
        return false;
    }
    if (g_crash_countdown > 0) {
        --g_crash_countdown;
        if (g_crash_countdown == 0) {
            g_crashed = true;
            return false;  // Simulated sudden power loss!
        }
    }

    if (g_real_virtio) {
        return do_virtio_io(block_no, const_cast<void*>(buf), /*is_write=*/true);
    }
    memcpy(g_ramdisk + block_no * BLOCK_SIZE, buf, BLOCK_SIZE);
    return true;
}

void set_crash_after_writes(u32 n) {
    sync::IrqLockGuard g(g_blk_lock);
    g_crash_countdown = n;
    g_crashed = false;
}

void clear_crash_injection() {
    sync::IrqLockGuard g(g_blk_lock);
    g_crash_countdown = 0;
    g_crashed = false;
}

}  // namespace drivers::virtio_blk
