#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <drivers/virtio.hpp>
#include <drivers/virtio_blk.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace drivers::virtio_blk {

namespace {

// VirtIO MMIO register offsets (v1 legacy & v2 modern)
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_MAGIC_OFFSET = 0x000;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_VERSION_OFFSET = 0x004;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_ID_OFFSET = 0x008;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_DEV_FEATURES_OFFSET = 0x010;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_DRV_FEATURES_OFFSET = 0x020;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_GUEST_PAGE_SZ_OFFSET = 0x028;  // v1 only
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SEL_OFFSET = 0x030;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NUM_MAX_OFFSET = 0x034;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NUM_OFFSET = 0x038;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_ALIGN_OFFSET = 0x03C;  // v1 only
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_PFN_OFFSET = 0x040;    // v1 only
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_READY_OFFSET = 0x044;  // v2 only
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NOTIFY_OFFSET = 0x050;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_INT_STATUS_OFFSET = 0x060;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_INT_ACK_OFFSET = 0x064;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET = 0x070;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_DESC_LO_OFFSET = 0x080;  // v2 only
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_DESC_HI_OFFSET = 0x084;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_AVAIL_LO_OFFSET = 0x090;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_AVAIL_HI_OFFSET = 0x094;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_USED_LO_OFFSET = 0x0A0;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_USED_HI_OFFSET = 0x0A4;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_CONFIG_CAP_LO_OFFSET = 0x100;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_CONFIG_CAP_HI_OFFSET = 0x104;

constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_MAGIC = 0x74726976U;  // "virt"
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_ID = 2U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_ACK_MASK = 1U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_MASK = 2U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_OK_MASK = 4U;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_FEATURES_OK_MASK = 8U;

constexpr u16 MINIOS_DRIVERS_VIRTIO_BLK_NEXT_MASK = 1U;
constexpr u16 MINIOS_DRIVERS_VIRTIO_BLK_WRITE_MASK = 2U;

constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_READ_TYPE = 0U;   // Read from device
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_WRITE_TYPE = 1U;  // Write to device

constexpr usize MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE = 8;

struct VirtqDesc {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};

struct VirtqAvail {
    u16 flags;
    u16 idx;
    u16 ring[MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE];
};

struct VirtqUsedElem {
    u32 id;
    u32 len;
};

struct VirtqUsed {
    u16 flags;
    u16 idx;
    VirtqUsedElem ring[MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE];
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
VirtqDesc* g_desc = nullptr;
VirtqAvail* g_avail = nullptr;
VirtqUsed* g_used = nullptr;
u16 g_last_used_idx = 0;

// DMA request header + bounce buffer (aligned in physical RAM)
VirtioBlkReq* g_req_hdr = nullptr;
u8* g_dma_buf = nullptr;
volatile u8* g_req_status = nullptr;

// Fallback RAM disk (when QEMU has no -drive attached)
u8* g_ramdisk = nullptr;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_RAMDISK_BLOCKS = 512;  // 2 MiB

// Fault injection state for WAL crash testing
u32 g_crash_countdown = 0;
bool g_crashed = false;
u32 g_read_countdown = 0;

inline volatile u32& mmio32(u64 off) {
    return *arch::direct_ptr<volatile u32>(g_mmio_base + off);
}

bool do_virtio_io(u64 block_no, void* buf, bool is_write) {
    if (is_write) {
        memcpy(g_dma_buf, buf, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    }

    g_req_hdr->type = is_write ? MINIOS_DRIVERS_VIRTIO_BLK_WRITE_TYPE : MINIOS_DRIVERS_VIRTIO_BLK_READ_TYPE;
    g_req_hdr->reserved = 0;
    g_req_hdr->sector = block_no * (MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / 512ULL);
    *g_req_status = 0xFF;

    // 3-descriptor chain: [0] req header (RO) -> [1] 4 KiB data -> [2] 1B status (WO)
    g_desc[0].addr = arch::physical_address(g_req_hdr);
    g_desc[0].len = sizeof(VirtioBlkReq);
    g_desc[0].flags = MINIOS_DRIVERS_VIRTIO_BLK_NEXT_MASK;
    g_desc[0].next = 1;

    g_desc[1].addr = arch::physical_address(g_dma_buf);
    g_desc[1].len = MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES;
    g_desc[1].flags = MINIOS_DRIVERS_VIRTIO_BLK_NEXT_MASK | (is_write ? 0U : MINIOS_DRIVERS_VIRTIO_BLK_WRITE_MASK);
    g_desc[1].next = 2;

    g_desc[2].addr = arch::physical_address(const_cast<u8*>(g_req_status));
    g_desc[2].len = 1;
    g_desc[2].flags = MINIOS_DRIVERS_VIRTIO_BLK_WRITE_MASK;
    g_desc[2].next = 0;

    g_avail->ring[g_avail->idx % MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE] = 0;
    arch::fence_iorw_iorw();
    g_avail->idx = static_cast<u16>(g_avail->idx + 1);
    arch::fence_iorw_iorw();

    mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NOTIFY_OFFSET) = 0;

    // Poll Used ring for DMA completion
    while (g_used->idx == g_last_used_idx) {
        arch::cpu_relax();
    }
    arch::fence_iorw_iorw();
    g_last_used_idx = g_used->idx;

    // Ack interrupt status
    u32 isr = mmio32(MINIOS_DRIVERS_VIRTIO_BLK_INT_STATUS_OFFSET);
    if (isr) {
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_INT_ACK_OFFSET) = isr;
    }

    if (*g_req_status != 0) {
        return false;
    }
    if (!is_write) {
        memcpy(buf, g_dma_buf, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    }
    return true;
}

}  // namespace

bool init() {
    // Scan QEMU virt VirtIO MMIO slots 0x10001000 .. 0x10008000
    for (paddr_t base = 0x10001000ULL; base <= 0x10008000ULL; base += 0x1000ULL) {
        auto* regs = arch::direct_ptr<volatile u32>(base);
        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        u32 magic = regs[MINIOS_DRIVERS_VIRTIO_BLK_MAGIC_OFFSET / 4];
        u32 ver = regs[MINIOS_DRIVERS_VIRTIO_BLK_VERSION_OFFSET / 4];
        u32 devid = regs[MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_ID_OFFSET / 4];
        if (!virtio::supports_version(ver)) {
            continue;
        }
        if (magic == MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_MAGIC && devid == MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_ID) {
            g_mmio_base = base;
            g_version = ver;
            break;
        }
    }

    if (g_mmio_base != 0) {
        // Reset & negotiate minimal VirtIO features
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET) = 0;
        u32 status = MINIOS_DRIVERS_VIRTIO_BLK_ACK_MASK | MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_MASK;
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET) = status;

        (void)mmio32(MINIOS_DRIVERS_VIRTIO_BLK_DEV_FEATURES_OFFSET);
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_DRV_FEATURES_OFFSET) = 0;  // Request simplest baseline feature set

        if (g_version == 2) {
            status |= MINIOS_DRIVERS_VIRTIO_BLK_FEATURES_OK_MASK;
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET) = status;
        }

        // Allocate 2 contiguous zeroed pages for Virtqueue (page 0: desc+avail, page 1: used)
        paddr_t q_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
        KASSERT(q_pa != 0, "virtio_blk queue OOM");
        g_desc = arch::direct_ptr<VirtqDesc>(q_pa);
        g_avail = arch::direct_ptr<VirtqAvail>(q_pa + MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE * sizeof(VirtqDesc));
        g_used = arch::direct_ptr<VirtqUsed>(q_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES);
        g_last_used_idx = 0;

        // Allocate DMA bounce buffer (2 pages: page 0 = 4 KiB data, page 1 = req hdr + status)
        paddr_t dma_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
        g_dma_buf = arch::direct_ptr<u8>(dma_pa);
        g_req_hdr = arch::direct_ptr<VirtioBlkReq>(dma_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES);
        g_req_status = arch::direct_ptr<volatile u8>(dma_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES + 64);

        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SEL_OFFSET) = 0;
        KASSERT(mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NUM_MAX_OFFSET) >= MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE,
                "virtio_blk queue too small");
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NUM_OFFSET) = MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE;

        if (g_version == 1) {
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_GUEST_PAGE_SZ_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_ALIGN_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_PFN_OFFSET) =
                static_cast<u32>(q_pa >> mm::MINIOS_MM_PAGE_OFFSET_BITS);
        } else {
            paddr_t desc_pa = arch::physical_address(g_desc);
            paddr_t avail_pa = arch::physical_address(g_avail);
            paddr_t used_pa = arch::physical_address(g_used);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_DESC_LO_OFFSET) = static_cast<u32>(desc_pa & 0xFFFFFFFFULL);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_DESC_HI_OFFSET) = static_cast<u32>(desc_pa >> 32);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_AVAIL_LO_OFFSET) = static_cast<u32>(avail_pa & 0xFFFFFFFFULL);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_AVAIL_HI_OFFSET) = static_cast<u32>(avail_pa >> 32);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_USED_LO_OFFSET) = static_cast<u32>(used_pa & 0xFFFFFFFFULL);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_USED_HI_OFFSET) = static_cast<u32>(used_pa >> 32);
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_READY_OFFSET) = 1;
        }

        status |= MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_OK_MASK;
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET) = status;

        u64 sectors = static_cast<u64>(mmio32(MINIOS_DRIVERS_VIRTIO_BLK_CONFIG_CAP_LO_OFFSET)) |
                      (static_cast<u64>(mmio32(MINIOS_DRIVERS_VIRTIO_BLK_CONFIG_CAP_HI_OFFSET)) << 32);
        g_total_blocks = sectors / (MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / 512ULL);
        g_real_virtio = true;

        lib::kprintf("[virtio-blk] Found VirtIO-MMIO v%u at 0x%016lx (%lu blocks = %lu KiB)\n", g_version, g_mmio_base,
                     g_total_blocks, g_total_blocks * u64{4});
        return true;
    }

    // Fallback: allocate a 2 MiB RAM disk (order 9 = 512 pages) so VFS/minifs works without -drive
    paddr_t rd_pa = mm::buddy::alloc_pages(9, /*zeroed=*/true);
    KASSERT(rd_pa != 0, "ramdisk OOM");
    g_ramdisk = arch::direct_ptr<u8>(rd_pa);
    g_total_blocks = MINIOS_DRIVERS_VIRTIO_BLK_RAMDISK_BLOCKS;
    g_real_virtio = false;
    lib::kprintf("[virtio-blk] No VirtIO disk attached; using 2 MiB RAM-disk fallback (%lu blocks)\n", g_total_blocks);
    return true;
}

bool is_real_virtio() {
    return g_real_virtio;
}
u64 total_blocks() {
    return g_total_blocks;
}

void fail_read_once(u32 nth) {
    sync::IrqLockGuard guard(g_blk_lock);
    g_read_countdown = nth;
}

bool read_block(u64 block_no, void* buf) {
    if (block_no >= g_total_blocks) {
        return false;
    }
    sync::IrqLockGuard g(g_blk_lock);
    if (g_read_countdown != 0) {
        --g_read_countdown;
        if (g_read_countdown == 0) {
            return false;
        }
    }
    if (g_real_virtio) {
        return do_virtio_io(block_no, buf, /*is_write=*/false);
    }
    memcpy(buf, g_ramdisk + block_no * MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    return true;
}

bool write_block(u64 block_no, const void* buf) {
    if (block_no >= g_total_blocks) {
        return false;
    }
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
    memcpy(g_ramdisk + block_no * MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, buf, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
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
