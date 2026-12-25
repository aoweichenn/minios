#include <arch/address.hpp>
#include <arch/csr.hpp>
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
constexpr u64 kRegMagic = 0x000;
constexpr u64 kRegVersion = 0x004;
constexpr u64 kRegDeviceId = 0x008;
constexpr u64 kRegDevFeatures = 0x010;
constexpr u64 kRegDrvFeatures = 0x020;
constexpr u64 kRegGuestPageSz = 0x028;  // v1 only
constexpr u64 kRegQueueSel = 0x030;
constexpr u64 kRegQueueNumMax = 0x034;
constexpr u64 kRegQueueNum = 0x038;
constexpr u64 kRegQueueAlign = 0x03C;  // v1 only
constexpr u64 kRegQueuePfn = 0x040;    // v1 only
constexpr u64 kRegQueueReady = 0x044;  // v2 only
constexpr u64 kRegQueueNotify = 0x050;
constexpr u64 kRegIntStatus = 0x060;
constexpr u64 kRegIntAck = 0x064;
constexpr u64 kRegStatus = 0x070;
constexpr u64 kRegQueueDescLo = 0x080;  // v2 only
constexpr u64 kRegQueueDescHi = 0x084;
constexpr u64 kRegQueueAvailLo = 0x090;
constexpr u64 kRegQueueAvailHi = 0x094;
constexpr u64 kRegQueueUsedLo = 0x0A0;
constexpr u64 kRegQueueUsedHi = 0x0A4;
constexpr u64 kRegConfigCapLo = 0x100;
constexpr u64 kRegConfigCapHi = 0x104;

constexpr u32 kVirtioMagic = 0x74726976U;  // "virt"
constexpr u32 kVirtioDevBlk = 2U;
constexpr u32 kStatusAck = 1U;
constexpr u32 kStatusDriver = 2U;
constexpr u32 kStatusDriverOk = 4U;
constexpr u32 kStatusFeaturesOk = 8U;

constexpr u16 kDescFNext = 1U;
constexpr u16 kDescFWrite = 2U;

constexpr u32 kBlkTIn = 0U;   // Read from device
constexpr u32 kBlkTOut = 1U;  // Write to device

constexpr usize kQsize = 8;

struct VirtqDesc {
    u64 addr;
    u32 len;
    u16 flags;
    u16 next;
};

struct VirtqAvail {
    u16 flags;
    u16 idx;
    u16 ring[kQsize];
};

struct VirtqUsedElem {
    u32 id;
    u32 len;
};

struct VirtqUsed {
    u16 flags;
    u16 idx;
    VirtqUsedElem ring[kQsize];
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
constexpr u64 kRamdiskBlocks = 512;  // 2 MiB

// Fault injection state for WAL crash testing
u32 g_crash_countdown = 0;
bool g_crashed = false;

inline volatile u32& mmio32(u64 off) {
    return *arch::direct_ptr<volatile u32>(g_mmio_base + off);
}

bool do_virtio_io(u64 block_no, void* buf, bool is_write) {
    if (is_write) {
        memcpy(g_dma_buf, buf, kBlockSize);
    }

    g_req_hdr->type = is_write ? kBlkTOut : kBlkTIn;
    g_req_hdr->reserved = 0;
    g_req_hdr->sector = block_no * (kBlockSize / 512ULL);
    *g_req_status = 0xFF;

    // 3-descriptor chain: [0] req header (RO) -> [1] 4 KiB data -> [2] 1B status (WO)
    g_desc[0].addr = arch::physical_address(g_req_hdr);
    g_desc[0].len = sizeof(VirtioBlkReq);
    g_desc[0].flags = kDescFNext;
    g_desc[0].next = 1;

    g_desc[1].addr = arch::physical_address(g_dma_buf);
    g_desc[1].len = kBlockSize;
    g_desc[1].flags = kDescFNext | (is_write ? 0U : kDescFWrite);
    g_desc[1].next = 2;

    g_desc[2].addr = arch::physical_address(const_cast<u8*>(g_req_status));
    g_desc[2].len = 1;
    g_desc[2].flags = kDescFWrite;
    g_desc[2].next = 0;

    g_avail->ring[g_avail->idx % kQsize] = 0;
    arch::fence_iorw_iorw();
    g_avail->idx = static_cast<u16>(g_avail->idx + 1);
    arch::fence_iorw_iorw();

    mmio32(kRegQueueNotify) = 0;

    // Poll Used ring for DMA completion
    while (g_used->idx == g_last_used_idx) {
        arch::cpu_relax();
    }
    arch::fence_iorw_iorw();
    g_last_used_idx = g_used->idx;

    // Ack interrupt status
    u32 isr = mmio32(kRegIntStatus);
    if (isr) {
        mmio32(kRegIntAck) = isr;
    }

    if (*g_req_status != 0) {
        return false;
    }
    if (!is_write) {
        memcpy(buf, g_dma_buf, kBlockSize);
    }
    return true;
}

}  // namespace

bool init() {
    // Scan QEMU virt VirtIO MMIO slots 0x10001000 .. 0x10008000
    for (paddr_t base = 0x10001000ULL; base <= 0x10008000ULL; base += 0x1000ULL) {
        auto* regs = arch::direct_ptr<volatile u32>(base);
        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        u32 magic = regs[kRegMagic / 4];
        u32 ver = regs[kRegVersion / 4];
        u32 devid = regs[kRegDeviceId / 4];
        if (magic == kVirtioMagic && devid == kVirtioDevBlk && (ver == 1 || ver == 2)) {
            g_mmio_base = base;
            g_version = ver;
            break;
        }
    }

    if (g_mmio_base != 0) {
        // Reset & negotiate minimal VirtIO features
        mmio32(kRegStatus) = 0;
        u32 status = kStatusAck | kStatusDriver;
        mmio32(kRegStatus) = status;

        (void)mmio32(kRegDevFeatures);
        mmio32(kRegDrvFeatures) = 0;  // Request simplest baseline feature set

        if (g_version == 2) {
            status |= kStatusFeaturesOk;
            mmio32(kRegStatus) = status;
        }

        // Allocate 2 contiguous zeroed pages for Virtqueue (page 0: desc+avail, page 1: used)
        paddr_t q_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
        KASSERT(q_pa != 0, "virtio_blk queue OOM");
        g_desc = arch::direct_ptr<VirtqDesc>(q_pa);
        g_avail = arch::direct_ptr<VirtqAvail>(q_pa + kQsize * sizeof(VirtqDesc));
        g_used = arch::direct_ptr<VirtqUsed>(q_pa + mm::kPageSize);
        g_last_used_idx = 0;

        // Allocate DMA bounce buffer (2 pages: page 0 = 4 KiB data, page 1 = req hdr + status)
        paddr_t dma_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
        g_dma_buf = arch::direct_ptr<u8>(dma_pa);
        g_req_hdr = arch::direct_ptr<VirtioBlkReq>(dma_pa + mm::kPageSize);
        g_req_status = arch::direct_ptr<volatile u8>(dma_pa + mm::kPageSize + 64);

        mmio32(kRegQueueSel) = 0;
        KASSERT(mmio32(kRegQueueNumMax) >= kQsize, "virtio_blk queue too small");
        mmio32(kRegQueueNum) = kQsize;

        if (g_version == 1) {
            mmio32(kRegGuestPageSz) = mm::kPageSize;
            mmio32(kRegQueueAlign) = mm::kPageSize;
            mmio32(kRegQueuePfn) = static_cast<u32>(q_pa >> mm::kPageShift);
        } else {
            paddr_t desc_pa = arch::physical_address(g_desc);
            paddr_t avail_pa = arch::physical_address(g_avail);
            paddr_t used_pa = arch::physical_address(g_used);
            mmio32(kRegQueueDescLo) = static_cast<u32>(desc_pa & 0xFFFFFFFFULL);
            mmio32(kRegQueueDescHi) = static_cast<u32>(desc_pa >> 32);
            mmio32(kRegQueueAvailLo) = static_cast<u32>(avail_pa & 0xFFFFFFFFULL);
            mmio32(kRegQueueAvailHi) = static_cast<u32>(avail_pa >> 32);
            mmio32(kRegQueueUsedLo) = static_cast<u32>(used_pa & 0xFFFFFFFFULL);
            mmio32(kRegQueueUsedHi) = static_cast<u32>(used_pa >> 32);
            mmio32(kRegQueueReady) = 1;
        }

        status |= kStatusDriverOk;
        mmio32(kRegStatus) = status;

        u64 sectors = static_cast<u64>(mmio32(kRegConfigCapLo)) | (static_cast<u64>(mmio32(kRegConfigCapHi)) << 32);
        g_total_blocks = sectors / (kBlockSize / 512ULL);
        g_real_virtio = true;

        lib::kprintf("[virtio-blk] Found VirtIO-MMIO v%u at 0x%016lx (%lu blocks = %lu KiB)\n", g_version, g_mmio_base,
                     g_total_blocks, g_total_blocks * u64{4});
        return true;
    }

    // Fallback: allocate a 2 MiB RAM disk (order 9 = 512 pages) so VFS/minifs works without -drive
    paddr_t rd_pa = mm::buddy::alloc_pages(9, /*zeroed=*/true);
    KASSERT(rd_pa != 0, "ramdisk OOM");
    g_ramdisk = arch::direct_ptr<u8>(rd_pa);
    g_total_blocks = kRamdiskBlocks;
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

bool read_block(u64 block_no, void* buf) {
    if (block_no >= g_total_blocks) {
        return false;
    }
    sync::IrqLockGuard g(g_blk_lock);
    if (g_real_virtio) {
        return do_virtio_io(block_no, buf, /*is_write=*/false);
    }
    memcpy(buf, g_ramdisk + block_no * kBlockSize, kBlockSize);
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
    memcpy(g_ramdisk + block_no * kBlockSize, buf, kBlockSize);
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
