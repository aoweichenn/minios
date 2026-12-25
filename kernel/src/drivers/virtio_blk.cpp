#include <arch/csr.hpp>
#include <drivers/virtio_blk.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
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
bool g_is_pci = false;
u64 g_total_blocks = 0;

// Modern VirtIO 1.0 PCI transport state (used by UTM's virtio-blk-pci & QEMU
// PCI)
struct VirtioPciCommonCfg {
    volatile u32 device_feature_select;
    volatile u32 device_feature;
    volatile u32 driver_feature_select;
    volatile u32 driver_feature;
    volatile u16 msix_config;
    volatile u16 num_queues;
    volatile u8 device_status;
    volatile u8 config_generation;
    volatile u16 queue_select;
    volatile u16 queue_size;
    volatile u16 queue_msix_vector;
    volatile u16 queue_enable;
    volatile u16 queue_notify_off;
    volatile u32 queue_desc_lo;
    volatile u32 queue_desc_hi;
    volatile u32 queue_driver_lo;
    volatile u32 queue_driver_hi;
    volatile u32 queue_device_lo;
    volatile u32 queue_device_hi;
};

VirtioPciCommonCfg* g_pci_common = nullptr;
vaddr_t g_pci_notify_base = 0;
u32 g_pci_notify_mult = 0;
u16 g_pci_q_notify_off = 0;
volatile u8* g_pci_isr = nullptr;
vaddr_t g_pci_dev_cfg = 0;

// DMA Virtqueue memory (two contiguous 4 KiB pages for v1 compatibility & v2
// simplicity)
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
    return *reinterpret_cast<volatile u32*>(g_mmio_base + off);
}

bool do_virtio_io(u64 block_no, void* buf, bool is_write) {
    if (is_write) {
        memcpy(g_dma_buf, buf, kBlockSize);
    }

    g_req_hdr->type = is_write ? kBlkTOut : kBlkTIn;
    g_req_hdr->reserved = 0;
    g_req_hdr->sector = block_no * (kBlockSize / 512ULL);
    *g_req_status = 0xFF;

    // 3-descriptor chain: [0] req header (RO) -> [1] 4 KiB data -> [2] 1B
    // status (WO)
    g_desc[0].addr = reinterpret_cast<paddr_t>(g_req_hdr);
    g_desc[0].len = sizeof(VirtioBlkReq);
    g_desc[0].flags = kDescFNext;
    g_desc[0].next = 1;

    g_desc[1].addr = reinterpret_cast<paddr_t>(g_dma_buf);
    g_desc[1].len = kBlockSize;
    g_desc[1].flags = kDescFNext | (is_write ? 0U : kDescFWrite);
    g_desc[1].next = 2;

    g_desc[2].addr = reinterpret_cast<paddr_t>(const_cast<u8*>(g_req_status));
    g_desc[2].len = 1;
    g_desc[2].flags = kDescFWrite;
    g_desc[2].next = 0;

    g_avail->ring[g_avail->idx % kQsize] = 0;
    arch::fence_iorw_iorw();
    g_avail->idx = static_cast<u16>(g_avail->idx + 1);
    arch::fence_iorw_iorw();

    if (g_is_pci) {
        auto* notify = reinterpret_cast<volatile u16*>(g_pci_notify_base +
                                                       static_cast<u64>(g_pci_q_notify_off) * g_pci_notify_mult);
        *notify = 0;
    } else {
        mmio32(kRegQueueNotify) = 0;
    }

    // Poll Used ring for DMA completion
    while (g_used->idx == g_last_used_idx) {
        arch::cpu_relax();
    }
    arch::fence_iorw_iorw();
    g_last_used_idx = g_used->idx;

    // Ack interrupt status
    if (g_is_pci) {
        if (g_pci_isr) {
            (void)*g_pci_isr;
        }
    } else {
        u32 isr = mmio32(kRegIntStatus);
        if (isr) {
            mmio32(kRegIntAck) = isr;
        }
    }

    if (*g_req_status != 0) {
        return false;
    }
    if (!is_write) {
        memcpy(buf, g_dma_buf, kBlockSize);
    }
    return true;
}

void alloc_virtqueue_and_dma() {
    paddr_t q_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
    KASSERT(q_pa != 0, "virtio_blk queue OOM");
    g_desc = reinterpret_cast<VirtqDesc*>(q_pa);
    g_avail = reinterpret_cast<VirtqAvail*>(q_pa + kQsize * sizeof(VirtqDesc));
    g_used = reinterpret_cast<VirtqUsed*>(q_pa + mm::kPageSize);
    g_last_used_idx = 0;

    paddr_t dma_pa = mm::buddy::alloc_pages(1, /*zeroed=*/true);
    KASSERT(dma_pa != 0, "virtio_blk dma OOM");
    g_dma_buf = reinterpret_cast<u8*>(dma_pa);
    g_req_hdr = reinterpret_cast<VirtioBlkReq*>(dma_pa + mm::kPageSize);
    g_req_status = reinterpret_cast<volatile u8*>(dma_pa + mm::kPageSize + 64);
}

bool probe_virtio_pci() {
    u64 next_bar_pa = mm::sv39::kPciMmioPa + 0x100000ULL;  // Start at +1 MiB in PCI MMIO window

    for (u32 dev = 0; dev < 32; ++dev) {
        vaddr_t cfg = mm::sv39::kPciEcamVa + (static_cast<u64>(dev) << 15);
        auto cfg8 = [&](u32 off)->volatile u8& {
            return *reinterpret_cast<volatile u8*>(cfg + off);
        };
        auto cfg16 = [&](u32 off)->volatile u16& {
            return *reinterpret_cast<volatile u16*>(cfg + off);
        };
        auto cfg32 = [&](u32 off)->volatile u32& {
            return *reinterpret_cast<volatile u32*>(cfg + off);
        };

        // NOLINTNEXTLINE(clang-analyzer-core.FixedAddressDereference) -- MMIO
        u16 vendor = cfg16(0x00);
        u16 devid = cfg16(0x02);
        if (vendor != 0x1AF4U || (devid != 0x1001U && devid != 0x1042U)) {
            continue;
        }

        // Assign 32-bit/64-bit Memory BARs inside QEMU virt's PCI MMIO window
        vaddr_t bar_va[6] = {0, 0, 0, 0, 0, 0};
        for (u32 b = 0; b < 6; ++b) {
            u32 off = 0x10U + b * 4U;
            u32 orig = cfg32(off);
            if ((orig & 1U) != 0U) {
                continue;  // Skip legacy I/O BAR
            }
            bool is64 = ((orig >> 1) & 3U) == 2U;
            cfg32(off) = 0xFFFFFFFFU;
            u32 mask = cfg32(off);
            if (mask == 0U || mask == 0xFFFFFFFFU) {
                cfg32(off) = 0U;
                if (is64) {
                    ++b;
                }
                continue;
            }
            u64 size = static_cast<u64>(~(mask & ~0xFU) + 1U);
            if (size < 0x1000ULL) {
                size = 0x1000ULL;
            }
            next_bar_pa = (next_bar_pa + size - 1ULL) & ~(size - 1ULL);
            cfg32(off) = static_cast<u32>(next_bar_pa);
            if (is64) {
                cfg32(off + 4U) = 0U;
            }
            bar_va[b] = mm::sv39::kPciMmioVa + (next_bar_pa - mm::sv39::kPciMmioPa);
            next_bar_pa += size;
            if (is64) {
                ++b;
            }
        }

        // Enable Memory Space (bit 1) + Bus Mastering (bit 2)
        cfg16(0x04) = static_cast<u16>(cfg16(0x04) | 0x0006U);

        // Parse VirtIO 1.0 PCI capability list
        g_pci_common = nullptr;
        g_pci_notify_base = 0;
        g_pci_notify_mult = 0;
        g_pci_isr = nullptr;
        g_pci_dev_cfg = 0;

        u8 cap = static_cast<u8>(cfg8(0x34) & ~3U);
        for (u32 guard = 0; cap != 0 && guard < 64; ++guard) {
            u8 cap_id = cfg8(cap);
            u8 cap_next = static_cast<u8>(cfg8(cap + 1U) & ~3U);
            if (cap_id == 0x09U) {  // Vendor-specific VirtIO capability
                u8 cfg_type = cfg8(cap + 3U);
                u8 bar_idx = cfg8(cap + 4U);
                u32 bar_off = cfg32(cap + 8U);
                if (bar_idx < 6 && bar_va[bar_idx] != 0) {
                    vaddr_t addr = bar_va[bar_idx] + bar_off;
                    if (cfg_type == 1U && !g_pci_common) {
                        g_pci_common = reinterpret_cast<VirtioPciCommonCfg*>(addr);
                    } else if (cfg_type == 2U && g_pci_notify_base == 0) {
                        g_pci_notify_base = addr;
                        g_pci_notify_mult = cfg32(cap + 16U);
                    } else if (cfg_type == 3U && !g_pci_isr) {
                        g_pci_isr = reinterpret_cast<volatile u8*>(addr);
                    } else if (cfg_type == 4U && g_pci_dev_cfg == 0) {
                        g_pci_dev_cfg = addr;
                    }
                }
            }
            cap = cap_next;
        }

        if (!g_pci_common || g_pci_notify_base == 0 || g_pci_dev_cfg == 0) {
            continue;
        }

        // Modern VirtIO 1.0 initialization sequence
        g_pci_common->device_status = 0;
        arch::fence_iorw_iorw();
        u8 st = static_cast<u8>(kStatusAck | kStatusDriver);
        g_pci_common->device_status = st;

        // Negotiate VIRTIO_F_VERSION_1 (bit 32 = word 1 bit 0)
        g_pci_common->driver_feature_select = 0;
        g_pci_common->driver_feature = 0;
        g_pci_common->driver_feature_select = 1;
        g_pci_common->driver_feature = 1U;

        st = static_cast<u8>(st | kStatusFeaturesOk);
        g_pci_common->device_status = st;
        if ((g_pci_common->device_status & kStatusFeaturesOk) == 0) {
            continue;
        }

        alloc_virtqueue_and_dma();

        g_pci_common->queue_select = 0;
        KASSERT(g_pci_common->queue_size >= kQsize, "virtio_blk pci queue too small");
        g_pci_common->queue_size = kQsize;

        paddr_t desc_pa = reinterpret_cast<paddr_t>(g_desc);
        paddr_t avail_pa = reinterpret_cast<paddr_t>(g_avail);
        paddr_t used_pa = reinterpret_cast<paddr_t>(g_used);
        g_pci_common->queue_desc_lo = static_cast<u32>(desc_pa & 0xFFFFFFFFULL);
        g_pci_common->queue_desc_hi = static_cast<u32>(desc_pa >> 32);
        g_pci_common->queue_driver_lo = static_cast<u32>(avail_pa & 0xFFFFFFFFULL);
        g_pci_common->queue_driver_hi = static_cast<u32>(avail_pa >> 32);
        g_pci_common->queue_device_lo = static_cast<u32>(used_pa & 0xFFFFFFFFULL);
        g_pci_common->queue_device_hi = static_cast<u32>(used_pa >> 32);
        g_pci_q_notify_off = g_pci_common->queue_notify_off;
        g_pci_common->queue_enable = 1;

        st = static_cast<u8>(st | kStatusDriverOk);
        g_pci_common->device_status = st;
        arch::fence_iorw_iorw();

        auto* cap_regs = reinterpret_cast<volatile u32*>(g_pci_dev_cfg);
        u64 sectors = static_cast<u64>(cap_regs[0]) | (static_cast<u64>(cap_regs[1]) << 32);
        g_total_blocks = sectors / (kBlockSize / 512ULL);
        g_real_virtio = true;
        g_is_pci = true;

        lib::kprintf(
            "[virtio-blk] Found VirtIO-PCI 1.0 at bus 0 dev 0x%02x (%lu blocks "
            "= %lu KiB)\n",
            dev, g_total_blocks, g_total_blocks * static_cast<u64>(4));
        return true;
    }
    return false;
}

}  // namespace

bool init() {
    // Scan QEMU virt VirtIO MMIO slots 0x10001000 .. 0x10008000
    for (paddr_t base = 0x10001000ULL; base <= 0x10008000ULL; base += 0x1000ULL) {
        auto* regs = reinterpret_cast<volatile u32*>(base);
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

        alloc_virtqueue_and_dma();
        paddr_t q_pa = reinterpret_cast<paddr_t>(g_desc);

        mmio32(kRegQueueSel) = 0;
        KASSERT(mmio32(kRegQueueNumMax) >= kQsize, "virtio_blk queue too small");
        mmio32(kRegQueueNum) = kQsize;

        if (g_version == 1) {
            mmio32(kRegGuestPageSz) = mm::kPageSize;
            mmio32(kRegQueueAlign) = mm::kPageSize;
            mmio32(kRegQueuePfn) = static_cast<u32>(q_pa >> mm::kPageShift);
        } else {
            paddr_t desc_pa = reinterpret_cast<paddr_t>(g_desc);
            paddr_t avail_pa = reinterpret_cast<paddr_t>(g_avail);
            paddr_t used_pa = reinterpret_cast<paddr_t>(g_used);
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

        lib::kprintf(
            "[virtio-blk] Found VirtIO-MMIO v%u at 0x%016lx (%lu blocks = %lu "
            "KiB)\n",
            g_version, g_mmio_base, g_total_blocks, g_total_blocks * static_cast<u64>(4));
        return true;
    }

    // Second: probe PCIe Bus 0 for VirtIO-Blk PCI (used natively by UTM and
    // QEMU virtio-blk-pci)
    if (probe_virtio_pci()) {
        return true;
    }

    // Fallback: allocate a 2 MiB RAM disk (order 9 = 512 pages) so VFS/minifs
    // works without -drive
    paddr_t rd_pa = mm::buddy::alloc_pages(9, /*zeroed=*/true);
    KASSERT(rd_pa != 0, "ramdisk OOM");
    g_ramdisk = reinterpret_cast<u8*>(rd_pa);
    g_total_blocks = kRamdiskBlocks;
    g_real_virtio = false;
    lib::kprintf(
        "[virtio-blk] No VirtIO disk attached; using 2 MiB RAM-disk fallback "
        "(%lu blocks)\n",
        g_total_blocks);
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
        return do_virtio_io(block_no, const_cast<void*>(buf),
                            /*is_write=*/true);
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
