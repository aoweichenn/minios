#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/timer.hpp>
#include <drivers/virtio.hpp>
#include <drivers/virtio_blk.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/sv39.hpp>
#include <sync/spinlock.hpp>

namespace drivers::virtio_blk {

namespace {
// 同步队列最多等待一秒。下一次请求前先复位，复位未确认则保留原 DMA 页。
constexpr u64 MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES = arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;
bool g_queue_stalled = false;
bool g_drop_next = false;
constexpr u16 MINIOS_DRIVERS_VIRTIO_PCI_VENDOR = 0x1AF4U;
constexpr u16 MINIOS_DRIVERS_VIRTIO_PCI_LEGACY_BLOCK = 0x1001U;
constexpr u16 MINIOS_DRIVERS_VIRTIO_PCI_MODERN_BLOCK = 0x1042U;

// VirtIO MMIO register offsets (v1 legacy & v2 modern)
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_MAGIC_OFFSET = 0x000;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_VERSION_OFFSET = 0x004;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_DEVICE_ID_OFFSET = 0x008;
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

constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_MASK = 1U << 9;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_TYPE = 4U;
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_FEATURES_OFFSET = 0x010;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_READ_TYPE = 0U;   // Read from device
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_WRITE_TYPE = 1U;  // Write to device
constexpr u8 MINIOS_DRIVERS_VIRTIO_BLK_IO_ERROR_STATUS = 1;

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
lib::Atomic<CompletionObserver> g_completion_observer{nullptr};
lib::Atomic<const DispatchHooks*> g_dispatch_hooks{nullptr};

class DispatchGuard {
public:
    DispatchGuard(u64 block, bool flush, Completion& sample)
            : hooks_(g_dispatch_hooks.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        if (this->hooks_) {
            this->cookie_ = this->hooks_->enter(block, flush, sample.queued_us);
        }
    }
    ~DispatchGuard() {
        if (this->hooks_) {
            this->hooks_->leave(this->cookie_);
        }
    }
    DispatchGuard(const DispatchGuard&) = delete;
    DispatchGuard& operator=(const DispatchGuard&) = delete;

private:
    arch::IrqGuard irq_{};
    const DispatchHooks* hooks_;
    void* cookie_ = nullptr;
};

// A flush may submit several requests. Accumulate only time spent waiting
// for the device, including failed completions, and publish outside g_blk_lock.
struct DeviceWait {
    u64 cycles = 0;
    Completion sample{};
    ~DeviceWait() {
        this->sample.elapsed_us = this->cycles / arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_PER_MICROSECOND;
        const auto waited = this->sample.elapsed_us || this->sample.queued_us;
        if (waited || this->sample.operations) {
            if (const auto observer = g_completion_observer.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
                observer(this->sample);
            }
        }
    }
};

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
constexpr u64 MINIOS_DRIVERS_VIRTIO_BLK_RAMDISK_BLOCKS = 512;  // 2 MiB

// Fault injection state for WAL crash testing
u32 g_crash_countdown = 0;
bool g_crashed = false;
bool g_flush_supported = false;
u32 g_flush_countdown = 0;
u32 g_read_countdown = 0;

// Deterministic write-back cache used by the reordered/torn-write recovery test.
constexpr usize MINIOS_DRIVERS_VIRTIO_BLK_CACHE_ENTRIES = 20;
constexpr u32 MINIOS_DRIVERS_VIRTIO_BLK_TORN_WRITE_BYTES = 2048U;
u64 g_cache_blocks[MINIOS_DRIVERS_VIRTIO_BLK_CACHE_ENTRIES]{};
u8 g_cache_data[MINIOS_DRIVERS_VIRTIO_BLK_CACHE_ENTRIES][MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES];
usize g_cache_count = 0;
bool g_reorder_cache = false;
bool g_reorder_fault_armed = false;
u32 g_reorder_fault_remaining = 0;
bool g_reorder_fault_torn = false;

inline volatile u32& mmio32(u64 off) {
    return *arch::direct_ptr<volatile u32>(g_mmio_base + off);
}

bool configure_pci();
bool configure_mmio();

struct BlockBuffers {
    const void* source = nullptr;
    void* destination = nullptr;
};

bool do_virtio_io(DeviceWait& wait, u64 block_no, u32 type, BlockBuffers buffers = {},
                  u32 length = MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES) {
    const auto is_write = type == MINIOS_DRIVERS_VIRTIO_BLK_WRITE_TYPE;
    if (g_queue_stalled) {
        bool ready = false;
        if (g_is_pci) {
            ready = configure_pci();
        } else {
            ready = configure_mmio();
        }
        if (!ready) {
            return false;
        }
        g_queue_stalled = false;
    }
    if (is_write) {
        memcpy(g_dma_buf, buffers.source, length);
    }

    g_req_hdr->type = type;
    g_req_hdr->reserved = 0;
    g_req_hdr->sector = block_no * (MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / 512ULL);
    *g_req_status = 0xFF;

    // 3-descriptor chain: [0] req header (RO) -> [1] 4 KiB data -> [2] 1B
    // status (WO)
    g_desc[0].addr = arch::physical_address(g_req_hdr);
    g_desc[0].len = sizeof(VirtioBlkReq);
    g_desc[0].flags = MINIOS_DRIVERS_VIRTIO_BLK_NEXT_MASK;
    // FLUSH 没有数据描述符，直接跳至状态字节。
    g_desc[0].next = type == MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_TYPE ? 2 : 1;

    g_desc[1].addr = arch::physical_address(g_dma_buf);
    g_desc[1].len = length;
    g_desc[1].flags = MINIOS_DRIVERS_VIRTIO_BLK_NEXT_MASK | (is_write ? 0U : MINIOS_DRIVERS_VIRTIO_BLK_WRITE_MASK);
    g_desc[1].next = 2;

    g_desc[2].addr = arch::physical_address(g_req_status);
    g_desc[2].len = 1;
    g_desc[2].flags = MINIOS_DRIVERS_VIRTIO_BLK_WRITE_MASK;
    g_desc[2].next = 0;

    g_avail->ring[g_avail->idx % MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE] = 0;
    arch::fence_iorw_iorw();
    g_avail->idx = static_cast<u16>(g_avail->idx + 1);
    arch::fence_iorw_iorw();

    const auto started = arch::read_time();
    if (g_is_pci) {
        auto* notify = reinterpret_cast<volatile u16*>(g_pci_notify_base +
                                                       static_cast<u64>(g_pci_q_notify_off) * g_pci_notify_mult);
        *notify = 0;
    } else {
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NOTIFY_OFFSET) = 0;
    }

    // Poll Used ring for DMA completion
    const auto completed = virtio::wait_used(g_used->idx, g_last_used_idx, MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES,
                                             arch::read_time, arch::cpu_relax);
    wait.cycles += arch::read_time() - started;
    if (!completed || g_drop_next) {
        g_drop_next = false;
        g_queue_stalled = true;
        return false;
    }
    arch::fence_iorw_iorw();
    g_last_used_idx = g_used->idx;

    // Ack interrupt status
    if (g_is_pci) {
        if (g_pci_isr) {
            (void)*g_pci_isr;
        }
    } else {
        u32 isr = mmio32(MINIOS_DRIVERS_VIRTIO_BLK_INT_STATUS_OFFSET);
        if (isr) {
            mmio32(MINIOS_DRIVERS_VIRTIO_BLK_INT_ACK_OFFSET) = isr;
        }
    }

    if (*g_req_status != 0) {
        return false;
    }
    if (type != MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_TYPE) {
        wait.sample.write = is_write;
        wait.sample.bytes += length;
        ++wait.sample.operations;
    }
    if (type == MINIOS_DRIVERS_VIRTIO_BLK_READ_TYPE) {
        memcpy(buffers.destination, g_dma_buf, length);
    }
    return true;
}

bool cache_find_locked(u64 block_no, void* buf) {
    for (usize i = 0; i < g_cache_count; ++i) {
        if (g_cache_blocks[i] != block_no) {
            continue;
        }
        memcpy(buf, g_cache_data[i], MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
        return true;
    }
    return false;
}

bool cache_store_locked(u64 block_no, const void* buf) {
    for (usize i = 0; i < g_cache_count; ++i) {
        if (g_cache_blocks[i] != block_no) {
            continue;
        }
        memcpy(g_cache_data[i], buf, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
        return true;
    }
    if (g_cache_count >= MINIOS_DRIVERS_VIRTIO_BLK_CACHE_ENTRIES) {
        return false;
    }
    g_cache_blocks[g_cache_count] = block_no;
    memcpy(g_cache_data[g_cache_count], buf, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    ++g_cache_count;
    return true;
}

bool write_cache_block_locked(DeviceWait& wait, u64 block_no, const void* buf, u32 length) {
    if (g_real_virtio) {
        return do_virtio_io(wait, block_no, MINIOS_DRIVERS_VIRTIO_BLK_WRITE_TYPE, {.source = buf}, length);
    }
    memcpy(g_ramdisk + block_no * MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, buf, length);
    return true;
}

// 设备可以按任意顺序提交同一屏障前的脏块；这里固定为逆序。
bool persist_write_cache_locked(DeviceWait& wait) {
    for (usize remaining = g_cache_count; remaining > 0; --remaining) {
        const auto slot = remaining - 1;
        const auto block = g_cache_blocks[slot];
        const auto* const data = g_cache_data[slot];
        if (g_reorder_fault_armed) {
            if (g_reorder_fault_remaining > 0) {
                --g_reorder_fault_remaining;
            } else {
                if (g_reorder_fault_torn) {
                    (void)write_cache_block_locked(wait, block, data, MINIOS_DRIVERS_VIRTIO_BLK_TORN_WRITE_BYTES);
                }
                g_reorder_fault_armed = false;
                g_crashed = true;
                return false;
            }
        }
        const auto stored = write_cache_block_locked(wait, block, data, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
        if (!stored) {
            return false;
        }
    }
    g_cache_count = 0;
    if (g_real_virtio && g_flush_supported) {
        return do_virtio_io(wait, 0, MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_TYPE);
    }
    return true;
}

bool prepare_queue() {
    if (g_desc) {
        memset(g_desc, 0, 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES);
        g_last_used_idx = 0;
        return true;
    }
    const auto q_pa = mm::buddy::alloc_pages(1, true);
    if (!q_pa) {
        return false;
    }
    const auto dma_pa = mm::buddy::alloc_pages(1, true);
    if (!dma_pa) {
        mm::buddy::free_pages(q_pa, 1);
        return false;
    }
    g_desc = arch::direct_ptr<VirtqDesc>(q_pa);
    g_avail = arch::direct_ptr<VirtqAvail>(q_pa + MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE * sizeof(VirtqDesc));
    g_used = arch::direct_ptr<VirtqUsed>(q_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES);
    g_last_used_idx = 0;

    g_dma_buf = arch::direct_ptr<u8>(dma_pa);
    g_req_hdr = arch::direct_ptr<VirtioBlkReq>(dma_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES);
    g_req_status = arch::direct_ptr<volatile u8>(dma_pa + mm::MINIOS_MM_PAGE_SIZE_BYTES + 64);
    return true;
}

bool accept_capacity(u64 sectors) {
    const auto blocks = sectors / (MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES / 512ULL);
    if (g_real_virtio) {
        return blocks == g_total_blocks;
    }
    if (!blocks) {
        return false;
    }
    g_total_blocks = blocks;
    return true;
}

bool configure_pci() {
    const auto reset = virtio::reset_device(g_pci_common->device_status, MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES);
    if (!reset) {
        return false;
    }
    u8 st = static_cast<u8>(MINIOS_DRIVERS_VIRTIO_BLK_ACK_MASK | MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_MASK);
    g_pci_common->device_status = st;

    // Negotiate VIRTIO_F_VERSION_1 (bit 32 = word 1 bit 0)
    g_pci_common->device_feature_select = 1;
    if (!(g_pci_common->device_feature & 1U)) {
        return false;
    }
    g_pci_common->device_feature_select = 0;
    const auto low = g_pci_common->device_feature & MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_MASK;
    g_flush_supported = low != 0;
    g_pci_common->driver_feature_select = 0;
    g_pci_common->driver_feature = low;
    g_pci_common->driver_feature_select = 1;
    g_pci_common->driver_feature = 1U;

    st = static_cast<u8>(st | MINIOS_DRIVERS_VIRTIO_BLK_FEATURES_OK_MASK);
    g_pci_common->device_status = st;
    if ((g_pci_common->device_status & MINIOS_DRIVERS_VIRTIO_BLK_FEATURES_OK_MASK) == 0) {
        return false;
    }

    const auto prepared = prepare_queue();
    if (!prepared) {
        return false;
    }

    g_pci_common->queue_select = 0;
    if (g_pci_common->queue_size < MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE) {
        return false;
    }
    g_pci_common->queue_size = MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE;

    paddr_t desc_pa = arch::physical_address(g_desc);
    paddr_t avail_pa = arch::physical_address(g_avail);
    paddr_t used_pa = arch::physical_address(g_used);
    g_pci_common->queue_desc_lo = static_cast<u32>(desc_pa & 0xFFFFFFFFULL);
    g_pci_common->queue_desc_hi = static_cast<u32>(desc_pa >> 32);
    g_pci_common->queue_driver_lo = static_cast<u32>(avail_pa & 0xFFFFFFFFULL);
    g_pci_common->queue_driver_hi = static_cast<u32>(avail_pa >> 32);
    g_pci_common->queue_device_lo = static_cast<u32>(used_pa & 0xFFFFFFFFULL);
    g_pci_common->queue_device_hi = static_cast<u32>(used_pa >> 32);
    g_pci_q_notify_off = g_pci_common->queue_notify_off;
    g_pci_common->queue_enable = 1;

    st = static_cast<u8>(st | MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_OK_MASK);
    g_pci_common->device_status = st;
    arch::fence_iorw_iorw();

    auto* cap_regs = reinterpret_cast<volatile u32*>(g_pci_dev_cfg);
    u64 sectors = static_cast<u64>(cap_regs[0]) | (static_cast<u64>(cap_regs[1]) << 32);

    return accept_capacity(sectors);
}

bool configure_mmio() {
    const auto reset =
        virtio::reset_device(mmio32(MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET), MINIOS_DRIVERS_VIRTIO_WAIT_CYCLES);
    if (!reset) {
        return false;
    }
    u32 status = MINIOS_DRIVERS_VIRTIO_BLK_ACK_MASK | MINIOS_DRIVERS_VIRTIO_BLK_DRIVER_MASK;
    mmio32(MINIOS_DRIVERS_VIRTIO_BLK_STATUS_OFFSET) = status;

    virtio::select_low_features(mmio32);
    const auto low = mmio32(MINIOS_DRIVERS_VIRTIO_BLK_FEATURES_OFFSET) & MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_MASK;
    g_flush_supported = low != 0;
    mmio32(MINIOS_DRIVERS_VIRTIO_BLK_DRV_FEATURES_OFFSET) = low;

    if (g_version == virtio::MINIOS_DRIVERS_VIRTIO_MODERN_VERSION) {
        const auto accepted = virtio::negotiate_modern(mmio32, status);
        if (!accepted) {
            return false;
        }
    }

    const auto prepared = prepare_queue();
    if (!prepared) {
        return false;
    }
    paddr_t q_pa = arch::physical_address(g_desc);

    mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SEL_OFFSET) = 0;
    if (mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NUM_MAX_OFFSET) < MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE) {
        return false;
    }
    mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_NUM_OFFSET) = MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_SIZE;

    if (g_version == 1) {
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_GUEST_PAGE_SZ_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_ALIGN_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        mmio32(MINIOS_DRIVERS_VIRTIO_BLK_QUEUE_PFN_OFFSET) = static_cast<u32>(q_pa >> mm::MINIOS_MM_PAGE_OFFSET_BITS);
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

    return accept_capacity(sectors);
}

bool probe_virtio_pci() {
    u64 next_bar_pa = mm::sv39::MINIOS_MM_PCI_MMIO_PA + 0x100000ULL;  // Start at +1 MiB in PCI MMIO window

    for (u32 dev = 0; dev < 32; ++dev) {
        vaddr_t cfg = mm::sv39::MINIOS_MM_PCI_ECAM_VA + (static_cast<u64>(dev) << 15);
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
        if (vendor != MINIOS_DRIVERS_VIRTIO_PCI_VENDOR) {
            continue;
        }
        if (devid != MINIOS_DRIVERS_VIRTIO_PCI_LEGACY_BLOCK && devid != MINIOS_DRIVERS_VIRTIO_PCI_MODERN_BLOCK) {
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
            bar_va[b] = mm::sv39::MINIOS_MM_PCI_MMIO_VA + (next_bar_pa - mm::sv39::MINIOS_MM_PCI_MMIO_PA);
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

        if (!g_pci_common) {
            continue;
        }
        if (g_pci_notify_base == 0 || g_pci_dev_cfg == 0) {
            continue;
        }

        const auto ready = configure_pci();
        if (!ready) {
            return false;
        }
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

void drop_next_completion() {
    sync::IrqLockGuard guard(g_blk_lock);
    g_drop_next = true;
}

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
        const auto ready = configure_mmio();
        if (!ready) {
            return false;
        }
        g_real_virtio = true;

        lib::kprintf(
            "[virtio-blk] Found VirtIO-MMIO v%u at 0x%016lx (%lu blocks = %lu "
            "KiB)\n",
            g_version, g_mmio_base, g_total_blocks, g_total_blocks * static_cast<u64>(4));
        return true;
    }

    // Second: probe PCIe Bus 0 for VirtIO-Blk PCI (used natively by UTM and
    // QEMU virtio-blk-pci)
    const auto found = probe_virtio_pci();
    if (found) {
        return true;
    }

    // 已经识别的磁盘协商失败时，不能把空内存盘当作它的内容。
    if (g_pci_common) {
        return false;
    }

    // Fallback: allocate a 2 MiB RAM disk (order 9 = 512 pages) so VFS/minifs
    // works without -drive
    paddr_t rd_pa = mm::buddy::alloc_pages(9, /*zeroed=*/true);
    if (!rd_pa) {
        return false;
    }
    g_ramdisk = arch::direct_ptr<u8>(rd_pa);
    g_total_blocks = MINIOS_DRIVERS_VIRTIO_BLK_RAMDISK_BLOCKS;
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

void fail_read_once(u32 nth) {
    sync::IrqLockGuard guard(g_blk_lock);
    g_read_countdown = nth;
}

void set_completion_observer(CompletionObserver observer) {
    g_completion_observer.store(observer, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

void set_dispatch_hooks(const DispatchHooks& hooks) {
    g_dispatch_hooks.store(&hooks, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

bool read_block(u64 block_no, void* buf) {
    if (block_no >= g_total_blocks) {
        return false;
    }
    DeviceWait wait;
    const DispatchGuard admission(block_no, false, wait.sample);
    sync::IrqLockGuard g(g_blk_lock);
    if (g_reorder_cache && cache_find_locked(block_no, buf)) {
        return true;
    }
    if (g_read_countdown != 0) {
        --g_read_countdown;
        if (g_read_countdown == 0) {
            return false;
        }
    }
    if (g_real_virtio) {
        // Only a completed read with VIRTIO_BLK_S_IOERR is safe to resubmit.
        // A stalled queue still owns its DMA buffers until reset. Never retry
        // a write or barrier whose persistence is uncertain.
        const auto ok = do_virtio_io(wait, block_no, MINIOS_DRIVERS_VIRTIO_BLK_READ_TYPE, {.destination = buf});
        if (ok || g_queue_stalled) {
            return ok;
        }
        if (*g_req_status != MINIOS_DRIVERS_VIRTIO_BLK_IO_ERROR_STATUS) {
            return false;
        }
        return do_virtio_io(wait, block_no, MINIOS_DRIVERS_VIRTIO_BLK_READ_TYPE, {.destination = buf});
    }
    memcpy(buf, g_ramdisk + block_no * MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    return true;
}

bool write_block(u64 block_no, const void* buf) {
    if (block_no >= g_total_blocks) {
        return false;
    }
    DeviceWait wait;
    const DispatchGuard admission(block_no, false, wait.sample);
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

    if (g_reorder_cache) {
        return cache_store_locked(block_no, buf);
    }
    if (g_real_virtio) {
        return do_virtio_io(wait, block_no, MINIOS_DRIVERS_VIRTIO_BLK_WRITE_TYPE, {.source = buf});
    }
    memcpy(g_ramdisk + block_no * MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, buf, MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES);
    return true;
}

bool flush() {
    DeviceWait wait;
    const DispatchGuard admission(0, true, wait.sample);
    sync::IrqLockGuard guard(g_blk_lock);
    if (g_crashed) {
        return false;
    }
    if (g_flush_countdown) {
        --g_flush_countdown;
        if (!g_flush_countdown) {
            return false;
        }
    }
    if (g_reorder_cache) {
        return persist_write_cache_locked(wait);
    }
    if (!g_real_virtio || !g_flush_supported) {
        return true;
    }
    return do_virtio_io(wait, 0, MINIOS_DRIVERS_VIRTIO_BLK_FLUSH_TYPE);
}

void fail_flush_once(u32 nth) {
    sync::IrqLockGuard guard(g_blk_lock);
    g_flush_countdown = nth;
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

void enable_reordered_write_cache() {
    sync::IrqLockGuard g(g_blk_lock);
    g_cache_count = 0;
    g_reorder_cache = true;
    g_reorder_fault_armed = false;
    g_reorder_fault_remaining = 0;
    g_reorder_fault_torn = false;
    g_crashed = false;
}

void arm_reordered_cache_fault(u32 persisted_before_fault, bool torn) {
    sync::IrqLockGuard g(g_blk_lock);
    g_reorder_fault_remaining = persisted_before_fault;
    g_reorder_fault_torn = torn;
    g_reorder_fault_armed = true;
    g_crashed = false;
}

void disable_reordered_write_cache() {
    sync::IrqLockGuard g(g_blk_lock);
    g_cache_count = 0;
    g_reorder_cache = false;
    g_reorder_fault_armed = false;
}

bool fault_triggered() {
    sync::IrqLockGuard g(g_blk_lock);
    return g_crashed;
}

}  // namespace drivers::virtio_blk
