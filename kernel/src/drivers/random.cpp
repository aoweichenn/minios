#include <arch/address.hpp>
#include <arch/timer.hpp>
#include <drivers/random.hpp>
#include <drivers/virtio.hpp>
#include <lib/hmac_drbg.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace drivers::random {
namespace {
constexpr paddr_t MINIOS_DRIVERS_RNG_FIRST_SLOT = 0x10001000;
constexpr paddr_t MINIOS_DRIVERS_RNG_LAST_SLOT = 0x10008000;
constexpr u32 MINIOS_DRIVERS_RNG_DEVICE_MAGIC = 0x74726976;
constexpr u32 MINIOS_DRIVERS_RNG_DEVICE_ID = 4;
constexpr u64 MINIOS_DRIVERS_RNG_MAGIC_OFFSET = 0x000;
constexpr u64 MINIOS_DRIVERS_RNG_VERSION_OFFSET = 0x004;
constexpr u64 MINIOS_DRIVERS_RNG_DEVICE_OFFSET = 0x008;
constexpr u64 MINIOS_DRIVERS_RNG_FEATURES_OFFSET = 0x020;
constexpr u64 MINIOS_DRIVERS_RNG_PAGE_SIZE_OFFSET = 0x028;
constexpr u64 MINIOS_DRIVERS_RNG_QUEUE_SELECT_OFFSET = 0x030;
constexpr u64 MINIOS_DRIVERS_RNG_QUEUE_MAX_OFFSET = 0x034;
constexpr u64 MINIOS_DRIVERS_RNG_QUEUE_SIZE_OFFSET = 0x038;
constexpr u64 MINIOS_DRIVERS_RNG_QUEUE_ALIGN_OFFSET = 0x03c;
constexpr u64 MINIOS_DRIVERS_RNG_QUEUE_PFN_OFFSET = 0x040;
constexpr u64 MINIOS_DRIVERS_RNG_QUEUE_READY_OFFSET = 0x044;
constexpr u64 MINIOS_DRIVERS_RNG_NOTIFY_OFFSET = 0x050;
constexpr u64 MINIOS_DRIVERS_RNG_INTERRUPT_STATUS_OFFSET = 0x060;
constexpr u64 MINIOS_DRIVERS_RNG_INTERRUPT_ACK_OFFSET = 0x064;
constexpr u64 MINIOS_DRIVERS_RNG_STATUS_OFFSET = 0x070;
constexpr u64 MINIOS_DRIVERS_RNG_DESC_OFFSET = 0x080;
constexpr u64 MINIOS_DRIVERS_RNG_AVAIL_OFFSET = 0x090;
constexpr u64 MINIOS_DRIVERS_RNG_USED_OFFSET = 0x0a0;
constexpr u32 MINIOS_DRIVERS_RNG_ADDRESS_SHIFT = 32;
constexpr u32 MINIOS_DRIVERS_RNG_ACK_DRIVER_FLAGS = 3;
constexpr u32 MINIOS_DRIVERS_RNG_DRIVER_OK_FLAG = 4;
constexpr u16 MINIOS_DRIVERS_RNG_WRITE_FLAG = 2;
constexpr u16 MINIOS_DRIVERS_RNG_NO_INTERRUPT_FLAG = 1;
constexpr usize MINIOS_DRIVERS_RNG_QUEUE_ENTRIES = 8;
constexpr u64 MINIOS_DRIVERS_RNG_TIMEOUT_CYCLES = arch::timer::MINIOS_ARCH_TIMER_TIMEBASE_HZ;

struct Descriptor {
    u64 address;
    u32 length;
    u16 flags;
    u16 next;
};
struct Completion {
    u32 id;
    u32 length;
};
struct Queue {
    Descriptor descriptors[MINIOS_DRIVERS_RNG_QUEUE_ENTRIES]{};
    u16 available_flags = 0;
    u16 available_index = 0;
    u16 available[MINIOS_DRIVERS_RNG_QUEUE_ENTRIES]{};
    alignas(mm::MINIOS_MM_PAGE_SIZE_BYTES) u16 used_flags = 0;
    volatile u16 used_index = 0;
    volatile Completion used[MINIOS_DRIVERS_RNG_QUEUE_ENTRIES]{};
    u8 seed[lib::HmacDrbg::MINIOS_LIB_DRBG_SEED_BYTES]{};
};
static_assert(__builtin_offsetof(Queue, used_flags) == mm::MINIOS_MM_PAGE_SIZE_BYTES);
static_assert(sizeof(Queue) == mm::MINIOS_MM_PAGE_SIZE_BYTES * 2);
// Never return this storage to the allocator, including on a reset timeout.
constinit Queue g_queue{};
constinit lib::HmacDrbg g_generator{};
constinit sync::IrqSpinLock g_lock;

struct Registers {
    paddr_t base;
    volatile u32& operator()(u64 offset) const { return *arch::direct_ptr<volatile u32>(this->base + offset); }
    void set_address(u64 offset, paddr_t pa) const {
        (*this)(offset) = static_cast<u32>(pa);
        (*this)(offset + sizeof(u32)) = static_cast<u32>(pa >> MINIOS_DRIVERS_RNG_ADDRESS_SHIFT);
    }
};

bool configure(Registers reg, u32 version) {
    if (!virtio::reset_device(reg(MINIOS_DRIVERS_RNG_STATUS_OFFSET), MINIOS_DRIVERS_RNG_TIMEOUT_CYCLES)) {
        return false;
    }
    auto status = MINIOS_DRIVERS_RNG_ACK_DRIVER_FLAGS;
    reg(MINIOS_DRIVERS_RNG_STATUS_OFFSET) = status;
    virtio::select_low_features(reg);
    reg(MINIOS_DRIVERS_RNG_FEATURES_OFFSET) = 0;
    const auto modern = version == virtio::MINIOS_DRIVERS_VIRTIO_MODERN_VERSION;
    if (modern && !virtio::negotiate_modern(reg, status)) {
        return false;
    }
    reg(MINIOS_DRIVERS_RNG_QUEUE_SELECT_OFFSET) = 0;
    if (reg(MINIOS_DRIVERS_RNG_QUEUE_MAX_OFFSET) < MINIOS_DRIVERS_RNG_QUEUE_ENTRIES) {
        return false;
    }
    reg(MINIOS_DRIVERS_RNG_QUEUE_SIZE_OFFSET) = MINIOS_DRIVERS_RNG_QUEUE_ENTRIES;
    const auto address = arch::physical_address(&g_queue);
    if (modern) {
        reg.set_address(MINIOS_DRIVERS_RNG_DESC_OFFSET, address);
        reg.set_address(MINIOS_DRIVERS_RNG_AVAIL_OFFSET, arch::physical_address(&g_queue.available_flags));
        reg.set_address(MINIOS_DRIVERS_RNG_USED_OFFSET, arch::physical_address(&g_queue.used_flags));
        reg(MINIOS_DRIVERS_RNG_QUEUE_READY_OFFSET) = 1;
    } else {
        reg(MINIOS_DRIVERS_RNG_PAGE_SIZE_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        reg(MINIOS_DRIVERS_RNG_QUEUE_ALIGN_OFFSET) = mm::MINIOS_MM_PAGE_SIZE_BYTES;
        reg(MINIOS_DRIVERS_RNG_QUEUE_PFN_OFFSET) = static_cast<u32>(address >> mm::MINIOS_MM_PAGE_OFFSET_BITS);
    }
    g_queue.available_flags = MINIOS_DRIVERS_RNG_NO_INTERRUPT_FLAG;
    arch::fence_iorw_iorw();
    reg(MINIOS_DRIVERS_RNG_STATUS_OFFSET) = status | MINIOS_DRIVERS_RNG_DRIVER_OK_FLAG;
    return true;
}

bool receive_seed(Registers reg) {
    const auto started = arch::read_time();
    usize done = 0;
    while (done < sizeof(g_queue.seed)) {
        const auto elapsed = arch::read_time() - started;
        if (elapsed >= MINIOS_DRIVERS_RNG_TIMEOUT_CYCLES) {
            return false;
        }
        const auto remaining = sizeof(g_queue.seed) - done;
        const auto previous = g_queue.available_index;
        const auto slot = previous % MINIOS_DRIVERS_RNG_QUEUE_ENTRIES;
        g_queue.descriptors[0] = {arch::physical_address(g_queue.seed + done), static_cast<u32>(remaining),
                                  MINIOS_DRIVERS_RNG_WRITE_FLAG, 0};
        g_queue.available[slot] = 0;
        arch::fence_iorw_iorw();
        g_queue.available_index = previous + 1;
        arch::fence_iorw_iorw();
        reg(MINIOS_DRIVERS_RNG_NOTIFY_OFFSET) = 0;
        const auto completed =
            virtio::wait_used(g_queue.used_index, previous, MINIOS_DRIVERS_RNG_TIMEOUT_CYCLES - elapsed,
                              arch::read_time, arch::cpu_relax);
        if (!completed) {
            return false;
        }
        arch::fence_iorw_iorw();
        reg(MINIOS_DRIVERS_RNG_INTERRUPT_ACK_OFFSET) = reg(MINIOS_DRIVERS_RNG_INTERRUPT_STATUS_OFFSET);
        if (g_queue.used_index != g_queue.available_index || g_queue.used[slot].id != 0) {
            return false;
        }
        const auto received = g_queue.used[slot].length;
        if (!received || received > remaining) {
            return false;
        }
        done += received;
    }
    return true;
}
}  // namespace

bool init() {
    for (auto base = MINIOS_DRIVERS_RNG_FIRST_SLOT; base <= MINIOS_DRIVERS_RNG_LAST_SLOT;
         base += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        const Registers reg{base};
        if (reg(MINIOS_DRIVERS_RNG_MAGIC_OFFSET) != MINIOS_DRIVERS_RNG_DEVICE_MAGIC ||
            reg(MINIOS_DRIVERS_RNG_DEVICE_OFFSET) != MINIOS_DRIVERS_RNG_DEVICE_ID) {
            continue;
        }
        const auto version = reg(MINIOS_DRIVERS_RNG_VERSION_OFFSET);
        if (!virtio::supports_version(version)) {
            return false;
        }
        const auto configured = configure(reg, version);
        const auto received = configured && receive_seed(reg);
        const auto stopped =
            virtio::reset_device(reg(MINIOS_DRIVERS_RNG_STATUS_OFFSET), MINIOS_DRIVERS_RNG_TIMEOUT_CYCLES);
        if (!stopped) {
            return false;
        }
        // Reject a stuck source. This only detects a trivial device failure;
        // entropy quality remains a property of the configured host backend.
        u8 difference = 0;
        for (const auto byte : g_queue.seed) {
            difference |= static_cast<u8>(byte ^ g_queue.seed[0]);
        }
        const auto usable = received && difference != 0;
        if (usable) {
            g_generator.instantiate(g_queue.seed);
        }
        lib::erase_bytes(g_queue.seed, sizeof(g_queue.seed));
        return usable;
    }
    return false;
}

bool fill(u8* out, usize bytes) {
    sync::IrqLockGuard guard(g_lock);
    return g_generator.generate(out, bytes);
}
}  // namespace drivers::random
