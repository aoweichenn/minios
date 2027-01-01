#include <fs/detail/watch_queue.hpp>
#include <fs/vfs.hpp>
#include <sched/task.hpp>

namespace fs::detail {
namespace {
constexpr usize MINIOS_FS_WATCH_SUBSCRIPTION_LIMIT = 128;
constexpr i64 MINIOS_FS_WATCH_SUBSCRIPTION_BUSY = -16;
constexpr i64 MINIOS_FS_WATCH_SUBSCRIPTION_MISSING = -57;
constexpr i64 MINIOS_FS_WATCH_SUBSCRIPTION_FULL = -28;

struct KeyWatch {
    WatchQueue* queue = nullptr;
    u32 serial = 0;
    u8 tag = 0;
};

constinit sync::IrqSpinLock g_subscription_lock;
KeyWatch g_key_watches[MINIOS_FS_WATCH_SUBSCRIPTION_LIMIT]{};

void post_watch(WatchQueue& queue, const WatchRecord& record) {
    {
        sync::IrqLockGuard guard(queue.lock);
        if (!queue.buffer.post(record)) {
            return;
        }
    }
    queue.waiters.wake_all(MINIOS_FS_POLL_IN_MASK);
}

void remove_watch_locked(KeyWatch& watch) {
    post_watch(*watch.queue, removal_record(watch.tag));
    watch = {};
}
}  // namespace

i64 subscribe_key(WatchQueue& queue, u32 serial, i32 tag) {
    sync::IrqLockGuard guard(g_subscription_lock);
    KeyWatch* available = nullptr;
    for (auto& watch : g_key_watches) {
        if (!watch.queue) {
            available = &watch;
            continue;
        }
        if (watch.queue != &queue || watch.serial != serial) {
            continue;
        }
        if (tag >= 0) {
            return MINIOS_FS_WATCH_SUBSCRIPTION_BUSY;
        }
        remove_watch_locked(watch);
        return 0;
    }
    if (tag < 0) {
        return MINIOS_FS_WATCH_SUBSCRIPTION_MISSING;
    }
    if (!available) {
        return MINIOS_FS_WATCH_SUBSCRIPTION_FULL;
    }
    *available = {&queue, serial, static_cast<u8>(tag)};
    return 0;
}

void publish_key(u32 serial, u8 subtype, u32 auxiliary) {
    sync::IrqLockGuard guard(g_subscription_lock);
    for (const auto& watch : g_key_watches) {
        if (watch.queue && watch.serial == serial) {
            post_watch(*watch.queue, key_record(watch.tag, subtype, serial, auxiliary));
        }
    }
}

void retire_key(u32 serial) {
    sync::IrqLockGuard guard(g_subscription_lock);
    for (auto& watch : g_key_watches) {
        if (watch.queue && watch.serial == serial) {
            remove_watch_locked(watch);
        }
    }
}

void detach_watches(WatchQueue& queue) {
    sync::IrqLockGuard guard(g_subscription_lock);
    for (auto& watch : g_key_watches) {
        if (watch.queue == &queue) {
            watch = {};
        }
    }
}
}  // namespace fs::detail
