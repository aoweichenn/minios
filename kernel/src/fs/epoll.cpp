#include <arch/address.hpp>
#include <arch/timer.hpp>
#include <fs/epoll.hpp>
#include <fs/page_cache.hpp>
#include <fs/pipe.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/list.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <net/net.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

constexpr usize MINIOS_FS_EPOLL_BATCH_LIMIT = 32;
struct EventPoll;
// 只保护订阅增删和双向摘链。就绪回调和等待只取本实例锁。
// 锁序为反向链锁 → 实例锁。进入目标等待队列前必须先释放实例锁。
sync::IrqSpinLock g_links;
constexpr i32 MINIOS_FS_EPOLL_DUPLICATE_RESULT = -17;
constexpr i32 MINIOS_FS_EPOLL_MEMORY_RESULT = -12;
constexpr i32 MINIOS_FS_EPOLL_MISSING_RESULT = -2;
constexpr i32 MINIOS_FS_EPOLL_INVALID_RESULT = -22;
constexpr i32 MINIOS_FS_EPOLL_PERMISSION_RESULT = -1;
enum class SubscriptionState : u8 {
    MINIOS_FS_EPOLL_IDLE_STATE,
    MINIOS_FS_EPOLL_QUEUED_STATE,
    MINIOS_FS_EPOLL_REMOVED_STATE
};
using enum SubscriptionState;

struct Interest {
    u32 mask = 0;
    bool edge = false;
    u64 data = 0;
    void configure(const EpollEvent& event) {
        this->edge = (event.events & MINIOS_FS_EPOLL_ET_MASK) != 0;
        this->mask = (event.events & ~MINIOS_FS_EPOLL_ET_MASK) | MINIOS_FS_EPOLL_ERR_MASK | MINIOS_FS_EPOLL_HUP_MASK;
        this->data = event.data;
    }
};

// Monitored file entry inside an EventPoll instance (analogous to Linux `struct
// epitem`)
struct EpItem {
    lib::Atomic<u32> refs{1};
    EventPoll* ep = nullptr;
    File* target = nullptr;
    i32 fd = -1;
    lib::ListHead watch_link;
    Interest interest{};
    SubscriptionState state = MINIOS_FS_EPOLL_IDLE_STATE;
    sched::WaitQueueHead* attached_wq = nullptr;
    sched::WaitEntry wait_entry{};

    lib::ListHead item_link{};   // Linked into EventPoll::items
    lib::ListHead ready_link{};  // Linked into EventPoll::ready_list
};

// Core epoll kernel object (analogous to Linux `struct eventpoll` in
// fs/eventpoll.c)
struct EventPoll {
    sync::IrqSpinLock lock;
    lib::ListHead items;
    lib::ListHead ready_list;
    usize ready_count = 0;
    sched::WaitQueueHead wq;

    EventPoll() {
        this->items.init();
        this->ready_list.init();
        this->wq.init("epoll");
    }
};

// 三个转移都受 ep->lock 保护。摘出候选项后，重新 poll 期间仍有临时引用。
void queue_locked(EpItem* item) {
    if (item->state != MINIOS_FS_EPOLL_IDLE_STATE) {
        return;
    }
    item->state = MINIOS_FS_EPOLL_QUEUED_STATE;
    item->ep->ready_list.push_back(&item->ready_link);
    ++item->ep->ready_count;
}

void remove_locked(EpItem* item) {
    if (item->state == MINIOS_FS_EPOLL_QUEUED_STATE) {
        item->ready_link.unlink();
        --item->ep->ready_count;
    }
    item->state = MINIOS_FS_EPOLL_REMOVED_STATE;
    item->item_link.unlink();
}

// O(1) wakeup callback invoked directly from target file's
// WaitQueueHead::wake_all()!
void ep_poll_callback(sched::WaitEntry* entry, u32 revents) {
    auto* item = static_cast<EpItem*>(entry->priv);
    if (!item || !item->ep) {
        return;
    }

    EventPoll* ep = item->ep;
    bool notify = false;
    {
        sync::IrqLockGuard guard(ep->lock);
        const auto mask = item->interest.mask;
        if (item->state != MINIOS_FS_EPOLL_IDLE_STATE) {
            return;
        }
        if (revents == 0 || (revents & mask) != 0) {
            queue_locked(item);
            notify = true;
        }
    }
    if (notify) {
        ep->wq.wake_all(MINIOS_FS_POLL_IN_MASK);
    }
}

// 订阅只存弱引用。等待线程在实例锁内尝试临时固定目标，禁止复活零引用文件。
void put_item(EpItem* item) {
    const auto previous = item->refs.fetch_sub(1);
    if (previous == 1) {
        delete item;
    }
}

bool pin_target(File& target) {
    auto count = target.refcount.load();
    while (count) {
        const auto pinned = target.refcount.compare_exchange_weak(count, count + 1);
        if (pinned) {
            return true;
        }
    }
    return false;
}

// 调用方持有 g_links，已经从实例中移除。最后一次访问目标是更新反向链的表头。
// 发布空表头以后，另一核可能直接释放文件。
void detach_locked(EpItem& item) {
    if (item.attached_wq) {
        item.attached_wq->remove(&item.wait_entry);
    }
    auto& link = item.watch_link;
    auto* const next = link.empty() ? nullptr : link.next;
    link.unlink();
    item.target->watchers.store(next);
    put_item(&item);
}

void ep_close(File* f) {
    auto* ep = static_cast<EventPoll*>(f->priv);
    if (!ep) {
        return;
    }
    f->priv = nullptr;

    for (;;) {
        sync::IrqLockGuard links(g_links);
        EpItem* item = nullptr;
        {
            sync::IrqLockGuard g(ep->lock);
            if (!ep->items.empty()) {
                item = lib::container_of(ep->items.next, &EpItem::item_link);
                remove_locked(item);
            }
        }
        if (!item) {
            break;
        }
        detach_locked(*item);
    }
    delete ep;
}

const FileOps MINIOS_FS_EPOLL_FILE_OPS = {
    .read = nullptr,
    .write = nullptr,
    .poll = nullptr,
    .sync = nullptr,
    .close = ep_close,
};

i32 add_interest(EventPoll* ep, File* target_file, i32 fd, const EpollEvent* ev) {
    sync::IrqLockGuard links(g_links);
    {
        sync::IrqLockGuard guard(ep->lock);
        for (auto* link = ep->items.next; link != &ep->items; link = link->next) {
            const auto* const registered = lib::container_of(link, &EpItem::item_link);
            if (registered->target == target_file && registered->fd == fd) {
                return MINIOS_FS_EPOLL_DUPLICATE_RESULT;
            }
        }
    }
    auto* item = new EpItem();
    if (!item) {
        return MINIOS_FS_EPOLL_MEMORY_RESULT;
    }
    item->fd = fd;
    auto* const head = target_file->watchers.load();
    if (head) {
        head->push_back(&item->watch_link);
    } else {
        target_file->watchers.store(&item->watch_link);
    }
    item->ep = ep;
    item->target = target_file;
    item->interest.configure(*ev);
    item->item_link.init();
    item->ready_link.init();
    item->wait_entry.link.init();
    item->wait_entry.task = nullptr;
    item->wait_entry.callback = ep_poll_callback;
    item->wait_entry.priv = item;

    // Probe initial readiness AND attach callback to target's WaitQueueHead
    sched::WaitQueueHead* target_wq = nullptr;
    target_file->fops->poll(target_file, &target_wq);
    if (target_wq) {
        item->attached_wq = target_wq;
        target_wq->add(&item->wait_entry);
    }
    // 先挂回调再复查，覆盖首次探测与挂接之间到达的事件。
    const auto ready = target_file->fops->poll(target_file, nullptr);
    {
        sync::IrqLockGuard guard(ep->lock);
        ep->items.push_back(&item->item_link);
        if (ready & item->interest.mask) {
            queue_locked(item);
        }
    }
    if (ready) {
        ep->wq.wake_all(MINIOS_FS_POLL_IN_MASK);
    }
    return 0;
}

bool modify_interest(EventPoll* ep, File* target_file, i32 fd, const EpollEvent* ev) {
    if (!ev) {
        return false;
    }
    EpItem* found = nullptr;
    {
        sync::IrqLockGuard guard(ep->lock);
        for (auto* cur = ep->items.next; cur != &ep->items; cur = cur->next) {
            auto* item = lib::container_of(cur, &EpItem::item_link);
            if (item->target == target_file && item->fd == fd) {
                item->interest.configure(*ev);
                item->refs.fetch_add(1);
                found = item;
                break;
            }
        }
    }
    if (!found) {
        return false;
    }
    const auto ready = target_file->fops->poll(target_file, nullptr);
    if (ready) {
        ep_poll_callback(&found->wait_entry, ready);
    }
    put_item(found);
    return true;
}

bool remove_interest(EventPoll* ep, File* target_file, i32 fd) {
    sync::IrqLockGuard links(g_links);
    EpItem* found = nullptr;
    {
        sync::IrqLockGuard g(ep->lock);
        for (lib::ListHead* cur = ep->items.next; cur != &ep->items; cur = cur->next) {
            EpItem* item = lib::container_of(cur, &EpItem::item_link);
            if (item->target == target_file && item->fd == fd) {
                found = item;
                break;
            }
        }
        if (found) {
            remove_locked(found);
        }
    }
    if (!found) {
        return false;
    }
    detach_locked(*found);
    return true;
}

}  // namespace

File* epoll_create() {
    auto* ep = new EventPoll();
    if (!ep) {
        return nullptr;
    }
    auto* file = create_anon_file(InodeType::MINIOS_FS_INODE_EPOLL_TYPE, &MINIOS_FS_EPOLL_FILE_OPS, ep);
    if (!file) {
        delete ep;
    }
    return file;
}

void epoll_detach(File& target) {
    sync::IrqLockGuard links(g_links);
    while (auto* head = target.watchers.load()) {
        auto* const item = lib::container_of(head, &EpItem::watch_link);
        {
            sync::IrqLockGuard guard(item->ep->lock);
            remove_locked(item);
        }
        detach_locked(*item);
    }
}

bool epoll_ctl(File* ep_file, i32 op, File* target_file, const EpollEvent* ev) {
    if (!ep_file || !target_file) {
        return false;
    }
    const auto result = epoll_control(*ep_file, op, *target_file, -1, ev);
    return result == 0;
}

i32 epoll_control(File& file, i32 op, File& target, i32 fd, const EpollEvent* ev) {
    if (file.fops != &MINIOS_FS_EPOLL_FILE_OPS || !file.priv) {
        return MINIOS_FS_EPOLL_INVALID_RESULT;
    }
    if (&file == &target) {
        return MINIOS_FS_EPOLL_INVALID_RESULT;
    }
    if (!target.fops || !target.fops->poll) {
        return MINIOS_FS_EPOLL_PERMISSION_RESULT;
    }
    if (!ev && op != MINIOS_FS_EPOLL_DEL_OP) {
        return MINIOS_FS_EPOLL_INVALID_RESULT;
    }
    auto* const ep = static_cast<EventPoll*>(file.priv);
    switch (op) {
        case MINIOS_FS_EPOLL_ADD_OP: {
            return add_interest(ep, &target, fd, ev);
        }
        case MINIOS_FS_EPOLL_MOD_OP: {
            const auto changed = modify_interest(ep, &target, fd, ev);
            return changed ? 0 : MINIOS_FS_EPOLL_MISSING_RESULT;
        }
        case MINIOS_FS_EPOLL_DEL_OP: {
            const auto removed = remove_interest(ep, &target, fd);
            return removed ? 0 : MINIOS_FS_EPOLL_MISSING_RESULT;
        }
        default: {
            return MINIOS_FS_EPOLL_INVALID_RESULT;
        }
    }
}

isize epoll_wait(File* ep_file, EpollEvent* out_events, usize max_events, i64 timeout_ticks) {
    if (!ep_file || ep_file->fops != &MINIOS_FS_EPOLL_FILE_OPS) {
        return -1;
    }
    if (!out_events || max_events == 0) {
        return -1;
    }
    auto* ep = static_cast<EventPoll*>(ep_file->priv);

    u64 deadline = (timeout_ticks > 0) ? (arch::timer::ticks() + static_cast<u64>(timeout_ticks)) : 0;

    usize remaining = 0;
    for (;;) {
        usize reported = 0;

        // Pop candidate ready items into a local batch so we can re-check live
        // readiness cleanly
        EpItem* candidates[MINIOS_FS_EPOLL_BATCH_LIMIT];
        usize ncand = 0;
        usize limit = max_events < MINIOS_FS_EPOLL_BATCH_LIMIT ? max_events : MINIOS_FS_EPOLL_BATCH_LIMIT;

        {
            sync::IrqLockGuard g(ep->lock);
            // 每轮最多检查入场时的候选数，持续的无效唤醒不能无限延长零超时轮询。
            if (!remaining || remaining > ep->ready_count) {
                remaining = ep->ready_count;
            }
            while (remaining && ncand < limit) {
                lib::ListHead* n = ep->ready_list.pop_front();
                --remaining;
                --ep->ready_count;
                EpItem* item = lib::container_of(n, &EpItem::ready_link);
                item->state = MINIOS_FS_EPOLL_IDLE_STATE;
                const auto pinned = pin_target(*item->target);
                if (!pinned) {
                    continue;
                }
                item->refs.fetch_add(1);
                candidates[ncand++] = item;
            }
        }

        for (usize i = 0; i < ncand; ++i) {
            EpItem* item = candidates[i];
            const auto revents = item->target->fops->poll(item->target, nullptr);
            {
                sync::IrqLockGuard guard(ep->lock);
                auto matched = item->state == MINIOS_FS_EPOLL_REMOVED_STATE ? 0 : revents & item->interest.mask;
                const auto consume = item->target->fops->consume_priority;
                if (consume && (matched & MINIOS_FS_EPOLL_PRI_MASK)) {
                    if (!consume(item->target)) {
                        matched &= ~MINIOS_FS_EPOLL_PRI_MASK;
                    }
                }
                if (matched) {
                    out_events[reported++] = {matched, item->interest.data};
                    if (!item->interest.edge) {
                        queue_locked(item);
                    }
                }
            }
            file_put(item->target);
            put_item(item);
        }

        if (reported > 0) {
            return static_cast<isize>(reported);
        }

        if (remaining) {
            continue;
        }
        if (timeout_ticks == 0) {
            return 0;
        }
        if (timeout_ticks > 0 && arch::timer::ticks() >= deadline) {
            return 0;
        }

        sched::FreezableWait wait;
        sched::WaitEntry entry{};
        sched::prepare_to_wait(ep->wq, &entry);
        bool pending = false;
        {
            sync::IrqLockGuard guard(ep->lock);
            pending = !ep->ready_list.empty();
        }
        if (sched::current()->canceled()) {
            sched::finish_wait(ep->wq, &entry);
            return MINIOS_FS_EPOLL_INTERRUPTED_RESULT;
        }
        if (!pending) {
            if (timeout_ticks > 0) {
                sched::schedule_sleep_until(deadline);
            } else {
                sched::schedule_sleep();
            }
        }
        sched::finish_wait(ep->wq, &entry);
    }
}

// Zero-copy Page Cache -> Socket transfer (zero intermediate copy buffers!)
isize sendfile(File* out_sock, File* in_file, u64* offset, usize count) {
    if (!out_sock || !in_file) {
        return -1;
    }
    if (!in_file->inode) {
        return -1;
    }
    if (in_file->flags & MINIOS_FS_OPEN_WRONLY_MODE) {
        return -1;
    }
    if (!in_file->inode->iops || !in_file->inode->iops->read_page) {
        return -1;
    }
    if (!out_sock->fops || !out_sock->fops->write) {
        return -1;
    }
    u64 pos = offset ? *offset : in_file->offset;
    if (pos >= in_file->inode->size) {
        return 0;
    }

    usize avail = static_cast<usize>(in_file->inode->size - pos);
    usize to_send = count < avail ? count : avail;
    usize sent = 0;

    while (sent < to_send) {
        u64 page_idx = pos >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize page_off = static_cast<usize>(pos & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
        if (chunk > to_send - sent) {
            chunk = to_send - sent;
        }

        // Pull directly from VFS Page Cache physical page and feed straight
        // into Socket!
        CachedPage* cp = page_cache::get_page(in_file->inode, page_idx);
        if (!cp) {
            if (!sent) {
                return -1;
            }
            break;
        }
        const u8* page_ptr = arch::direct_ptr<const u8>(cp->data_pa) + page_off;
        const auto w = write(out_sock, page_ptr, chunk);
        page_cache::release_page(cp);

        if (w < 0 && !sent) {
            return -1;
        }
        if (w <= 0) {
            break;
        }
        pos += static_cast<u64>(w);
        sent += static_cast<usize>(w);
    }

    if (offset) {
        *offset = pos;
    } else {
        in_file->offset = pos;
    }
    return static_cast<isize>(sent);
}

}  // namespace fs
