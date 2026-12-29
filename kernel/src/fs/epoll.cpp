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

struct EventPoll;

// Monitored file entry inside an EventPoll instance (analogous to Linux `struct
// epitem`)
struct EpItem {
    lib::Atomic<u32> refs{1};
    EventPoll* ep = nullptr;
    File* target = nullptr;
    u32 interest = 0;  // Event bits without EPOLLET
    bool edge_triggered = false;
    u64 user_data = 0;
    bool in_ready_list = false;
    bool removed = false;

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
    sched::WaitQueueHead wq;

    EventPoll() {
        this->items.init();
        this->ready_list.init();
        this->wq.init();
    }
};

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
        const auto mask = item->interest | MINIOS_FS_EPOLL_ERR_MASK | MINIOS_FS_EPOLL_HUP_MASK;
        if (item->removed || item->in_ready_list) {
            return;
        }
        if (revents == 0 || (revents & mask) != 0) {
            item->in_ready_list = true;
            ep->ready_list.push_back(&item->ready_link);
            notify = true;
        }
    }
    if (notify) {
        ep->wq.wake_all(MINIOS_FS_POLL_IN_MASK);
    }
}

// 订阅持有目标文件，正在检查事件的线程另持有一个订阅引用。
void put_item(EpItem* item) {
    if (item->refs.fetch_sub(1) == 1) {
        file_put(item->target);
        delete item;
    }
}

void ep_close(File* f) {
    auto* ep = static_cast<EventPoll*>(f->priv);
    if (!ep) {
        return;
    }
    f->priv = nullptr;

    for (;;) {
        EpItem* item = nullptr;
        {
            sync::IrqLockGuard g(ep->lock);
            if (!ep->items.empty()) {
                item = lib::container_of(ep->items.next, &EpItem::item_link);
                item->removed = true;
                if (item->in_ready_list) {
                    item->ready_link.unlink();
                    item->in_ready_list = false;
                }
                item->item_link.unlink();
            }
        }
        if (!item) {
            break;
        }
        if (item->attached_wq) {
            item->attached_wq->remove(&item->wait_entry);
            item->attached_wq = nullptr;
        }
        put_item(item);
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

bool add_interest(EventPoll* ep, File* target_file, const EpollEvent* ev) {
    if (!ev) {
        return false;
    }
    auto* item = new EpItem();
    if (!item) {
        return false;
    }
    file_get(target_file);
    item->ep = ep;
    item->target = target_file;
    item->edge_triggered = (ev->events & MINIOS_FS_EPOLL_ET_MASK) != 0;
    item->interest = ev->events & ~MINIOS_FS_EPOLL_ET_MASK;
    item->user_data = ev->data;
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
        if (!item->in_ready_list && (ready & (item->interest | MINIOS_FS_EPOLL_ERR_MASK | MINIOS_FS_EPOLL_HUP_MASK))) {
            item->in_ready_list = true;
            ep->ready_list.push_back(&item->ready_link);
        }
    }
    if (ready) {
        ep->wq.wake_all(MINIOS_FS_POLL_IN_MASK);
    }
    return true;
}

bool modify_interest(EventPoll* ep, File* target_file, const EpollEvent* ev) {
    if (!ev) {
        return false;
    }
    EpItem* found = nullptr;
    {
        sync::IrqLockGuard guard(ep->lock);
        for (auto* cur = ep->items.next; cur != &ep->items; cur = cur->next) {
            auto* item = lib::container_of(cur, &EpItem::item_link);
            if (item->target == target_file) {
                item->edge_triggered = (ev->events & MINIOS_FS_EPOLL_ET_MASK) != 0;
                item->interest = ev->events & ~MINIOS_FS_EPOLL_ET_MASK;
                item->user_data = ev->data;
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

bool remove_interest(EventPoll* ep, File* target_file) {
    EpItem* found = nullptr;
    {
        sync::IrqLockGuard g(ep->lock);
        for (lib::ListHead* cur = ep->items.next; cur != &ep->items; cur = cur->next) {
            EpItem* item = lib::container_of(cur, &EpItem::item_link);
            if (item->target == target_file) {
                found = item;
                break;
            }
        }
        if (found) {
            found->removed = true;
            if (found->in_ready_list) {
                found->ready_link.unlink();
                found->in_ready_list = false;
            }
            found->item_link.unlink();
        }
    }
    if (!found) {
        return false;
    }
    if (found->attached_wq) {
        found->attached_wq->remove(&found->wait_entry);
    }
    put_item(found);
    return true;
}

}  // namespace

File* epoll_create() {
    auto* ep = new EventPoll();
    return create_anon_file(InodeType::MINIOS_FS_INODE_EPOLL_TYPE, &MINIOS_FS_EPOLL_FILE_OPS, ep);
}

bool epoll_ctl(File* ep_file, i32 op, File* target_file, const EpollEvent* ev) {
    if (!ep_file || ep_file->fops != &MINIOS_FS_EPOLL_FILE_OPS) {
        return false;
    }
    if (!ep_file->priv) {
        return false;
    }
    if (!target_file || !target_file->fops) {
        return false;
    }
    if (!target_file->fops->poll) {
        return false;
    }
    auto* ep = static_cast<EventPoll*>(ep_file->priv);

    switch (op) {
        case MINIOS_FS_EPOLL_ADD_OP: {
            return add_interest(ep, target_file, ev);
        }
        case MINIOS_FS_EPOLL_MOD_OP: {
            return modify_interest(ep, target_file, ev);
        }
        case MINIOS_FS_EPOLL_DEL_OP: {
            return remove_interest(ep, target_file);
        }
        default: {
            return false;
        }
    }
}

isize epoll_wait(File* ep_file, EpollEvent* out_events, usize max_events, i64 timeout_ticks) {
    if (!ep_file || !ep_file->priv) {
        return -1;
    }
    if (!out_events || max_events == 0) {
        return -1;
    }
    auto* ep = static_cast<EventPoll*>(ep_file->priv);

    u64 deadline = (timeout_ticks > 0) ? (arch::timer::ticks() + static_cast<u64>(timeout_ticks)) : 0;

    for (;;) {
        usize reported = 0;

        // Pop candidate ready items into a local batch so we can re-check live
        // readiness cleanly
        EpItem* candidates[32];
        usize ncand = 0;
        usize limit = max_events < 32 ? max_events : 32;

        {
            sync::IrqLockGuard g(ep->lock);
            while (!ep->ready_list.empty() && ncand < limit) {
                lib::ListHead* n = ep->ready_list.pop_front();
                EpItem* item = lib::container_of(n, &EpItem::ready_link);
                item->in_ready_list = false;
                item->refs.fetch_add(1);
                candidates[ncand++] = item;
            }
        }

        for (usize i = 0; i < ncand; ++i) {
            EpItem* item = candidates[i];
            u32 revents =
                (item->target->fops && item->target->fops->poll) ? item->target->fops->poll(item->target, nullptr) : 0;
            {
                sync::IrqLockGuard guard(ep->lock);
                const auto matched = revents & (item->interest | MINIOS_FS_EPOLL_ERR_MASK | MINIOS_FS_EPOLL_HUP_MASK);
                if (!item->removed && matched) {
                    out_events[reported++] = {matched, item->user_data};
                    if (!item->edge_triggered && !item->in_ready_list) {
                        item->in_ready_list = true;
                        ep->ready_list.push_back(&item->ready_link);
                    }
                }
            }
            put_item(item);
        }

        if (reported > 0) {
            return static_cast<isize>(reported);
        }

        if (timeout_ticks == 0) {
            return 0;
        }
        if (timeout_ticks > 0 && arch::timer::ticks() >= deadline) {
            return 0;
        }

        // Sleep briefly on ep->wq or yield until a callback populates
        // ready_list
        if (timeout_ticks > 0) {
            sched::sleep_ticks(1);
        } else {
            sched::sleep_until(ep->wq, [&]() {
                sync::IrqLockGuard g(ep->lock);
                return !ep->ready_list.empty();
            });
        }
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
        CachedPage* cp = page_cache::get_page(in_file->inode, page_idx, false);
        if (!cp) {
            break;
        }
        const u8* page_ptr = arch::direct_ptr<const u8>(cp->data_pa) + page_off;
        isize w = out_sock->fops->write(out_sock, page_ptr, chunk);
        page_cache::release_page(cp);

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
