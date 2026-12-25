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
        if (!item->removed && !item->in_ready_list && (revents == 0 || (revents & mask) != 0)) {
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

}  // namespace

File* epoll_create() {
    auto* ep = new EventPoll();
    return create_anon_file(InodeType::MINIOS_FS_INODE_EPOLL_TYPE, &MINIOS_FS_EPOLL_FILE_OPS, ep);
}

bool epoll_ctl(File* ep_file, i32 op, File* target_file, const EpollEvent* ev) {
    if (!ep_file || ep_file->fops != &MINIOS_FS_EPOLL_FILE_OPS || !ep_file->priv || !target_file ||
        !target_file->fops || !target_file->fops->poll) {
        return false;
    }
    auto* ep = static_cast<EventPoll*>(ep_file->priv);

    if (op == MINIOS_FS_EPOLL_ADD_OP) {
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
            if (!item->in_ready_list &&
                (ready & (item->interest | MINIOS_FS_EPOLL_ERR_MASK | MINIOS_FS_EPOLL_HUP_MASK))) {
                item->in_ready_list = true;
                ep->ready_list.push_back(&item->ready_link);
            }
        }
        if (ready) {
            ep->wq.wake_all(MINIOS_FS_POLL_IN_MASK);
        }
        return true;
    }

    if (op == MINIOS_FS_EPOLL_MOD_OP) {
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

    if (op == MINIOS_FS_EPOLL_DEL_OP) {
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

    return false;
}

isize epoll_wait(File* ep_file, EpollEvent* out_events, usize max_events, i64 timeout_ticks) {
    if (!ep_file || !ep_file->priv || !out_events || max_events == 0) {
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
    if (!out_sock || !in_file || !in_file->inode || !out_sock->fops || !out_sock->fops->write) {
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

// ---------------------------------------------------------------------------
// Phase 8 Self-Tests: Pipe LT vs ET + epoll Multi-Client TCP + sendfile()
// ---------------------------------------------------------------------------

namespace {

constexpr usize MINIOS_FS_EPOLL_TEST_CLIENTS = 6;
lib::Atomic<bool> g_ep_srv_ready{false};
lib::Atomic<u32> g_ep_echoed_clients{0};

void epoll_tcp_server(void*) {
    File* lfd = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(net::sock_bind(lfd, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9080}), "epoll srv bind failed");
    KASSERT(net::sock_listen(lfd, 16), "epoll srv listen failed");

    File* ep = epoll_create();
    EpollEvent lev{MINIOS_FS_EPOLL_IN_MASK, reinterpret_cast<u64>(lfd)};
    KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, lfd, &lev), "epoll add listen failed");

    g_ep_srv_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    usize completed = 0;
    EpollEvent evs[16];
    while (completed < MINIOS_FS_EPOLL_TEST_CLIENTS) {
        isize n = epoll_wait(ep, evs, 16, 200);
        KASSERT(n > 0, "epoll_wait timed out waiting for TCP clients");

        for (isize i = 0; i < n; ++i) {
            auto* f = reinterpret_cast<File*>(evs[i].data);
            if (f == lfd) {
                File* conn = net::sock_accept(lfd);
                if (conn) {
                    EpollEvent cev{MINIOS_FS_EPOLL_IN_MASK, reinterpret_cast<u64>(conn)};
                    epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, conn, &cev);
                }
            } else {
                char buf[128]{};
                isize r = read(f, buf, sizeof(buf) - 1);
                if (r > 0) {
                    write(f, buf, static_cast<usize>(r));
                } else {
                    epoll_ctl(ep, MINIOS_FS_EPOLL_DEL_OP, f, nullptr);
                    close(f);
                    ++completed;
                }
            }
        }
    }

    close(ep);
    close(lfd);
    sched::exit_current(0);
}

void epoll_tcp_client(void* arg) {
    u64 id = reinterpret_cast<u64>(arg);
    File* c = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(net::sock_connect(c, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9080}), "client connect failed");

    char msg[32];
    usize mlen = lib::ksnprintf(msg, sizeof(msg), "client-%lu-hello", id);
    KASSERT(write(c, msg, mlen) == static_cast<isize>(mlen), "client send failed");

    char rbuf[32]{};
    isize rn = read(c, rbuf, sizeof(rbuf) - 1);
    KASSERT(rn == static_cast<isize>(mlen) && strcmp(rbuf, msg) == 0, "client echo mismatch");

    g_ep_echoed_clients.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    close(c);
    sched::exit_current(0);
}

lib::Atomic<bool> g_sf_ready{false};
constexpr usize MINIOS_FS_EPOLL_SENDFILE_BYTES = 6144;  // Spans 2 Page Cache pages (4096 + 2048)

void sendfile_receiver(void*) {
    File* lfd = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
    KASSERT(net::sock_bind(lfd, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9081}), "sf bind failed");
    KASSERT(net::sock_listen(lfd, 4), "sf listen failed");
    g_sf_ready.store(true, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    File* conn = net::sock_accept(lfd);
    KASSERT(conn != nullptr, "sf accept failed");

    usize total = 0;
    u8 chunk[512];
    while (total < MINIOS_FS_EPOLL_SENDFILE_BYTES) {
        isize r = read(conn, chunk, sizeof(chunk));
        if (r <= 0) {
            break;
        }
        for (isize i = 0; i < r; ++i) {
            u8 expected = static_cast<u8>((total + static_cast<usize>(i)) & 0xFF);
            KASSERT(chunk[i] == expected, "sendfile received byte mismatch!");
        }
        total += static_cast<usize>(r);
    }
    KASSERT(total == MINIOS_FS_EPOLL_SENDFILE_BYTES, "sendfile total bytes mismatch");
    close(conn);
    close(lfd);
    sched::exit_current(0);
}

}  // namespace

static void test_pipe_capacity() {
    constexpr usize MINIOS_FS_EPOLL_TEST_PAGES = 16;
    File* reader = nullptr;
    File* writer = nullptr;
    KASSERT(create_pipe(reader, writer), "分配管道失败");
    auto* buffer = new u8[mm::MINIOS_MM_PAGE_SIZE_BYTES];
    KASSERT(buffer, "分配管道测试页失败");
    for (usize i = 0; i < MINIOS_FS_EPOLL_TEST_PAGES; ++i) {
        memset(buffer, static_cast<u8>(i), mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(writer->fops->poll(writer, nullptr) & MINIOS_FS_POLL_OUT_MASK, "管道提前满");
        KASSERT(write(writer, buffer, mm::MINIOS_MM_PAGE_SIZE_BYTES) == mm::MINIOS_MM_PAGE_SIZE_BYTES,
                "管道整页写入失败");
    }
    KASSERT(!(writer->fops->poll(writer, nullptr) & MINIOS_FS_POLL_OUT_MASK), "管道满时仍可写");
    for (usize i = 0; i <= MINIOS_FS_EPOLL_TEST_PAGES; ++i) {
        KASSERT(read(reader, buffer, mm::MINIOS_MM_PAGE_SIZE_BYTES) == mm::MINIOS_MM_PAGE_SIZE_BYTES,
                "管道整页读取失败");
        const auto expected = i % MINIOS_FS_EPOLL_TEST_PAGES;
        KASSERT(buffer[0] == expected && buffer[mm::MINIOS_MM_PAGE_SIZE_BYTES - 1] == expected, "回绕破坏了管道数据");
        if (!i) {
            KASSERT(write(writer, buffer, mm::MINIOS_MM_PAGE_SIZE_BYTES) == mm::MINIOS_MM_PAGE_SIZE_BYTES,
                    "管道无法复用已读空间");
        }
    }
    delete[] buffer;
    close(writer);
    close(reader);
    lib::kprintf("[limits] pipe 64 KiB + wrap: PASS\n");
}

// 第二次探测中同步触发回调，固定复现注册期间已就绪的交错顺序。
static void test_registration_race() {
    sched::WaitQueueHead queue;
    queue.init();
    FileOps ops{};
    ops.poll = [](File* file, sched::WaitQueueHead** out) -> u32 {
        auto* source = static_cast<sched::WaitQueueHead*>(file->priv);
        if (out) {
            *out = source;
        } else if (file->offset++ == 0) {
            source->wake_all(MINIOS_FS_POLL_IN_MASK);
        }
        return MINIOS_FS_POLL_IN_MASK;
    };
    File target{};
    target.priv = &queue;
    target.fops = &ops;
    auto* ep = epoll_create();
    EpollEvent ev{MINIOS_FS_EPOLL_IN_MASK | MINIOS_FS_EPOLL_ET_MASK, 7};
    KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, &target, &ev), "registration failed");
    EpollEvent events[2]{};
    KASSERT(target.offset == 1 && epoll_wait(ep, events, 2, 0) == 1 && epoll_wait(ep, events, 2, 0) == 0,
            "duplicate ready node");
    KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_DEL_OP, &target, nullptr), "registration removal");
    queue.wake_all(MINIOS_FS_POLL_IN_MASK);
    KASSERT(target.refcount.load() == 1 && epoll_wait(ep, events, 2, 0) == 0, "stale event");
    close(ep);
    lib::kprintf("[epoll] registration race: PASS\n");
}

void run_phase8_selftests() {
    test_registration_race();
    test_pipe_capacity();
    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf("[phase8] Running Pipe + epoll (LT & ET) + sendfile() Tests\n");
    lib::kprintf("------------------------------------------------------------\n");

    // --- Test 1: Pipe Level-Triggered vs Edge-Triggered epoll semantics ---
    {
        File* pr = nullptr;
        File* pw = nullptr;
        KASSERT(create_pipe(pr, pw), "create_pipe failed");

        File* ep = epoll_create();
        EpollEvent ev{MINIOS_FS_EPOLL_IN_MASK, 1001};  // Level-Triggered (LT)
        KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_ADD_OP, pr, &ev), "epoll add pipe LT failed");

        // Initially empty -> 0 ready events
        EpollEvent out[4];
        KASSERT(epoll_wait(ep, out, 4, 0) == 0, "empty pipe should not be readable");

        // Write 10 bytes -> LT fires EPOLLIN
        KASSERT(write(pw, "0123456789", 10) == 10, "pipe write failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1 && (out[0].events & MINIOS_FS_EPOLL_IN_MASK), "LT should fire");

        // Read only 4 bytes (6 left) -> LT MUST fire AGAIN!
        char tmp[16]{};
        KASSERT(read(pr, tmp, 4) == 4, "pipe partial read failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1, "LT must re-notify while bytes remain!");

        // Switch to Edge-Triggered (EPOLLET)
        EpollEvent et_ev{MINIOS_FS_EPOLL_IN_MASK | MINIOS_FS_EPOLL_ET_MASK, 1002};
        KASSERT(epoll_ctl(ep, MINIOS_FS_EPOLL_MOD_OP, pr, &et_ev), "epoll mod ET failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1, "ET initial edge should fire");

        // Read 2 bytes (4 still remain) -> ET MUST NOT fire again without a new
        // write edge!
        KASSERT(read(pr, tmp, 2) == 2, "pipe second partial read failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 0, "ET must NOT re-notify without new edge!");

        // Write 2 new bytes -> new edge arrives -> ET MUST fire immediately!
        KASSERT(write(pw, "AB", 2) == 2, "pipe new edge write failed");
        KASSERT(epoll_wait(ep, out, 4, 0) == 1 && out[0].data == 1002, "ET must fire on new write edge!");

        close(ep);
        close(pr);
        close(pw);
        lib::kprintf(
            "[phase8] Pipe + epoll Level-Triggered & Edge-Triggered (EPOLLET): "
            "PASS\n");
    }

    // --- Test 2: Single epoll thread serving 6 concurrent TCP clients across 4
    // SMP cores ---
    {
        g_ep_srv_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        g_ep_echoed_clients.store(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        sched::Task* srv = sched::kthread_create("epoll-srv", epoll_tcp_server);
        while (!g_ep_srv_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            sched::yield();
        }

        u32 cpids[MINIOS_FS_EPOLL_TEST_CLIENTS]{};
        for (usize i = 0; i < MINIOS_FS_EPOLL_TEST_CLIENTS; ++i) {
            cpids[i] = sched::kthread_create("ep-cli", epoll_tcp_client, reinterpret_cast<void*>(i))->pid;
        }
        for (usize i = 0; i < MINIOS_FS_EPOLL_TEST_CLIENTS; ++i) {
            KASSERT(sched::wait_pid(cpids[i]) == 0, "epoll tcp client failed");
        }
        KASSERT(sched::wait_pid(srv->pid) == 0, "epoll tcp server failed");
        KASSERT(g_ep_echoed_clients.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) ==
                    MINIOS_FS_EPOLL_TEST_CLIENTS,
                "epoll client echo count mismatch");
        lib::kprintf(
            "[phase8] epoll multi-client TCP Echo Server (%lu concurrent "
            "clients): PASS\n",
            static_cast<u64>(MINIOS_FS_EPOLL_TEST_CLIENTS));
    }

    // --- Test 3: Zero-copy sendfile() from Page Cache to TCP Socket ---
    {
        File* src = open("/tmp/sf_src.bin",
                         MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(src != nullptr, "open sf_src.bin failed");
        auto* pattern = new u8[MINIOS_FS_EPOLL_SENDFILE_BYTES];
        for (usize i = 0; i < MINIOS_FS_EPOLL_SENDFILE_BYTES; ++i) {
            pattern[i] = static_cast<u8>(i & 0xFF);
        }
        KASSERT(write(src, pattern, MINIOS_FS_EPOLL_SENDFILE_BYTES) ==
                    static_cast<isize>(MINIOS_FS_EPOLL_SENDFILE_BYTES),
                "write sf_src failed");
        delete[] pattern;
        close(src);

        g_sf_ready.store(false, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        sched::Task* rx = sched::kthread_create("sf-rx", sendfile_receiver);
        while (!g_sf_ready.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            sched::yield();
        }

        File* sock = net::sock_create(net::MINIOS_NET_SOCKET_STREAM_TYPE);
        KASSERT(net::sock_connect(sock, net::SockAddr{net::MINIOS_NET_IPV4_LOOPBACK_ADDR, 9081}),
                "sendfile connect failed");
        File* in = open("/tmp/sf_src.bin", MINIOS_FS_OPEN_RDONLY_MODE);
        u64 off = 0;
        isize sent = sendfile(sock, in, &off, MINIOS_FS_EPOLL_SENDFILE_BYTES);
        KASSERT(sent == static_cast<isize>(MINIOS_FS_EPOLL_SENDFILE_BYTES) && off == MINIOS_FS_EPOLL_SENDFILE_BYTES,
                "sendfile size mismatch");

        close(in);
        close(sock);
        KASSERT(sched::wait_pid(rx->pid) == 0, "sendfile receiver failed");
        lib::kprintf(
            "[phase8] Zero-copy sendfile() (Page Cache -> TCP Socket, %lu B): "
            "PASS\n",
            static_cast<u64>(MINIOS_FS_EPOLL_SENDFILE_BYTES));
    }
}

}  // namespace fs
