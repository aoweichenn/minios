namespace sched::test_batch {
// Only for a closed group of regular sleepers on a single hart. No callback
// nodes, no new arrivals and no task teardown while this function runs.
static u32 drain_group(WaitQueueHead& q) {
    u32 rounds = 0;
    while (true) {
        Task* batch[32];
        u32 n = 0;
        {
            sync::IrqLockGuard guard(q.lock);
            while (n < 32 && !q.waiters.empty()) {
                auto* node = q.waiters.next;
                auto* entry = lib::container_of(node, &WaitEntry::link);
                KASSERT(entry->task && !entry->callback, "only regular waiters");
                batch[n++] = entry->task;
                node->unlink();
            }
        }
        if (n == 0) return rounds;
        ++rounds;
        for (u32 i = 0; i < n; ++i) wake_up_task(batch[i]);
    }
}

static WaitQueueHead q;
static bool ready;
static u32 done;
static void wait_for_event(void*) {
    sleep_until(q, [] { return ready; });
    ++done;
}
static void test(u32 n, bool grouped) {
    Task* jobs[65];
    q.init();
    done = 0;
    ready = false;
    for (u32 i = 0; i < n; ++i) jobs[i] = kthread_create("member", wait_for_event);
    for (u32 i = 0; i < 150 && g_rqs[0].nr_running; ++i) yield();
    u32 count = 0;
    for (auto* p = q.waiters.next; p != &q.waiters; p = p->next) ++count;
    KASSERT(count == n && !g_rqs[0].nr_running, "not registered");
    ready = true;
    u32 rounds = 1;
    if (grouped) rounds = drain_group(q);
    else q.wake_all();
    u32 expected = grouped || n <= 32 ? n : 32;
    KASSERT(g_rqs[0].nr_running == expected && !done && q.waiters.empty(), "unexpected queue");
    u32 extra = 0;
    for (u32 i = 0; i < n; ++i) {
        if (jobs[i]->state == TaskState::Sleeping) {
            wake_up_task(jobs[i]);
            ++extra;
        }
    }
    for (u32 i = 0; i < n; ++i) KASSERT(wait_pid(jobs[i]->pid) == 0, "status");
    KASSERT(extra + expected == n && done == n && total_tasks() == 1, "cleanup");
    kprintf("[group] n=%u grouped=%u rounds=%u rq=%u rescue=%u done=%u\n",
            n, static_cast<u32>(grouped), rounds, expected, extra, done);
}

static u32 visits[33];
static WaitEntry hooks[33];
static void count(WaitEntry* e, u32 events) {
    KASSERT(events == 7, "callback events");
    ++visits[e - hooks];
}
static void callbacks() {
    q.init();
    for (auto& h : hooks) {
        h.callback = count;
        q.add(&h);
    }
    q.wake_all(7);
    q.wake_all(7);
    for (usize i = 0; i < 33; ++i) {
        KASSERT(visits[i] == (i == 32 ? 0 : 2), "callback coverage");
        q.remove(&hooks[i]);
    }
    KASSERT(q.waiters.empty(), "cleanup callbacks");
    kprintf("[hooks] first=%u last=%u calls=2\n", visits[0], visits[32]);
}
}

extern "C" void book_compare() {
    using namespace sched::test_batch;
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    const u32 sizes[] = {1, 31, 32, 33, 65};
    for (u32 n : sizes) {
        test(n, false);
        test(n, true);
    }
    callbacks();
}
