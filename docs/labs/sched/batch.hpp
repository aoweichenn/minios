namespace sched::book {
static WaitQueueHead q;
static bool ready;
static u32 returned;

static usize length(lib::ListHead& head) {
    usize n = 0;
    for (auto* it = head.next; it != &head; it = it->next) {
        KASSERT(it->next->prev == it && ++n < 40, "list invariant");
    }
    return n;
}

static void waiter(void*) {
    sleep_until(q, [] { return ready; });
    ++returned;
}

static void until_due(void*) {
    sleep_ticks(1);
    ++returned;
}

static void before_switch() {
    auto* a = current();
    auto& rq = g_rqs[0];
    WaitEntry e{};
    q.init();
    prepare_to_wait(q, &e);
    q.wake_one();
    schedule_sleep();
    finish_wait(q, &e);
    KASSERT(current() == a && a->state == TaskState::Runnable && a->on_cpu.load()
            && rq.nr_running == 1 && rq.runnable.next == &a->rq_link, "early notification");
    kprintf("[early] registered=%lu runnable=%lu busy=1 current_in_queue=1\n",
            length(q.waiters), rq.nr_running);
    // Remove the instrumented scenario's queue entry before allowing another switch.
    rq.lock.lock();
    a->rq_link.unlink();
    --rq.nr_running;
    a->state = TaskState::Running;
    rq.lock.unlock();
}

static void batch(bool timer) {
    constexpr u32 N = 33;
    Task* jobs[N];
    returned = 0;
    for (u32 i = 0; i < N; ++i) {
        jobs[i] = kthread_create("batch", timer ? until_due : waiter);
    }
    lib::ListHead& head = timer ? g_sleep_list : q.waiters;
    for (u32 i = 0; i < 128 && length(head) < N; ++i) yield();
    auto& rq = g_rqs[0];
    KASSERT(length(head) == N && rq.nr_running == 0, "registration");
    if (!timer) {
        ready = true;
        q.wake_all();
        q.wake_all();
        u32 missing = 0;
        for (auto* p : jobs) {
            if (p->state == TaskState::Sleeping) {
                ++missing;
                KASSERT(p == jobs[N-1], "registration order");
            }
        }
        kprintf("[all] n=33 wait=%lu rq=%lu sleeping=%u returned=%u\n",
                length(head), rq.nr_running, missing, returned);
        KASSERT(missing == 1 && !length(head) && rq.nr_running == 32, "batch limit");
        wake_up_task(jobs[N-1]);
    } else {
        // Make all deadlines due, then exercise the scan without advancing the clock.
        for (auto* p : jobs) p->wake_tick = arch::timer::ticks();
        for (usize pass = 1; pass <= 3; ++pass) {
            on_timer_tick();
            usize expected = pass < 3 ? pass*16 : N;
            KASSERT(length(head) == N-expected && rq.nr_running == expected, "scan");
            kprintf("[due] pass=%lu wait=%lu rq=%lu returned=%u\n",
                    pass, length(head), rq.nr_running, returned);
        }
    }
    for (auto* p : jobs) KASSERT(wait_pid(p->pid) == 0, "worker code");
    KASSERT(returned == N && total_tasks() == 1 && rq.nr_running == 0, "reaped");
    kprintf("[drain] timer=%u returned=%u tasks=%lu\n", static_cast<u32>(timer),
            returned, total_tasks());
}
} // namespace sched::book

extern "C" void book_schedule() {
    using namespace sched::book;
    arch::write_sie(arch::read_sie() & ~arch::SIE_STIE);
    cooperate();
    preempt();
    before_switch();
    batch(false);
    batch(true);
}
