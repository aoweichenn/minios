namespace scale {
using namespace sched;

void inspect() {
    for (u32 phase = 0; phase < 3; ++phase) {
        g_phase = phase;
        g_subject = nullptr;
        auto* t = kthread_create("book-wait", [](void*) {
            WaitQueueHead wq{};
            WaitEntry e{};
            prepare_to_wait(wq, &e);
            g_subject = current();
            if (!g_phase) wake_up_task(g_subject);
            schedule_sleep();
            finish_wait(wq, &e);
            KASSERT(current() == g_subject && current()->on_cpu.load() &&
                    !current()->on_rq && current()->state == TaskState::Running, "resume");
            g_subject = nullptr;
            exit_current(0);
        });
        u32 pid = t->pid;
        KASSERT(wait_pid(pid) == 0, "worker");
    }
}
}  // namespace scale
