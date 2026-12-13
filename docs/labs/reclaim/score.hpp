extern "C" void book_probe() {
    sched::Task task{};
    task.pid=37;
    task.mm = fresh(3);
    task.is_user = true;
    auto *m=task.mm;
    auto take = [&](const char *label){
        kprintf("[vm] %s rss=%lu swap=%lu adj=%d score=%lu\n",label,
                m->rss_pages,m->swap_pages,task.oom_score_adj,oom_badness(&task));
    };
    take("fresh");
    KASSERT(reclaim_pages(2)==2,"two out");
    take("paged");
    task.oom_score_adj=-8;
    take("floor");
    task.oom_score_adj=-1000;
    take("immune");
    task.oom_score_adj=7;
    take("higher");
    task.state=sched::TaskState::Zombie;
    take("zombie");
    mm_destroy(m);
    audit();
}
