struct BookRow {
    char name;
    u64 ticks, prior, floor;
};
static BookRow records[12];
static usize nrecords = 0;
static bool recording = false;
static void record_enqueue(sched::Task *t, u64 floor) {
    if (recording && nrecords < 12 && t->name[1] == 0 && t->name[0] >= 'A' &&
        t->name[0] <= 'C')
        records[nrecords++] = {t->name[0], t->runtime_ticks, t->vruntime,
                               floor};
}
static void show_enqueues() {
    recording = false;
    for (usize i = 0; i < nrecords; ++i) {
        auto &s = records[i];
        kprintf("[con] put=%c ticks=%lu prior=%lu floor=%lu clip=%lu\n", s.name,
                s.ticks, s.prior, s.floor,
                s.prior < s.floor ? s.floor - s.prior : 0);
    }
}
