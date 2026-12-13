namespace arch::smp {
static sync::PerCpuCounter sample;
static Atomic<u64> stage{0};
static i64 at31, approx, middle;
extern "C" void book_fold() {
    stage.store(3, O::Release);
    until(stage, 4);
}
static void fold_worker(u64 cpu) {
    if (role(cpu) == 0) {
        for (usize j = 0; j < 31; ++j)
            sample.add(1);
        stage.store(1, O::Release);
        until(stage, 2);
        sample.add(1);
    } else if (role(cpu) == 1) {
        until(stage, 1);
        at31 = sample.sum();
        approx = sample.read_approx();
        stage.store(2, O::Release);
        until(stage, 3);
        middle = sample.sum();
        stage.store(4, O::Release);
    }
}
extern "C" void book_probe() {
    sample.init();
    four(fold_worker);
    kprintf("[con] at31=%ld approx=%ld during=%ld after=%ld\n", at31, approx,
            middle, sample.sum());
}
} // namespace arch::smp
