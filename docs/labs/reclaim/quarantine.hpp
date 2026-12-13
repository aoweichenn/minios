extern "C" void book_probe() {
    const auto initial = kasan::stats();
    KASSERT(initial.quarantined==0,"fresh guest");
    for (usize i=1; i<=65; ++i) {
        auto *obj = static_cast<u8 *>(kasan::alloc(17));
        KASSERT(obj,"allocate");
        memset(obj, 0x41, 17);
        KASSERT(kasan::check_object(obj)==kasan::ViolationKind::None,"object");
        KASSERT(kasan::free(obj)==kasan::ViolationKind::None,"retire");
        if (i==1 || i==64 || i==65) {
            auto s=kasan::stats();
            kprintf("[vm] n=%lu q=%lu checks=%lu\n",i,s.quarantined,s.checks_passed);
        }
    }
    KASSERT(kasan::check_quarantine()==0,"no altered bytes");
    kprintf("[vm] audited checks=%lu\n",kasan::stats().checks_passed);
    kasan::flush_quarantine();
    auto s=kasan::stats();
    kprintf("[vm] flush q=%lu checks=%lu allocated=%lu retired=%lu errors=%lu\n",
            s.quarantined,s.checks_passed,s.allocs,s.frees,
            s.uaf_caught+s.oob_caught+s.double_free_caught);
}
