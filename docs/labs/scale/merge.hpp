namespace scale {
using namespace fs;
void inspect() {
    MiniExtent es[4]{};
    u16 n = 0;
    auto add = [&](u32 lb, u64 pb) {
        KASSERT(extent_array_insert(es, n, 4, lb, pb), "insert");
        kprintf("[scale] lb=%u entries=%u first=%u/%u/%lu\n",
                lb, unsigned(n), es[0].logical_blk, unsigned(es[0].len), es[0].phys_blk);
    };
    add(1, 901); add(0, 900); add(3, 903); add(2, 902);
    for (u32 lb = 0; lb < 4; ++lb)
        KASSERT(extent_array_lookup(es, n, lb) == 900 + lb, "bridge");
    KASSERT(extent_array_lookup(es, n, 4) == 0, "exclusive end");
    add(4, 910);
    n = 1;
    es[0] = {0, MAX_EXTENT_LEN, 0, 100};
    add(MAX_EXTENT_LEN, 100 + MAX_EXTENT_LEN);
}
}  // namespace scale
