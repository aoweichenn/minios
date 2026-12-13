// Appended to cowfs.cpp. One CPU and no concurrent FS clients.
namespace fs::cowfs {
constexpr usize P = PAGE_SIZE;
alignas(16) static u8 data[16*P];
alignas(16) [[maybe_unused]] static u8 out[16*P];
[[maybe_unused]] static File *must(const char *path, u32 flags=O_RDWR|O_CREAT) {
    auto *f=open(path,flags);
    KASSERT(f,"book: open");
    return f;
}

[[maybe_unused]] static void put(File *f, u64 off, const void *bytes, usize n) {
    f->offset=off;
    KASSERT(write(f,bytes,n)==static_cast<isize>(n),"book: short write");
}

[[maybe_unused]] static void fill(File *f, usize pages) {
    KASSERT(pages<=16,"book: size");
    for (usize i=0;i<pages;++i) memset(data+i*P,'A'+i,P);
    put(f,0,data,pages*P);
}

[[maybe_unused]] static int byte(File *f, u64 off=0) {
    f->offset=off;
    u8 c=0;
    KASSERT(read(f,&c,1)==1,"book: read byte");
    return c;
}

// Count incoming edges, expanding each distinct object exactly once.
template<class T, usize N>
struct Count {
    T *ptr[N]{};
    usize incoming[N]{};
    usize used=0;
    bool visit(T *p) {
        KASSERT(p,"book: null edge");
        for(usize i=0;i<used;++i) if(ptr[i]==p) {
            ++incoming[i];
            return false;
        }
        KASSERT(used<N,"book: graph bound");
        ptr[used]=p;
        incoming[used++]=1;
        return true;
    }
    void verify() const {
        for(usize i=0;i<used;++i)
            KASSERT(ptr[i]->refcount==incoming[i],"book: wrong incoming count");
    }
};

[[maybe_unused]] static void audit(const char *tag=nullptr) {
    sync::IrqLockGuard g(g_cow_lock);
    constexpr usize cap=2+MAX_SNAPSHOTS;
    Count<CowRoot,cap> roots{};
    static Count<CowFileNode,cap*MAX_FILES_PER_ROOT> files;
    files.used=0;
    u32 edges[MAX_COW_BLOCKS]{};
    for(auto *r:g_sb_slots) if(r) roots.visit(r);
    for(auto &s:g_snapshots) if(s.used) roots.visit(s.root);
    for(usize j=0;j<roots.used;++j) {
        const CowRoot *r=roots.ptr[j];
        KASSERT(r->num_files<=MAX_FILES_PER_ROOT,"book: file bound");
        for(usize i=0;i<r->num_files;++i) {
            auto *f=r->files[i];
            if(!files.visit(f)) continue;
            for(auto b:f->blocks) if(b>=0) {
                KASSERT(static_cast<usize>(b)<MAX_COW_BLOCKS,"book: block index");
                ++edges[b];
            }
        }
    }
    roots.verify();
    files.verify();
    usize blocks=0,shared=0;
    for(usize i=0;i<MAX_COW_BLOCKS;++i) {
        KASSERT(edges[i]==g_blocks[i].refcount,"book: block references");
        KASSERT((edges[i]!=0)==(g_blocks[i].pa!=0),"book: backing");
        blocks+=edges[i]!=0;
        shared+=edges[i]>1;
    }
    KASSERT(blocks==g_allocated_blocks,"book: block count");
    auto *r=active_root_locked();
    KASSERT(r->generation==g_generation,"book: active root");
    if(tag) kprintf("[version] %s gen=%lu slot=%u roots=%lu nodes=%lu blocks=%lu shared=%lu splits=%lu head=%u edges=%u/%u/%u/%u\n",
        tag,g_generation,g_active_slot,roots.used,files.used,blocks,shared,g_cow_splits,
        r->refcount,edges[0],edges[1],edges[2],edges[3]);
}
