#include <fs/cowfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs::cowfs {

namespace {

constexpr usize kMaxCowBlocks = 256;
constexpr usize kMaxFileBlocks = 16;  // Up to 64 KiB per CoW file
constexpr usize kMaxFilesPerRoot = 32;
constexpr usize kMaxSnapshots = 16;

// Refcounted physical 4 KiB block in the CoW block pool (immutable once
// committed!)
struct CowBlock {
    paddr_t pa = 0;
    u32 refcount = 0;
};

// Immutable file metadata node (cloned on write — Copy-on-Write!)
struct CowFileNode {
    char name[64]{};
    u64 ino = 0;
    u64 size = 0;
    i32 blocks[kMaxFileBlocks]{};  // Block indices into g_blocks (-1 = hole)
    u32 refcount = 1;
};

// Immutable B-Tree Root node (cloned on every transaction!)
struct CowRoot {
    u64 generation = 0;
    u32 refcount = 1;
    usize num_files = 0;
    CowFileNode* files[kMaxFilesPerRoot]{};
};

struct CowSnapshot {
    bool used = false;
    char name[64]{};
    CowRoot* root = nullptr;
};

sync::IrqSpinLock g_cow_lock;
CowBlock g_blocks[kMaxCowBlocks]{};
CowRoot* g_sb_slots[2]{nullptr, nullptr};  // Dual-slot alternating superblock!
u32 g_active_slot = 0;
u64 g_generation = 0;
u64 g_next_ino = 5000;
CowSnapshot g_snapshots[kMaxSnapshots]{};
Superblock* g_cow_sb = nullptr;

u64 g_allocated_blocks = 0;
u64 g_cow_splits = 0;
u64 g_reflinks = 0;
u64 g_rollbacks = 0;

i32 alloc_block_locked(const void* init_data = nullptr) {
    for (usize i = 0; i < kMaxCowBlocks; ++i) {
        if (g_blocks[i].refcount == 0) {
            paddr_t pa = mm::buddy::alloc_page(/*zeroed=*/init_data == nullptr);
            if (pa == 0) {
                return -1;
            }
            if (init_data != nullptr) {
                memcpy(reinterpret_cast<void*>(pa), init_data, mm::kPageSize);
            }
            g_blocks[i].pa = pa;
            g_blocks[i].refcount = 1;
            ++g_allocated_blocks;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

void get_block_locked(i32 blk) {
    if (blk >= 0 && blk < static_cast<i32>(kMaxCowBlocks) && g_blocks[blk].refcount > 0) {
        ++g_blocks[blk].refcount;
    }
}

void put_block_locked(i32 blk) {
    if (blk < 0 || blk >= static_cast<i32>(kMaxCowBlocks) || g_blocks[blk].refcount == 0) {
        return;
    }
    if (--g_blocks[blk].refcount == 0) {
        mm::buddy::free_page(g_blocks[blk].pa);
        g_blocks[blk].pa = 0;
        if (g_allocated_blocks > 0) {
            --g_allocated_blocks;
        }
    }
}

CowFileNode* clone_file_node_locked(const CowFileNode* src) {
    auto* fn = new CowFileNode();
    strncpy(fn->name, src->name, sizeof(fn->name) - 1);
    fn->ino = src->ino;
    fn->size = src->size;
    fn->refcount = 1;
    for (usize i = 0; i < kMaxFileBlocks; ++i) {
        fn->blocks[i] = src->blocks[i];
        if (fn->blocks[i] >= 0) {
            get_block_locked(fn->blocks[i]);
        }
    }
    return fn;
}

void put_file_node_locked(CowFileNode* fn) {
    if (!fn) {
        return;
    }
    if (--fn->refcount == 0) {
        for (usize i = 0; i < kMaxFileBlocks; ++i) {
            if (fn->blocks[i] >= 0) {
                put_block_locked(fn->blocks[i]);
            }
        }
        delete fn;
    }
}

CowRoot* clone_root_locked(const CowRoot* src) {
    auto* r = new CowRoot();
    r->generation = g_generation + 1;
    r->refcount = 1;
    r->num_files = src->num_files;
    for (usize i = 0; i < src->num_files; ++i) {
        r->files[i] = src->files[i];
        ++r->files[i]->refcount;
    }
    return r;
}

void put_root_locked(CowRoot* r) {
    if (!r) {
        return;
    }
    if (--r->refcount == 0) {
        for (usize i = 0; i < r->num_files; ++i) {
            put_file_node_locked(r->files[i]);
        }
        delete r;
    }
}

// Atomically commit a new CowRoot into the alternate Superblock slot!
void commit_new_root_locked(CowRoot* new_root) {
    u32 next_slot = 1U - g_active_slot;
    if (g_sb_slots[next_slot] != nullptr) {
        put_root_locked(g_sb_slots[next_slot]);
    }
    g_generation = new_root->generation;
    g_sb_slots[next_slot] = new_root;
    // Single atomic slot switch (Btrfs/ZFS uberblock commit semantics!)
    g_active_slot = next_slot;
}

CowRoot* active_root_locked() {
    return g_sb_slots[g_active_slot];
}

i32 find_file_idx_locked(const CowRoot* root, const char* name) {
    if (!root || !name) {
        return -1;
    }
    for (usize i = 0; i < root->num_files; ++i) {
        if (strcmp(root->files[i]->name, name) == 0) {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

i32 find_file_by_ino_locked(const CowRoot* root, u64 ino) {
    if (!root) {
        return -1;
    }
    for (usize i = 0; i < root->num_files; ++i) {
        if (root->files[i]->ino == ino) {
            return static_cast<i32>(i);
        }
    }
    return -1;
}

// ---------------------------------------------------------------------------
// VFS FileOps & InodeOps for /cow
// ---------------------------------------------------------------------------

isize cow_file_read(File* file, void* buf, usize len) {
    if (!file || !file->inode || !buf) {
        return -1;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* root = active_root_locked();
    i32 idx = find_file_by_ino_locked(root, file->inode->ino);
    if (idx < 0) {
        return 0;
    }

    CowFileNode* fn = root->files[idx];
    file->inode->size = fn->size;
    if (file->offset >= fn->size) {
        return 0;
    }

    usize avail = static_cast<usize>(fn->size - file->offset);
    usize to_read = len < avail ? len : avail;
    usize done = 0;
    auto* dst = static_cast<u8*>(buf);

    while (done < to_read) {
        u64 blk_idx = file->offset >> mm::kPageShift;
        usize blk_off = static_cast<usize>(file->offset & (mm::kPageSize - 1ULL));
        usize chunk = mm::kPageSize - blk_off;
        if (chunk > to_read - done) {
            chunk = to_read - done;
        }
        if (blk_idx >= kMaxFileBlocks) {
            break;
        }

        i32 phys = fn->blocks[blk_idx];
        if (phys >= 0 && g_blocks[phys].pa != 0) {
            memcpy(dst + done, reinterpret_cast<const u8*>(g_blocks[phys].pa) + blk_off, chunk);
        } else {
            memset(dst + done, 0, chunk);
        }
        file->offset += chunk;
        done += chunk;
    }
    return static_cast<isize>(done);
}

isize cow_file_write(File* file, const void* buf, usize len) {
    if (!file || !file->inode || !buf) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* old_root = active_root_locked();
    i32 idx = find_file_by_ino_locked(old_root, file->inode->ino);
    if (idx < 0) {
        return -1;
    }

    // Copy-on-Write transaction: clone Root + target FileNode; NEVER mutate old
    // committed root or shared blocks in-place!
    CowRoot* new_root = clone_root_locked(old_root);
    CowFileNode* old_fn = old_root->files[idx];
    CowFileNode* new_fn = clone_file_node_locked(old_fn);
    put_file_node_locked(new_root->files[idx]);
    new_root->files[idx] = new_fn;

    if (file->flags & kOAppend) {
        file->offset = new_fn->size;
    }

    usize done = 0;
    const auto* src = static_cast<const u8*>(buf);

    while (done < len) {
        u64 blk_idx = file->offset >> mm::kPageShift;
        usize blk_off = static_cast<usize>(file->offset & (mm::kPageSize - 1ULL));
        usize chunk = mm::kPageSize - blk_off;
        if (chunk > len - done) {
            chunk = len - done;
        }
        if (blk_idx >= kMaxFileBlocks) {
            break;
        }

        i32 old_blk = new_fn->blocks[blk_idx];
        // ALWAYS allocate a brand-new CoW block (never overwrite committed
        // block!)
        const void* init_src =
            (old_blk >= 0 && g_blocks[old_blk].pa != 0) ? reinterpret_cast<const void*>(g_blocks[old_blk].pa) : nullptr;
        i32 fresh_blk = alloc_block_locked(init_src);
        if (fresh_blk < 0) {
            break;
        }

        if (old_blk >= 0) {
            ++g_cow_splits;
            put_block_locked(old_blk);
        }
        new_fn->blocks[blk_idx] = fresh_blk;

        memcpy(reinterpret_cast<u8*>(g_blocks[fresh_blk].pa) + blk_off, src + done, chunk);
        file->offset += chunk;
        done += chunk;
        if (file->offset > new_fn->size) {
            new_fn->size = file->offset;
        }
    }

    file->inode->size = new_fn->size;
    commit_new_root_locked(new_root);
    return static_cast<isize>(done);
}

const FileOps g_cow_fops = {
    .read = cow_file_read,
    .write = cow_file_write,
    .poll = nullptr,
    .sync = nullptr,
    .close = nullptr,
};

Inode* make_vfs_inode(u64 ino, u64 size) {
    auto* node = new Inode();
    node->ino = ino;
    node->type = InodeType::Regular;
    node->size = size;
    node->sb = g_cow_sb;
    node->fops = &g_cow_fops;
    node->init_lists();
    return node;
}

Inode* cow_lookup(Inode*, const char* name) {
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* root = active_root_locked();
    i32 idx = find_file_idx_locked(root, name);
    if (idx < 0) {
        return nullptr;
    }
    return make_vfs_inode(root->files[idx]->ino, root->files[idx]->size);
}

Inode* cow_create(Inode*, const char* name) {
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* old_root = active_root_locked();
    if (find_file_idx_locked(old_root, name) >= 0 || old_root->num_files >= kMaxFilesPerRoot) {
        return nullptr;
    }

    CowRoot* new_root = clone_root_locked(old_root);
    auto* fn = new CowFileNode();
    strncpy(fn->name, name, sizeof(fn->name) - 1);
    fn->ino = g_next_ino++;
    fn->size = 0;
    fn->refcount = 1;
    for (usize i = 0; i < kMaxFileBlocks; ++i) {
        fn->blocks[i] = -1;
    }

    new_root->files[new_root->num_files++] = fn;
    commit_new_root_locked(new_root);
    return make_vfs_inode(fn->ino, 0);
}

void cow_truncate(Inode* inode, u64 new_size) {
    if (!inode) {
        return;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* old_root = active_root_locked();
    i32 idx = find_file_by_ino_locked(old_root, inode->ino);
    if (idx < 0) {
        return;
    }

    CowRoot* new_root = clone_root_locked(old_root);
    CowFileNode* new_fn = clone_file_node_locked(old_root->files[idx]);
    put_file_node_locked(new_root->files[idx]);
    new_root->files[idx] = new_fn;

    if (new_size == 0) {
        for (usize i = 0; i < kMaxFileBlocks; ++i) {
            if (new_fn->blocks[i] >= 0) {
                put_block_locked(new_fn->blocks[i]);
                new_fn->blocks[i] = -1;
            }
        }
    }
    new_fn->size = new_size;
    inode->size = new_size;
    commit_new_root_locked(new_root);
}

usize cow_readdir(Inode*, DirEntryInfo* out, usize max_entries) {
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* root = active_root_locked();
    usize n = root->num_files < max_entries ? root->num_files : max_entries;
    for (usize i = 0; i < n; ++i) {
        strncpy(out[i].name, root->files[i]->name, sizeof(out[i].name) - 1);
        out[i].ino = root->files[i]->ino;
        out[i].type = InodeType::Regular;
        out[i].size = root->files[i]->size;
    }
    return n;
}

const InodeOps g_cow_dir_iops = {
    .lookup = cow_lookup,
    .create = cow_create,
    .readdir = cow_readdir,
    .truncate = cow_truncate,
};

}  // namespace

Superblock* create_cowfs() {
    auto* sb = new Superblock();
    strncpy(sb->fs_type, "cowfs", sizeof(sb->fs_type) - 1);
    g_cow_sb = sb;

    auto* init_root = new CowRoot();
    init_root->generation = 1;
    init_root->refcount = 1;
    g_sb_slots[0] = init_root;
    g_sb_slots[1] = nullptr;
    g_active_slot = 0;
    g_generation = 1;

    auto* root_ino = new Inode();
    root_ino->ino = 4999;
    root_ino->type = InodeType::Directory;
    root_ino->sb = sb;
    root_ino->iops = &g_cow_dir_iops;
    root_ino->init_lists();

    auto* root_d = new Dentry();
    strncpy(root_d->name, "cow", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::Release);
    root_d->init_lists();

    sb->root = root_d;
    return sb;
}

bool create_snapshot(const char* snap_name) {
    if (!snap_name || snap_name[0] == '\0') {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* cur = active_root_locked();
    if (!cur) {
        return false;
    }

    for (usize i = 0; i < kMaxSnapshots; ++i) {
        if (g_snapshots[i].used && strcmp(g_snapshots[i].name, snap_name) == 0) {
            return false;
        }
    }
    for (usize i = 0; i < kMaxSnapshots; ++i) {
        if (!g_snapshots[i].used) {
            g_snapshots[i].used = true;
            strncpy(g_snapshots[i].name, snap_name, sizeof(g_snapshots[i].name) - 1);
            // O(1) zero-copy snapshot: simply pin the immutable CowRoot!
            ++cur->refcount;
            g_snapshots[i].root = cur;
            return true;
        }
    }
    return false;
}

bool reflink(const char* src_name, const char* dst_name) {
    if (!src_name || !dst_name) {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* old_root = active_root_locked();
    i32 src_idx = find_file_idx_locked(old_root, src_name);
    if (src_idx < 0 || find_file_idx_locked(old_root, dst_name) >= 0 || old_root->num_files >= kMaxFilesPerRoot) {
        return false;
    }

    CowRoot* new_root = clone_root_locked(old_root);
    // Clone metadata sharing ALL data blocks via refcount (0 bytes copied!)
    CowFileNode* clone_fn = clone_file_node_locked(old_root->files[src_idx]);
    strncpy(clone_fn->name, dst_name, sizeof(clone_fn->name) - 1);
    clone_fn->ino = g_next_ino++;
    new_root->files[new_root->num_files++] = clone_fn;

    commit_new_root_locked(new_root);
    ++g_reflinks;
    return true;
}

bool rollback_snapshot(const char* snap_name) {
    if (!snap_name) {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    for (usize i = 0; i < kMaxSnapshots; ++i) {
        if (g_snapshots[i].used && strcmp(g_snapshots[i].name, snap_name) == 0) {
            CowRoot* restored = clone_root_locked(g_snapshots[i].root);
            commit_new_root_locked(restored);
            ++g_rollbacks;
            return true;
        }
    }
    return false;
}

isize read_snapshot_file(const char* snap_name, const char* file_name, void* buf, usize len, u64 offset) {
    if (!snap_name || !file_name || !buf) {
        return -1;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* snap_root = nullptr;
    for (usize i = 0; i < kMaxSnapshots; ++i) {
        if (g_snapshots[i].used && strcmp(g_snapshots[i].name, snap_name) == 0) {
            snap_root = g_snapshots[i].root;
            break;
        }
    }
    if (!snap_root) {
        return -1;
    }
    i32 idx = find_file_idx_locked(snap_root, file_name);
    if (idx < 0) {
        return -1;
    }

    CowFileNode* fn = snap_root->files[idx];
    if (offset >= fn->size) {
        return 0;
    }
    usize avail = static_cast<usize>(fn->size - offset);
    usize to_read = len < avail ? len : avail;
    usize done = 0;
    auto* dst = static_cast<u8*>(buf);
    while (done < to_read) {
        u64 blk_idx = offset >> mm::kPageShift;
        usize blk_off = static_cast<usize>(offset & (mm::kPageSize - 1ULL));
        usize chunk = mm::kPageSize - blk_off;
        if (chunk > to_read - done) {
            chunk = to_read - done;
        }
        i32 phys = fn->blocks[blk_idx];
        if (phys >= 0 && g_blocks[phys].pa != 0) {
            memcpy(dst + done, reinterpret_cast<const u8*>(g_blocks[phys].pa) + blk_off, chunk);
        } else {
            memset(dst + done, 0, chunk);
        }
        offset += chunk;
        done += chunk;
    }
    return static_cast<isize>(done);
}

CowStats stats() {
    sync::IrqLockGuard g(g_cow_lock);
    u64 shared = 0;
    for (usize i = 0; i < kMaxCowBlocks; ++i) {
        if (g_blocks[i].refcount > 1) {
            ++shared;
        }
    }
    u64 snaps = 0;
    for (usize i = 0; i < kMaxSnapshots; ++i) {
        if (g_snapshots[i].used) {
            ++snaps;
        }
    }
    return CowStats{
        .generation = g_generation,
        .active_slot = g_active_slot,
        .allocated_blocks = g_allocated_blocks,
        .shared_blocks = shared,
        .cow_splits = g_cow_splits,
        .snapshots = snaps,
        .reflinks = g_reflinks,
        .rollbacks = g_rollbacks,
    };
}

void run_selftests() {
    // 1. Write 2 blocks (8 KiB) to /cow/data.bin
    File* f = open("/cow/data.bin", kORdwr | kOCreat | kOTrunc);
    KASSERT(f != nullptr, "cowfs: create /cow/data.bin failed");
    auto* wbuf = new char[8192];
    memset(wbuf, 'A', 4096);
    memset(wbuf + 4096, 'B', 4096);
    KASSERT(write(f, wbuf, 8192) == 8192, "cowfs: write 8 KiB failed");
    close(f);

    CowStats s1 = stats();
    KASSERT(s1.allocated_blocks == 2, "cowfs: expected 2 allocated blocks");

    // 2. O(1) Instantaneous Snapshot -> 0 extra blocks allocated!
    KASSERT(create_snapshot("snap1"), "cowfs: create_snapshot failed");
    CowStats s2 = stats();
    KASSERT(s2.allocated_blocks == s1.allocated_blocks, "cowfs: O(1) snapshot must allocate 0 extra blocks!");

    // 3. Overwrite ONLY block 0 -> CoW allocates +1 delta block (block 1 stays
    // shared!)
    File* f2 = open("/cow/data.bin", kORdwr);
    KASSERT(f2 != nullptr, "cowfs: reopen /cow/data.bin failed");
    const char* patch = "COW_MODIFIED_BLOCK0";
    KASSERT(write(f2, patch, strlen(patch)) == static_cast<isize>(strlen(patch)), "cowfs: CoW overwrite failed");
    close(f2);

    CowStats s3 = stats();
    KASSERT(s3.allocated_blocks == 3 && s3.cow_splits >= 1,
            "cowfs: CoW overwrite should allocate exactly +1 delta block!");

    // 4. Verify snapshot "snap1" still has untouched 'A's!
    char snap_buf[32]{};
    KASSERT(read_snapshot_file("snap1", "data.bin", snap_buf, 19, 0) == 19, "cowfs: read_snapshot_file failed");
    KASSERT(snap_buf[0] == 'A' && snap_buf[18] == 'A', "cowfs: snapshot was corrupted by live CoW write!");

    // 5. Zero-copy reflink clone -> 0 extra blocks until written!
    KASSERT(reflink("data.bin", "clone.bin"), "cowfs: reflink failed");
    CowStats s4 = stats();
    KASSERT(s4.allocated_blocks == s3.allocated_blocks, "cowfs: reflink must allocate 0 extra blocks!");

    File* fc = open("/cow/clone.bin", kORdwr);
    KASSERT(fc != nullptr, "cowfs: open reflink clone failed");
    const char* cl_patch = "CLONE_ONLY_WRITE___";
    KASSERT(write(fc, cl_patch, strlen(cl_patch)) == static_cast<isize>(strlen(cl_patch)),
            "cowfs: clone CoW write failed");
    close(fc);

    // Live data.bin must still start with "COW_MODIFIED_BLOCK0"
    File* f3 = open("/cow/data.bin", kORdonly);
    char check[32]{};
    read(f3, check, 19);
    close(f3);
    KASSERT(strncmp(check, patch, 19) == 0, "cowfs: reflink write mutated original file!");

    // 6. Atomic 1-click rollback to "snap1" -> restores original 'A's!
    KASSERT(rollback_snapshot("snap1"), "cowfs: rollback_snapshot failed");
    File* f4 = open("/cow/data.bin", kORdonly);
    memset(check, 0, sizeof(check));
    read(f4, check, 19);
    close(f4);
    KASSERT(check[0] == 'A' && check[18] == 'A', "cowfs: rollback did not restore snapshot data!");

    delete[] wbuf;
    CowStats sf = stats();
    lib::kprintf(
        "[topic-a] A3 CoW FS (B-Tree dual-slot gen=%lu, O(1) snap=%lu, "
        "reflink=%lu, rollback=%lu, cow_splits=%lu): PASS\n",
        sf.generation, sf.snapshots, sf.reflinks, sf.rollbacks, sf.cow_splits);
}

}  // namespace fs::cowfs
