#include <arch/address.hpp>
#include <fs/cowfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs::cowfs {

using enum abi::PublishResult;

namespace {

// 数据块池最多 128 MiB，稀疏文件的逻辑长度可达 1 GiB。
constexpr usize MINIOS_FS_COWFS_BLOCK_LIMIT = 32768;
constexpr usize MINIOS_FS_COWFS_LEAF_ENTRIES = 512;
constexpr usize MINIOS_FS_COWFS_FILE_BLOCK_LIMIT = MINIOS_FS_COWFS_LEAF_ENTRIES * MINIOS_FS_COWFS_LEAF_ENTRIES;
constexpr usize MINIOS_FS_COWFS_ROOT_FILE_LIMIT = 1024;
constexpr usize MINIOS_FS_COWFS_SNAPSHOT_LIMIT = 256;

// Refcounted physical 4 KiB block in the CoW block pool (immutable once
// committed!)
struct CowBlock {
    paddr_t pa = 0;
    u32 refcount = 0;
};

// Immutable file metadata node (cloned on write — Copy-on-Write!)
struct CowLeaf {
    u32 refs = 1;
    i32 blocks[MINIOS_FS_COWFS_LEAF_ENTRIES];
};

struct CowFileNode {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
    u64 ino = 0;
    u64 size = 0;
    CowLeaf* leaves[MINIOS_FS_COWFS_LEAF_ENTRIES]{};  // 空指针表示整段空洞，叶内 -1 表示单页空洞。
    u32 refcount = 1;
};

// Immutable B-Tree Root node (cloned on every transaction!)
struct CowRoot {
    u64 generation = 0;
    u32 refcount = 1;
    usize num_files = 0;
    CowFileNode* files[MINIOS_FS_COWFS_ROOT_FILE_LIMIT]{};
};

struct CowSnapshot {
    bool used = false;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
    CowRoot* root = nullptr;
};

sync::IrqSpinLock g_cow_lock;
CowBlock g_blocks[MINIOS_FS_COWFS_BLOCK_LIMIT]{};
CowRoot* g_sb_slots[2]{nullptr, nullptr};  // Dual-slot alternating superblock!
u32 g_active_slot = 0;
u64 g_generation = 0;
u64 g_next_ino = 5000;
CowSnapshot g_snapshots[MINIOS_FS_COWFS_SNAPSHOT_LIMIT]{};
Superblock* g_cow_sb = nullptr;

u64 g_allocated_blocks = 0;
usize g_next_block = 0;
u64 g_cow_splits = 0;
u64 g_reflinks = 0;
u64 g_rollbacks = 0;

i32 alloc_block_locked(const void* init_data = nullptr) {
    for (usize offset = 0; offset < MINIOS_FS_COWFS_BLOCK_LIMIT; ++offset) {
        const auto i = (g_next_block + offset) % MINIOS_FS_COWFS_BLOCK_LIMIT;
        if (g_blocks[i].refcount == 0) {
            paddr_t pa = mm::buddy::alloc_page(/*zeroed=*/init_data == nullptr);
            if (pa == 0) {
                return -1;
            }
            if (init_data != nullptr) {
                memcpy(arch::direct_ptr<void>(pa), init_data, mm::MINIOS_MM_PAGE_SIZE_BYTES);
            }
            g_blocks[i].pa = pa;
            g_blocks[i].refcount = 1;
            ++g_allocated_blocks;
            g_next_block = (i + 1) % MINIOS_FS_COWFS_BLOCK_LIMIT;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

bool live_block_locked(i32 blk) {
    if (blk < 0 || blk >= static_cast<i32>(MINIOS_FS_COWFS_BLOCK_LIMIT)) {
        return false;
    }
    return g_blocks[blk].refcount > 0;
}

void get_block_locked(i32 blk) {
    if (live_block_locked(blk)) {
        ++g_blocks[blk].refcount;
    }
}

void put_block_locked(i32 blk) {
    if (!live_block_locked(blk)) {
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

// 仅在修改叶子时复制其中的块号，其他叶子继续共享。调用方持有 g_cow_lock。
i32* writable_slot_locked(CowFileNode* file, usize index) {
    auto*& leaf = file->leaves[index / MINIOS_FS_COWFS_LEAF_ENTRIES];
    if (!leaf || leaf->refs > 1) {
        auto* copy = new CowLeaf;
        if (!copy) {
            return nullptr;
        }
        for (usize i = 0; i < MINIOS_FS_COWFS_LEAF_ENTRIES; ++i) {
            copy->blocks[i] = leaf ? leaf->blocks[i] : -1;
            get_block_locked(copy->blocks[i]);
        }
        if (leaf) {
            --leaf->refs;
        }
        leaf = copy;
    }
    return &leaf->blocks[index % MINIOS_FS_COWFS_LEAF_ENTRIES];
}

i32 lookup_block_locked(const CowFileNode* file, usize index) {
    const auto* leaf = file->leaves[index / MINIOS_FS_COWFS_LEAF_ENTRIES];
    return leaf ? leaf->blocks[index % MINIOS_FS_COWFS_LEAF_ENTRIES] : -1;
}

void clear_leaves_locked(CowFileNode* file, usize first = 0) {
    for (auto i = first; i < MINIOS_FS_COWFS_LEAF_ENTRIES; ++i) {
        auto*& leaf = file->leaves[i];
        if (!leaf) {
            continue;
        }
        --leaf->refs;
        if (!leaf->refs) {
            for (const auto block : leaf->blocks) {
                put_block_locked(block);
            }
            delete leaf;
        }
        leaf = nullptr;
    }
}

CowFileNode* clone_file_node_locked(const CowFileNode* src) {
    auto* fn = new CowFileNode(*src);
    if (!fn) {
        return nullptr;
    }
    fn->refcount = 1;
    for (auto* leaf : fn->leaves) {
        if (leaf) {
            ++leaf->refs;
        }
    }
    return fn;
}

void put_file_node_locked(CowFileNode* fn) {
    if (!fn) {
        return;
    }
    --fn->refcount;
    if (!fn->refcount) {
        clear_leaves_locked(fn);
        delete fn;
    }
}

CowRoot* clone_root_locked(const CowRoot* src) {
    auto* r = new CowRoot();
    if (!r) {
        return nullptr;
    }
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
    --r->refcount;
    if (!r->refcount) {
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

// 两种根共用同一套分页、空洞补零和 EOF 规则。只在调用者持有 g_cow_lock 时借用文件节点。
usize read_node_locked(const CowFileNode* fn, u64 offset, void* buf, usize len) {
    if (offset >= fn->size) {
        return 0;
    }

    usize avail = static_cast<usize>(fn->size - offset);
    usize to_read = len < avail ? len : avail;
    usize done = 0;
    auto* dst = static_cast<u8*>(buf);

    while (done < to_read) {
        u64 blk_idx = offset >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize blk_off = static_cast<usize>(offset & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - blk_off;
        if (chunk > to_read - done) {
            chunk = to_read - done;
        }
        if (blk_idx >= MINIOS_FS_COWFS_FILE_BLOCK_LIMIT) {
            break;
        }

        const auto phys = lookup_block_locked(fn, blk_idx);
        if (phys >= 0 && g_blocks[phys].pa != 0) {
            memcpy(dst + done, arch::direct_ptr<const u8>(g_blocks[phys].pa) + blk_off, chunk);
        } else {
            memset(dst + done, 0, chunk);
        }
        offset += chunk;
        done += chunk;
    }
    return done;
}

using FileNodeOwner = lib::ScopedOwner<CowFileNode, put_file_node_locked>;

// 只有显式 unlink 才会把节点交给打开的 inode。回滚后消失的文件仍返回错误。
const CowFileNode* current_file_locked(const Inode& inode) {
    if (inode.fs_priv) {
        return static_cast<const CowFileNode*>(inode.fs_priv);
    }
    const auto* const root = active_root_locked();
    const auto idx = find_file_by_ino_locked(root, inode.ino);
    if (idx < 0) {
        return nullptr;
    }
    return root->files[idx];
}

// 在 g_cow_lock 内发布一次。已删除的节点只能由打开句柄看见，不再写回目录或快照。
// 失败时调用方仍拥有新版节点，旧的根和 inode 保持不变。
bool publish_file_locked(Inode& inode, FileNodeOwner& next) {
    const auto size = next->size;
    if (inode.fs_priv) {
        auto* const previous = static_cast<CowFileNode*>(inode.fs_priv);
        inode.fs_priv = next.release();
        put_file_node_locked(previous);
    } else {
        auto* const active = active_root_locked();
        const auto idx = find_file_by_ino_locked(active, inode.ino);
        if (idx < 0) {
            return false;
        }
        auto* const root = clone_root_locked(active);
        if (!root) {
            return false;
        }
        put_file_node_locked(root->files[idx]);
        root->files[idx] = next.release();
        commit_new_root_locked(root);
    }
    inode.size = size;
    return true;
}

isize cow_file_read(File* file, void* buf, usize len) {
    if (!file) {
        return -1;
    }
    if (!file->inode) {
        return -1;
    }
    if (!buf) {
        return -1;
    }
    sync::IrqLockGuard g(g_cow_lock);
    const auto* const fn = current_file_locked(*file->inode);
    if (!fn) {
        return -1;
    }
    file->inode->size = fn->size;
    const auto bytes = read_node_locked(fn, file->offset, buf, len);
    file->offset += bytes;
    return static_cast<isize>(bytes);
}

isize cow_file_write(File* file, const void* buf, usize len) {
    if (!file) {
        return -1;
    }
    if (!file->inode) {
        return -1;
    }
    if (!buf) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    sync::IrqLockGuard g(g_cow_lock);
    const auto* const previous = current_file_locked(*file->inode);
    if (!previous) {
        return -1;
    }
    FileNodeOwner new_fn(clone_file_node_locked(previous));
    if (!new_fn) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    auto error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
    u64 splits = 0;
    auto position = file->append_requested() ? new_fn->size : file->offset;

    usize done = 0;
    const auto* src = static_cast<const u8*>(buf);

    while (done < len) {
        u64 blk_idx = position >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize blk_off = static_cast<usize>(position & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - blk_off;
        if (chunk > len - done) {
            chunk = len - done;
        }
        if (blk_idx >= MINIOS_FS_COWFS_FILE_BLOCK_LIMIT) {
            error = FileError::MINIOS_FS_ERROR_TOO_LARGE_CODE;
            break;
        }

        auto* slot = writable_slot_locked(new_fn.get(), blk_idx);
        if (!slot) {
            break;
        }
        const auto old_blk = *slot;
        // ALWAYS allocate a brand-new CoW block (never overwrite committed
        // block!)
        const void* init_src =
            (old_blk >= 0 && g_blocks[old_blk].pa != 0) ? arch::direct_ptr<const void>(g_blocks[old_blk].pa) : nullptr;
        i32 fresh_blk = alloc_block_locked(init_src);
        if (fresh_blk < 0) {
            if (g_allocated_blocks == MINIOS_FS_COWFS_BLOCK_LIMIT) {
                error = FileError::MINIOS_FS_ERROR_FULL_CODE;
            }
            break;
        }

        if (old_blk >= 0) {
            ++splits;
            put_block_locked(old_blk);
        }
        *slot = fresh_blk;

        memcpy(arch::direct_ptr<u8>(g_blocks[fresh_blk].pa) + blk_off, src + done, chunk);
        position += chunk;
        done += chunk;
        if (position > new_fn->size) {
            new_fn->size = position;
        }
    }

    if (!done) {
        return static_cast<isize>(error);
    }
    const auto published = publish_file_locked(*file->inode, new_fn);
    if (!published) {
        return -1;
    }
    g_cow_splits += splits;
    file->offset = position;
    return static_cast<isize>(done);
}

const FileOps MINIOS_FS_COWFS_FILE_OPS = {
    .read = cow_file_read,
    .write = cow_file_write,
    .poll = nullptr,
    .sync = nullptr,
    .close = nullptr,
};

bool fill_node_locked(CowFileNode* file, Inode* stage) {
    if (stage->size > MINIOS_FS_COWFS_FILE_BLOCK_LIMIT * mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return false;
    }
    file->size = stage->size;
    for (u64 page = 0; page * mm::MINIOS_MM_PAGE_SIZE_BYTES < file->size; ++page) {
        auto* const slot = writable_slot_locked(file, page);
        if (!slot) {
            return false;
        }
        const auto block = alloc_block_locked();
        if (block < 0) {
            return false;
        }
        *slot = block;
        const auto loaded = stage->iops->read_page(stage, page, arch::direct_ptr<void>(g_blocks[block].pa));
        if (!loaded) {
            return false;
        }
    }
    return true;
}

abi::PublishResult cow_replace(Inode* target, Inode* stage) {
    sync::IrqLockGuard guard(g_cow_lock);
    const auto* const previous = current_file_locked(*target);
    if (!previous) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    FileNodeOwner file(new CowFileNode());
    if (!file) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    file->ino = target->ino;
    memcpy(file->name, previous->name, sizeof(file->name));

    const auto filled = fill_node_locked(file.get(), stage);
    if (!filled) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto published = publish_file_locked(*target, file);
    return published ? MINIOS_ABI_FILE_PUBLISH_COMPLETE : MINIOS_ABI_FILE_NOT_PUBLISHED;
}

bool cow_truncate(Inode* inode, u64 new_size);
const InodeOps MINIOS_FS_COWFS_FILE_INODE_OPS = {
    .truncate = cow_truncate,
    .replace = cow_replace,
    .destroy =
        [](Inode* node) {
            if (node->fs_priv) {
                sync::IrqLockGuard guard(g_cow_lock);
                put_file_node_locked(static_cast<CowFileNode*>(node->fs_priv));
            }
            delete node;
        },
};

Inode* make_vfs_inode(u64 ino, u64 size) {
    auto* node = new Inode();
    if (!node) {
        return nullptr;
    }
    node->ino = ino;
    node->type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    node->size = size;
    node->sb = g_cow_sb;
    node->iops = &MINIOS_FS_COWFS_FILE_INODE_OPS;
    node->fops = &MINIOS_FS_COWFS_FILE_OPS;
    node->init_lists();
    return node;
}

LookupResult cow_lookup(Inode*, const char* name, Inode* cached) {
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* root = active_root_locked();
    i32 idx = find_file_idx_locked(root, name);
    if (idx < 0) {
        return {};
    }
    const auto& file = *root->files[idx];
    if (cached && cached->ino == file.ino) {
        cached->size = file.size;
        return {cached};
    }
    auto* const inode = make_vfs_inode(file.ino, file.size);
    return {inode, !inode, FileError::MINIOS_FS_ERROR_MEMORY_CODE};
}

Inode* cow_create(Inode*, const char* name, Inode* stage, FileError& error, const InodeAttributes&) {
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* old_root = active_root_locked();
    if (find_file_idx_locked(old_root, name) >= 0) {
        error = FileError::MINIOS_FS_ERROR_EXISTS_CODE;
        return nullptr;
    }
    if (old_root->num_files >= MINIOS_FS_COWFS_ROOT_FILE_LIMIT) {
        error = FileError::MINIOS_FS_ERROR_FULL_CODE;
        return nullptr;
    }
    error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;

    lib::ScopedOwner<CowRoot, put_root_locked> new_root(clone_root_locked(old_root));
    if (!new_root) {
        return nullptr;
    }
    auto* fn = new CowFileNode();
    if (!fn) {
        return nullptr;
    }
    strncpy(fn->name, name, sizeof(fn->name) - 1);
    fn->ino = g_next_ino++;
    fn->size = 0;
    fn->refcount = 1;

    new_root->files[new_root->num_files++] = fn;
    if (stage) {
        const auto filled = fill_node_locked(fn, stage);
        if (!filled) {
            return nullptr;
        }
    }
    auto* inode = make_vfs_inode(fn->ino, fn->size);
    if (!inode) {
        return nullptr;
    }
    commit_new_root_locked(new_root.release());
    return inode;
}

// 在候选根上修改。整叶直接解除引用，边界叶和边界数据块按需复制。
bool shrink_node_locked(CowFileNode* file, u64 bytes) {
    constexpr usize MINIOS_FS_COWFS_PAGE_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto page = bytes / MINIOS_FS_COWFS_PAGE_BYTES;
    const auto tail = bytes % MINIOS_FS_COWFS_PAGE_BYTES;
    const auto leaf = page / MINIOS_FS_COWFS_LEAF_ENTRIES;
    const auto within = page % MINIOS_FS_COWFS_LEAF_ENTRIES;
    if (!within && !tail) {
        clear_leaves_locked(file, leaf);
        return true;
    }
    clear_leaves_locked(file, leaf + 1);
    if (!file->leaves[leaf]) {
        return true;
    }
    auto* const slot = writable_slot_locked(file, page);
    if (!slot) {
        return false;
    }
    if (tail && *slot >= 0) {
        const auto fresh = alloc_block_locked(arch::direct_ptr<const void>(g_blocks[*slot].pa));
        if (fresh < 0) {
            return false;
        }
        memset(arch::direct_ptr<u8>(g_blocks[fresh].pa) + tail, 0, MINIOS_FS_COWFS_PAGE_BYTES - tail);
        put_block_locked(*slot);
        *slot = fresh;
    }
    const auto first = within + (tail != 0);
    for (auto i = first; i < MINIOS_FS_COWFS_LEAF_ENTRIES; ++i) {
        auto& block = file->leaves[leaf]->blocks[i];
        put_block_locked(block);
        block = -1;
    }
    return true;
}

bool cow_truncate(Inode* inode, u64 new_size) {
    if (!inode || new_size > MINIOS_FS_COWFS_FILE_BLOCK_LIMIT * mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    const auto* const previous = current_file_locked(*inode);
    if (!previous) {
        return false;
    }
    FileNodeOwner new_fn(clone_file_node_locked(previous));
    if (!new_fn) {
        return false;
    }
    if (new_size < new_fn->size) {
        const auto trimmed = shrink_node_locked(new_fn.get(), new_size);
        if (!trimmed) {
            return false;
        }
    }
    new_fn->size = new_size;
    return publish_file_locked(*inode, new_fn);
}

bool cow_unlink(Inode*, const char* name, Inode* target) {
    sync::IrqLockGuard guard(g_cow_lock);
    const auto* const current = active_root_locked();
    const auto index = find_file_idx_locked(current, name);
    if (index < 0 || target->fs_priv) {
        return false;
    }
    if (current->files[index]->ino != target->ino) {
        return false;
    }
    auto* const next = clone_root_locked(current);
    if (!next) {
        return false;
    }
    // 把克隆根中这一份引用转交给 inode。原有根和快照各自保留引用。
    target->fs_priv = next->files[index];
    target->nlink = 0;
    --next->num_files;
    for (auto i = static_cast<usize>(index); i < next->num_files; ++i) {
        next->files[i] = next->files[i + 1];
    }
    next->files[next->num_files] = nullptr;
    commit_new_root_locked(next);
    return true;
}

isize cow_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* root = active_root_locked();
    if (skip >= root->num_files) {
        return 0;
    }
    const auto available = root->num_files - skip;
    const auto n = available < max_entries ? available : max_entries;
    for (usize i = 0; i < n; ++i) {
        memcpy(out[i].name, root->files[skip + i]->name, sizeof(out[i].name));
        out[i].ino = root->files[skip + i]->ino;
        out[i].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        out[i].size = root->files[skip + i]->size;
    }
    return n;
}

const InodeOps MINIOS_FS_COWFS_DIR_OPS = {
    .lookup = cow_lookup,
    .create = cow_create,
    .unlink = cow_unlink,
    .readdir = cow_readdir,
};

}  // namespace

Superblock* create_cowfs() {
    if (g_cow_sb) {
        return nullptr;
    }
    lib::ScopedOwner<Superblock> sb(new Superblock());
    lib::ScopedOwner<CowRoot> init_root(new CowRoot());
    lib::ScopedOwner<Inode> root_ino(new Inode());
    lib::ScopedOwner<Dentry> root_d(new Dentry());
    if (!sb || !init_root) {
        return nullptr;
    }
    if (!root_ino || !root_d) {
        return nullptr;
    }
    memcpy(sb->fs_type, "cowfs", sizeof("cowfs"));
    constexpr u32 MINIOS_FS_COWFS_SUPER_MAGIC = 0x434f5746;
    sb->magic = MINIOS_FS_COWFS_SUPER_MAGIC;
    init_root->generation = 1;
    init_root->refcount = 1;
    g_sb_slots[0] = init_root.release();
    g_sb_slots[1] = nullptr;
    g_active_slot = 0;
    g_generation = 1;

    root_ino->ino = 4999;
    root_ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    root_ino->sb = sb.get();
    root_ino->iops = &MINIOS_FS_COWFS_DIR_OPS;
    root_ino->init_lists();

    strncpy(root_d->name, "cow", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino.release(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d.release();
    g_cow_sb = sb.release();
    return g_cow_sb;
}

bool create_snapshot(const char* snap_name) {
    if (!snap_name || !*snap_name) {
        return false;
    }
    if (strlen(snap_name) > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* cur = active_root_locked();
    if (!cur) {
        return false;
    }

    for (usize i = 0; i < MINIOS_FS_COWFS_SNAPSHOT_LIMIT; ++i) {
        if (g_snapshots[i].used && strcmp(g_snapshots[i].name, snap_name) == 0) {
            return false;
        }
    }
    for (usize i = 0; i < MINIOS_FS_COWFS_SNAPSHOT_LIMIT; ++i) {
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
    if (strlen(dst_name) > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* old_root = active_root_locked();
    i32 src_idx = find_file_idx_locked(old_root, src_name);
    if (src_idx < 0) {
        return false;
    }
    if (find_file_idx_locked(old_root, dst_name) >= 0) {
        return false;
    }
    if (old_root->num_files >= MINIOS_FS_COWFS_ROOT_FILE_LIMIT) {
        return false;
    }

    lib::ScopedOwner<CowRoot, put_root_locked> new_root(clone_root_locked(old_root));
    if (!new_root) {
        return false;
    }
    // Clone metadata sharing ALL data blocks via refcount (0 bytes copied!)
    CowFileNode* clone_fn = clone_file_node_locked(old_root->files[src_idx]);
    if (!clone_fn) {
        return false;
    }
    strncpy(clone_fn->name, dst_name, sizeof(clone_fn->name) - 1);
    clone_fn->ino = g_next_ino++;
    new_root->files[new_root->num_files++] = clone_fn;

    commit_new_root_locked(new_root.release());
    g_cow_sb->namespace_version.fetch_add(1);
    ++g_reflinks;
    return true;
}

bool rollback_snapshot(const char* snap_name) {
    if (!snap_name) {
        return false;
    }
    sync::IrqLockGuard g(g_cow_lock);
    for (usize i = 0; i < MINIOS_FS_COWFS_SNAPSHOT_LIMIT; ++i) {
        if (g_snapshots[i].used && strcmp(g_snapshots[i].name, snap_name) == 0) {
            CowRoot* restored = clone_root_locked(g_snapshots[i].root);
            if (!restored) {
                return false;
            }
            commit_new_root_locked(restored);
            g_cow_sb->namespace_version.fetch_add(1);
            ++g_rollbacks;
            return true;
        }
    }
    return false;
}

isize read_snapshot_file(const char* snap_name, const char* file_name, void* buf, usize len, u64 offset) {
    if (!snap_name) {
        return -1;
    }
    if (!file_name) {
        return -1;
    }
    if (!buf) {
        return -1;
    }
    sync::IrqLockGuard g(g_cow_lock);
    CowRoot* snap_root = nullptr;
    for (usize i = 0; i < MINIOS_FS_COWFS_SNAPSHOT_LIMIT; ++i) {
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

    return static_cast<isize>(read_node_locked(snap_root->files[idx], offset, buf, len));
}

CowStats stats() {
    sync::IrqLockGuard g(g_cow_lock);
    u64 shared = 0;
    for (usize i = 0; i < MINIOS_FS_COWFS_BLOCK_LIMIT; ++i) {
        if (g_blocks[i].refcount > 1) {
            ++shared;
        }
    }
    u64 snaps = 0;
    for (usize i = 0; i < MINIOS_FS_COWFS_SNAPSHOT_LIMIT; ++i) {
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

}  // namespace fs::cowfs
