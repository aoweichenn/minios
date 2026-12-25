#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/cowfs.hpp>
#include <fs/journal.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/rcu.hpp>

namespace fs {

namespace {

bool valid_path(const char* path) {
    if (!path || *path != '/') {
        return false;
    }
    for (usize i = 0; i < abi::MINIOS_ABI_FILE_PATH_BYTES; ++i) {
        if (path[i] == '\0') {
            return true;
        }
    }
    return false;
}

constexpr usize MINIOS_FS_DCACHE_HASH_BUCKETS = 128;

struct MountPoint {
    char path[abi::MINIOS_ABI_FILE_PATH_BYTES];
    Superblock* sb;
    Dentry* mountpoint_dentry;
};

constexpr usize MINIOS_FS_VFS_MOUNT_LIMIT = 16;

sync::IrqSpinLock g_dcache_lock;
lib::ListHead g_dcache_buckets[MINIOS_FS_DCACHE_HASH_BUCKETS];
Dentry* g_root_dentry = nullptr;

MountPoint g_mounts[MINIOS_FS_VFS_MOUNT_LIMIT];
usize g_num_mounts = 0;

lib::Atomic<u64> g_rcu_hits{0};
lib::Atomic<u64> g_ref_hits{0};
lib::Atomic<u64> g_misses{0};
lib::Atomic<u64> g_neg_hits{0};

FdTable* g_kernel_fdt = nullptr;

usize dcache_hash(const Dentry* parent, const char* name) {
    u64 h = reinterpret_cast<u64>(parent) ^ 0x9E3779B97F4A7C15ULL;
    while (*name) {
        h = (h * 131ULL) ^ static_cast<u8>(*name++);
    }
    return static_cast<usize>(h & (MINIOS_FS_DCACHE_HASH_BUCKETS - 1));
}

// Fast-path lock-free Dcache lookup using RCU + per-dentry SeqLock (analogous
// to Linux RCU-walk!)
Dentry* dcache_lookup_rcu(Dentry* parent, const char* name) {
    usize bucket = dcache_hash(parent, name);
    sync::rcu::ReadGuard rcu_guard;

    for (lib::ListHead* cur = g_dcache_buckets[bucket].next; cur != &g_dcache_buckets[bucket]; cur = cur->next) {
        Dentry* d = lib::container_of(cur, &Dentry::hash_link);
        u64 seq = d->d_seq.read_begin();
        bool match = (d->parent == parent && strcmp(d->name, name) == 0);
        if (d->d_seq.read_retry(seq)) {
            return nullptr;  // Contended: gracefully fall back to REF-walk!
        }
        if (match) {
            g_rcu_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            if (d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == nullptr) {
                g_neg_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            return d;
        }
    }
    return nullptr;
}

Dentry* dcache_lookup_ref(Dentry* parent, const char* name) {
    usize bucket = dcache_hash(parent, name);
    sync::IrqLockGuard g(g_dcache_lock);
    for (lib::ListHead* cur = g_dcache_buckets[bucket].next; cur != &g_dcache_buckets[bucket]; cur = cur->next) {
        Dentry* d = lib::container_of(cur, &Dentry::hash_link);
        if (d->parent == parent && strcmp(d->name, name) == 0) {
            g_ref_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            if (d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == nullptr) {
                g_neg_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            return d;
        }
    }
    return nullptr;
}

void dcache_insert(Dentry* d) {
    usize bucket = dcache_hash(d->parent, d->name);
    sync::IrqLockGuard g(g_dcache_lock);
    d->hash_link.init();
    g_dcache_buckets[bucket].push_front(&d->hash_link);
}

void dcache_drop(Dentry* d) {
    if (!d) {
        return;
    }
    {
        sync::SeqWriteGuard sw(d->d_seq);
        d->inode.store(nullptr, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    }
    sync::IrqLockGuard g(g_dcache_lock);
    if (!d->hash_link.empty()) {
        d->hash_link.unlink();
    }
    if (!d->sibling_link.empty()) {
        d->sibling_link.unlink();
    }
}

// Resolve mountpoint crossing: if `d` has a mounted filesystem, jump to its
// root dentry
Dentry* follow_mount(Dentry* d) {
    while (d != nullptr) {
        Superblock* msb = d->mounted.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!msb || !msb->root) {
            break;
        }
        d = msb->root;
    }
    return d;
}

Dentry* lookup_child(Dentry* parent, const char* name, bool allow_negative) {
    parent = follow_mount(parent);
    if (!parent) {
        return nullptr;
    }

    Inode* dir_ino = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir_ino || dir_ino->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }

    // 1. Try lock-free RCU-walk in Dcache first!
    Dentry* d = dcache_lookup_rcu(parent, name);
    if (!d) {
        // 2. Fallback to locked REF-walk in Dcache
        d = dcache_lookup_ref(parent, name);
    }

    if (d) {
        Inode* ino = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (ino != nullptr || allow_negative) {
            return follow_mount(d);
        }
        return nullptr;  // Cached negative dentry!
    }

    // 3. Dcache miss: ask underlying filesystem's InodeOps::lookup()
    g_misses.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    Inode* child_ino = (dir_ino->iops && dir_ino->iops->lookup) ? dir_ino->iops->lookup(dir_ino, name) : nullptr;

    auto* nd = new Dentry();
    strncpy(nd->name, name, sizeof(nd->name) - 1);
    nd->parent = parent;
    nd->inode.store(child_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    nd->init_lists();
    dcache_insert(nd);

    if (child_ino == nullptr && !allow_negative) {
        return nullptr;
    }
    return follow_mount(nd);
}

// Split "/a/b/c" into parent directory Dentry ("/a/b") and final component name
// ("c")
bool resolve_parent(const char* path, Dentry*& out_parent, char out_name[abi::MINIOS_ABI_FILE_NAME_BYTES]) {
    if (!valid_path(path)) {
        return false;
    }

    Dentry* cur = follow_mount(g_root_dentry);
    const char* p = path;
    while (*p == '/') {
        ++p;
    }
    if (*p == '\0') {
        return false;
    }

    while (true) {
        const char* slash = p;
        while (*slash != '\0' && *slash != '/') {
            ++slash;
        }

        usize len = static_cast<usize>(slash - p);
        if (len == 0 || len > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
            return false;
        }

        char comp[abi::MINIOS_ABI_FILE_NAME_BYTES];
        memcpy(comp, p, len);
        comp[len] = '\0';

        const char* next = slash;
        while (*next == '/') {
            ++next;
        }

        if (*next == '\0') {
            out_parent = follow_mount(cur);
            memcpy(out_name, comp, len + 1);
            return out_parent != nullptr;
        }

        if (strcmp(comp, ".") == 0) {
            // stay
        } else if (strcmp(comp, "..") == 0) {
            if (cur->parent) {
                cur = cur->parent;
            }
        } else {
            cur = lookup_child(cur, comp, /*allow_negative=*/false);
            if (!cur) {
                return false;
            }
        }
        p = next;
    }
}

// ---------------------------------------------------------------------------
// Generic Page-Cache-backed FileOps
// ---------------------------------------------------------------------------

isize pc_file_read(File* file, void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    Inode* ino = file->inode;
    if (file->offset >= ino->size) {
        return 0;
    }

    usize avail = static_cast<usize>(ino->size - file->offset);
    usize to_read = len < avail ? len : avail;
    usize done = 0;
    auto* dst = static_cast<u8*>(buf);

    // Topic A4: O_DIRECT bypasses Page Cache and reads directly from backing
    // store!
    if ((file->flags & MINIOS_FS_OPEN_DIRECT_MASK) != 0 && ino->iops && ino->iops->read_page) {
        paddr_t tmp_pa = mm::buddy::alloc_page(/*zeroed=*/true);
        if (tmp_pa == 0) {
            return -1;
        }
        while (done < to_read) {
            u64 page_idx = file->offset >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
            usize page_off = static_cast<usize>(file->offset & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
            usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
            if (chunk > to_read - done) {
                chunk = to_read - done;
            }
            if (!ino->iops->read_page(ino, page_idx, arch::direct_ptr<void>(tmp_pa))) {
                break;
            }
            memcpy(dst + done, arch::direct_ptr<const u8>(tmp_pa) + page_off, chunk);
            file->offset += chunk;
            done += chunk;
        }
        mm::buddy::free_page(tmp_pa);
        return static_cast<isize>(done);
    }

    while (done < to_read) {
        u64 page_idx = file->offset >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize page_off = static_cast<usize>(file->offset & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
        if (chunk > to_read - done) {
            chunk = to_read - done;
        }

        CachedPage* cp = page_cache::get_page(ino, page_idx, /*create_zero_if_eof=*/true);
        if (!cp) {
            break;
        }
        memcpy(dst + done, arch::direct_ptr<const u8>(cp->data_pa) + page_off, chunk);
        page_cache::release_page(cp);

        // Topic A4: Sequential readahead window (1 -> 2 -> 4 pages prefetch)
        if (page_idx != file->ra_last_page) {
            if (file->ra_last_page != ~0ULL && page_idx == file->ra_last_page + 1) {
                file->ra_window = (file->ra_window < 4) ? (file->ra_window == 0 ? 1 : file->ra_window * 2) : 4;
                page_cache::readahead(ino, page_idx + 1, file->ra_window);
            } else {
                file->ra_window = 0;
            }
            file->ra_last_page = page_idx;
        }

        file->offset += chunk;
        done += chunk;
    }
    return static_cast<isize>(done);
}

isize pc_file_write(File* file, const void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    Inode* ino = file->inode;
    if (file->flags & MINIOS_FS_OPEN_APPEND_MASK) {
        file->offset = ino->size;
    }
    if (file->offset > ino->max_bytes || len > ino->max_bytes - file->offset) {
        return -1;
    }

    usize done = 0;
    const auto* src = static_cast<const u8*>(buf);

    while (done < len) {
        u64 page_idx = file->offset >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize page_off = static_cast<usize>(file->offset & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
        if (chunk > len - done) {
            chunk = len - done;
        }

        CachedPage* cp = page_cache::get_page(ino, page_idx, /*create_zero_if_eof=*/true);
        if (!cp) {
            break;
        }
        memcpy(arch::direct_ptr<u8>(cp->data_pa) + page_off, src + done, chunk);
        page_cache::mark_dirty(cp);
        page_cache::release_page(cp);

        file->offset += chunk;
        done += chunk;
        if (file->offset > ino->size) {
            ino->size = file->offset;
        }
    }
    return static_cast<isize>(done);
}

bool pc_file_sync(File* file) {
    if (!file || !file->inode) {
        return false;
    }
    bool ok = page_cache::sync_inode(file->inode);
    if (file->inode->sb && file->inode->sb->sync_fs) {
        ok = file->inode->sb->sync_fs(file->inode->sb) && ok;
    }
    return ok;
}

u32 pc_file_poll(File*, sched::WaitQueueHead** out_wq) {
    if (out_wq) {
        *out_wq = nullptr;
    }
    return MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK;  // Regular files are always ready for read/write
}

}  // namespace

const FileOps MINIOS_FS_CACHE_FILE_OPS = {
    .read = pc_file_read,
    .write = pc_file_write,
    .poll = pc_file_poll,
    .sync = pc_file_sync,
    .close = nullptr,
};

// ---------------------------------------------------------------------------
// FdTable implementation
// ---------------------------------------------------------------------------

FdTable::~FdTable() {
    this->close_all();
    delete[] this->files_;
}

usize FdTable::limit() {
    sync::IrqLockGuard guard(this->lock_);
    return this->limit_;
}

bool FdTable::set_limit(usize limit) {
    if (limit > MINIOS_FS_FD_HARD_LIMIT) {
        return false;
    }
    sync::IrqLockGuard guard(this->lock_);
    this->limit_ = limit;
    return true;
}

bool FdTable::grow_locked(usize fd) {
    if (fd < this->capacity_) {
        return true;
    }
    if (fd >= MINIOS_FS_FD_HARD_LIMIT) {
        return false;
    }
    constexpr usize MINIOS_FS_FD_INITIAL_SLOTS = 32;
    auto capacity = MINIOS_FS_FD_INITIAL_SLOTS;
    while (capacity <= fd) {
        capacity *= 2;
    }
    auto** const files = new File*[capacity];
    if (!files) {
        return false;
    }
    if (this->capacity_) {
        memcpy(files, this->files_, this->capacity_ * sizeof(*files));
    }
    memset(files + this->capacity_, 0, (capacity - this->capacity_) * sizeof(*files));
    delete[] this->files_;
    this->files_ = files;
    this->capacity_ = capacity;
    return true;
}

i32 FdTable::alloc_fd(File* file) {
    return this->alloc_fd_from(file, 0);
}

i32 FdTable::alloc_fd_from(File* file, i32 min_fd) {
    if (!file || min_fd < 0) {
        return -1;
    }
    sync::IrqLockGuard guard(this->lock_);
    const auto minimum = static_cast<usize>(min_fd);
    const auto start = minimum > this->next_fd_ ? minimum : this->next_fd_;
    for (auto i = start; i < this->limit_; ++i) {
        if (!this->grow_locked(i)) {
            return -1;
        }
        if (!this->files_[i]) {
            this->files_[i] = file;
            if (start == this->next_fd_) {
                this->next_fd_ = i + 1;
            }
            return static_cast<i32>(i);
        }
    }
    return -1;
}

// 进程退出时独占此表，关闭回调在表锁外执行。
void FdTable::close_all() {
    for (usize i = 0; i < this->capacity_; ++i) {
        this->close(static_cast<i32>(i));
    }
}

FdTable* FdTable::clone() {
    auto* copy = new FdTable();
    if (!copy) {
        return nullptr;
    }
    sync::IrqLockGuard guard(this->lock_);
    if (this->capacity_ && !copy->grow_locked(this->capacity_ - 1)) {
        delete copy;
        return nullptr;
    }
    copy->limit_ = this->limit_;
    copy->next_fd_ = this->next_fd_;
    for (usize i = 0; i < this->capacity_; ++i) {
        if (this->files_[i]) {
            file_get(this->files_[i]);
            copy->files_[i] = this->files_[i];
        }
    }
    return copy;
}

File* FdTable::get(i32 fd) {
    sync::IrqLockGuard guard(this->lock_);
    return static_cast<usize>(fd) < this->capacity_ ? this->files_[fd] : nullptr;
}

bool FdTable::close(i32 fd) {
    File* file = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        const auto idx = static_cast<usize>(fd);
        if (idx >= this->capacity_ || !this->files_[idx]) {
            return false;
        }
        file = this->files_[idx];
        this->files_[idx] = nullptr;
        if (idx < this->next_fd_) {
            this->next_fd_ = idx;
        }
    }
    file_put(file);
    return true;
}

i32 FdTable::dup(i32 old_fd) {
    File* file = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        if (static_cast<usize>(old_fd) >= this->capacity_) {
            return -1;
        }
        file = this->files_[old_fd];
        if (!file) {
            return -1;
        }
        file_get(file);
    }
    const auto result = this->alloc_fd(file);
    if (result < 0) {
        file_put(file);
    }
    return result;
}

i32 FdTable::dup2(i32 old_fd, i32 new_fd) {
    File* replaced = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        if (static_cast<usize>(old_fd) >= this->capacity_ || !this->files_[old_fd]) {
            return -1;
        }
        if (old_fd == new_fd) {
            return new_fd;
        }
        const auto dest = static_cast<usize>(new_fd);
        if (dest >= this->limit_ || !this->grow_locked(dest)) {
            return -1;
        }
        file_get(this->files_[old_fd]);
        replaced = this->files_[new_fd];
        this->files_[new_fd] = this->files_[old_fd];
    }
    if (replaced) {
        file_put(replaced);
    }
    return new_fd;
}

Dentry* root_dentry() {
    return g_root_dentry;
}
FdTable& kernel_fd_table() {
    return *g_kernel_fdt;
}

DcacheStats dcache_stats() {
    return DcacheStats{
        .rcu_hits = g_rcu_hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .ref_hits = g_ref_hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .misses = g_misses.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
        .negative_hits = g_neg_hits.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER),
    };
}

usize list_mounts(char* buf, usize cap) {
    usize pos = 0;
    for (usize i = 0; i < g_num_mounts && pos < cap; ++i) {
        pos += lib::ksnprintf(buf + pos, cap - pos, "%s on %s\n", g_mounts[i].sb->fs_type, g_mounts[i].path);
    }
    return pos;
}

bool mount(const char* mountpoint, Superblock* sb) {
    if (!mountpoint || !sb || !sb->root || g_num_mounts >= MINIOS_FS_VFS_MOUNT_LIMIT) {
        return false;
    }

    if (strcmp(mountpoint, "/") == 0) {
        g_root_dentry = sb->root;
        strncpy(g_mounts[g_num_mounts].path, "/", sizeof(g_mounts[0].path) - 1);
        g_mounts[g_num_mounts].sb = sb;
        g_mounts[g_num_mounts].mountpoint_dentry = g_root_dentry;
        ++g_num_mounts;
        return true;
    }

    Dentry* mp = path_lookup(mountpoint, /*allow_negative=*/false);
    if (!mp) {
        return false;
    }
    mp->mounted.store(sb, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    sb->root->parent = mp->parent;

    strncpy(g_mounts[g_num_mounts].path, mountpoint, sizeof(g_mounts[0].path) - 1);
    g_mounts[g_num_mounts].sb = sb;
    g_mounts[g_num_mounts].mountpoint_dentry = mp;
    ++g_num_mounts;
    return true;
}

Dentry* path_lookup(const char* path, bool allow_negative) {
    if (!valid_path(path) || !g_root_dentry) {
        return nullptr;
    }

    Dentry* cur = follow_mount(g_root_dentry);
    const char* p = path;
    while (*p == '/') {
        ++p;
    }
    if (*p == '\0') {
        return cur;
    }

    while (*p != '\0') {
        const char* slash = p;
        while (*slash != '\0' && *slash != '/') {
            ++slash;
        }
        usize len = static_cast<usize>(slash - p);
        if (len > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
            return nullptr;
        }

        char comp[abi::MINIOS_ABI_FILE_NAME_BYTES];
        memcpy(comp, p, len);
        comp[len] = '\0';

        const char* next = slash;
        while (*next == '/') {
            ++next;
        }
        bool is_last = (*next == '\0');

        if (strcmp(comp, ".") == 0) {
            // no-op
        } else if (strcmp(comp, "..") == 0) {
            if (cur->parent) {
                cur = cur->parent;
            }
        } else {
            cur = lookup_child(cur, comp, is_last && allow_negative);
            if (!cur) {
                return nullptr;
            }
        }
        p = next;
    }
    return cur;
}

File* create_anon_file(InodeType type, const FileOps* fops, void* priv) {
    auto* ino = new Inode();
    ino->type = type;
    ino->fops = fops;
    ino->init_lists();

    auto* f = new File();
    f->inode = ino;
    f->fops = fops;
    f->priv = priv;
    f->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return f;
}

void file_get(File* f) {
    if (f) {
        f->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    }
}

void file_put(File* f) {
    if (!f) {
        return;
    }
    if (f->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) == 1) {
        if (f->fops && f->fops->close) {
            f->fops->close(f);
        }
        // Anonymous files own their lightweight inode
        if (f->dentry == nullptr && f->inode != nullptr) {
            delete f->inode;
        }
        delete f;
    }
}

File* open(const char* path, u32 flags) {
    Dentry* d = path_lookup(path, /*allow_negative=*/false);
    if (!d) {
        if ((flags & MINIOS_FS_OPEN_CREATE_MASK) == 0) {
            return nullptr;
        }
        Dentry* parent = nullptr;
        char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
        if (!resolve_parent(path, parent, name)) {
            return nullptr;
        }

        Inode* dir = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!dir || !dir->iops || !dir->iops->create) {
            return nullptr;
        }

        Inode* created = dir->iops->create(dir, name);
        if (!created) {
            return nullptr;
        }

        // Refresh or insert Dentry in Dcache
        Dentry* existing = dcache_lookup_ref(parent, name);
        if (existing) {
            sync::SeqWriteGuard sw(existing->d_seq);
            existing->inode.store(created, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
            d = existing;
        } else {
            d = new Dentry();
            strncpy(d->name, name, sizeof(d->name) - 1);
            d->parent = parent;
            d->inode.store(created, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
            d->init_lists();
            dcache_insert(d);
        }
    }

    Inode* ino = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!ino) {
        return nullptr;
    }

    if ((flags & MINIOS_FS_OPEN_TRUNCATE_MASK) && ino->iops && ino->iops->truncate) {
        ino->iops->truncate(ino, 0);
    }

    auto* f = new File();
    f->dentry = d;
    f->inode = ino;
    f->offset = (flags & MINIOS_FS_OPEN_APPEND_MASK) ? ino->size : 0;
    f->flags = flags;
    f->fops = ino->fops ? ino->fops : &MINIOS_FS_CACHE_FILE_OPS;
    f->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return f;
}

isize read(File* file, void* buf, usize len) {
    if (!file || !file->fops || !file->fops->read) {
        return -1;
    }
    u64 t0 = arch::read_time();
    isize r = file->fops->read(file, buf, len);
    bpf::trace_event(bpf::TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID, arch::read_time() - t0);
    return r;
}

isize write(File* file, const void* buf, usize len) {
    if (!file || !file->fops || !file->fops->write) {
        return -1;
    }
    return file->fops->write(file, buf, len);
}

bool fsync(File* file) {
    if (!file || !file->fops || !file->fops->sync) {
        return true;
    }
    return file->fops->sync(file);
}

void close(File* file) {
    file_put(file);
}

bool mkdir(const char* path) {
    Dentry* parent = nullptr;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    if (!resolve_parent(path, parent, name)) {
        return false;
    }

    Inode* dir = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir || !dir->iops || !dir->iops->mkdir) {
        return false;
    }

    Inode* created = dir->iops->mkdir(dir, name);
    if (!created) {
        return false;
    }

    Dentry* existing = dcache_lookup_ref(parent, name);
    if (existing) {
        sync::SeqWriteGuard sw(existing->d_seq);
        existing->inode.store(created, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    } else {
        auto* d = new Dentry();
        strncpy(d->name, name, sizeof(d->name) - 1);
        d->parent = parent;
        d->inode.store(created, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        d->init_lists();
        dcache_insert(d);
    }
    return true;
}

bool unlink(const char* path) {
    Dentry* parent = nullptr;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    if (!resolve_parent(path, parent, name)) {
        return false;
    }

    Inode* dir = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir || !dir->iops || !dir->iops->unlink) {
        return false;
    }

    if (!dir->iops->unlink(dir, name)) {
        return false;
    }

    Dentry* existing = dcache_lookup_ref(parent, name);
    if (existing) {
        dcache_drop(existing);
    }
    return true;
}

bool link(const char* old_path, const char* new_path) {
    Dentry* old_d = path_lookup(old_path, /*allow_negative=*/false);
    if (!old_d) {
        return false;
    }
    Inode* target = old_d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!target || target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }

    Dentry* parent = nullptr;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    if (!resolve_parent(new_path, parent, name)) {
        return false;
    }

    Inode* dir = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir || !dir->iops || !dir->iops->link) {
        return false;
    }
    if (!dir->iops->link(dir, name, target)) {
        return false;
    }

    Dentry* existing = dcache_lookup_ref(parent, name);
    if (existing) {
        sync::SeqWriteGuard sw(existing->d_seq);
        existing->inode.store(target, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    } else {
        auto* d = new Dentry();
        strncpy(d->name, name, sizeof(d->name) - 1);
        d->parent = parent;
        d->inode.store(target, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
        d->init_lists();
        dcache_insert(d);
    }
    return true;
}

usize readdir(const char* path, DirEntryInfo* out, usize max_entries) {
    Dentry* d = path_lookup(path, /*allow_negative=*/false);
    if (!d) {
        return 0;
    }
    Inode* dir = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE || !dir->iops || !dir->iops->readdir) {
        return 0;
    }
    return dir->iops->readdir(dir, out, max_entries);
}

// ---------------------------------------------------------------------------
// VFS Subsystem Initialization & Phase 6 Verification Suite
// ---------------------------------------------------------------------------

void init() {
    g_kernel_fdt = new FdTable();
    KASSERT(g_kernel_fdt, "kernel fd table");
    for (usize i = 0; i < MINIOS_FS_DCACHE_HASH_BUCKETS; ++i) {
        g_dcache_buckets[i].init();
    }
    g_num_mounts = 0;
    page_cache::init();

    lib::kprintf("\n------------------------------------------------------------\n");
    lib::kprintf(
        "[vfs] Initializing 4-Layer VFS + Page Cache + Filesystems (Phase "
        "6)\n");
    lib::kprintf("------------------------------------------------------------\n");

    // 1. Mount root tmpfs at "/"
    Superblock* root_sb = create_tmpfs();
    KASSERT(mount("/", root_sb), "Failed to mount root tmpfs");

    // 2. Create standard mountpoints and mount procfs at "/proc"
    KASSERT(mkdir("/proc"), "mkdir /proc failed");
    KASSERT(mkdir("/tmp"), "mkdir /tmp failed");
    KASSERT(mkdir("/mnt"), "mkdir /mnt failed");
    KASSERT(mkdir("/lower"), "mkdir /lower failed");
    KASSERT(mkdir("/upper"), "mkdir /upper failed");
    KASSERT(mkdir("/overlay"), "mkdir /overlay failed");
    KASSERT(mkdir("/cow"), "mkdir /cow failed");

    Superblock* proc_sb = create_procfs();
    KASSERT(mount("/proc", proc_sb), "Failed to mount /proc");

    // 3. Bring up thin VirtIO-Blk & mount persistent ext2-like minifs + WAL at
    // "/mnt"
    drivers::virtio_blk::init();
    Superblock* mnt_sb = create_minifs(/*format_if_needed=*/true);
    KASSERT(mnt_sb != nullptr && mount("/mnt", mnt_sb), "Failed to mount /mnt (minifs)");

    // 4. Mount OverlayFS at "/overlay" over "/lower" (RO) + "/upper" (RW)
    Superblock* ovl_sb = create_overlayfs("/lower", "/upper");
    KASSERT(ovl_sb != nullptr && mount("/overlay", ovl_sb), "Failed to mount /overlay");

    // 5. Mount CoW Filesystem (Btrfs/ZFS-style snapshots & reflink) at "/cow"
    Superblock* cow_sb = cowfs::create_cowfs();
    KASSERT(cow_sb != nullptr && mount("/cow", cow_sb), "Failed to mount /cow");

    lib::kprintf(
        "[vfs] Mounted: / (tmpfs), /proc (procfs), /mnt (minifs+WAL), "
        "/overlay (overlayfs), /cow (cowfs)\n");
}

static void test_vfs_limits() {
    constexpr i32 MINIOS_FS_TEST_EXPECTED_FDS = 1024;
    constexpr usize MINIOS_FS_TEST_NAME_LENGTH = 255;
    constexpr usize MINIOS_FS_TEST_PATH_BYTES = 4096;
    auto* path = new char[MINIOS_FS_TEST_PATH_BYTES + 1]();
    KASSERT(path, "路径测试分配失败");
    constexpr char MINIOS_FS_TEST_PATH_PREFIX[] = "/tmp/";
    constexpr usize MINIOS_FS_TEST_NAME_START = MINIOS_FS_TEST_PATH_BYTES - MINIOS_FS_TEST_NAME_LENGTH - 1;
    // 用重复的分隔符填满剩余空间，独立测试单个名字和完整路径的界限。
    memset(path, '/', MINIOS_FS_TEST_NAME_START);
    memcpy(path, MINIOS_FS_TEST_PATH_PREFIX, sizeof(MINIOS_FS_TEST_PATH_PREFIX) - 1);
    memset(path + MINIOS_FS_TEST_NAME_START, 'x', MINIOS_FS_TEST_NAME_LENGTH);
    auto* file = open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK);
    KASSERT(file && path_lookup(path), "无法创建 255 字节文件名或 4095 字节路径");
    path[MINIOS_FS_TEST_PATH_BYTES - 1] = '/';
    KASSERT(!path_lookup(path), "不应截断超长路径");
    path[MINIOS_FS_TEST_PATH_BYTES - 1] = '\0';
    KASSERT(unlink(path), "无法删除长名称文件");
    memset(path + sizeof(MINIOS_FS_TEST_PATH_PREFIX) - 1, 'x', MINIOS_FS_TEST_NAME_LENGTH + 1);
    path[sizeof(MINIOS_FS_TEST_PATH_PREFIX) + MINIOS_FS_TEST_NAME_LENGTH] = '\0';
    KASSERT(!open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK), "超长文件名应被拒绝");
    delete[] path;

    auto* table = new FdTable();
    KASSERT(table && table->alloc_fd(file) == 0, "首个描述符应为 0");
    for (i32 i = 1; i < MINIOS_FS_TEST_EXPECTED_FDS; ++i) {
        KASSERT(table->dup(0) == i, "描述符提前耗尽");
    }
    KASSERT(table->dup(0) < 0 && table->dup2(0, MINIOS_FS_TEST_EXPECTED_FDS) < 0, "描述符越界");
    KASSERT(table->set_limit(2048) && table->dup(0) == 1024 && table->dup2(0, 2047) == 2047, "fd grow");
    KASSERT(!table->set_limit(FdTable::MINIOS_FS_FD_HARD_LIMIT + 1) && table->limit() == 2048 &&
                table->dup2(0, 2048) < 0,
            "fd rollback");
    KASSERT(table->set_limit(1024) && table->get(2047) == file && table->dup(0) < 0, "fd lower");
    auto* const child = table->clone();
    KASSERT(child && child->limit() == 1024 && child->get(2047) == file, "fd clone");
    delete child;
    KASSERT(table->close(1024) && table->close(2047), "fd close high");
    lib::kprintf("[limits] fd grow 2048 + rollback: PASS\n");
    constexpr i32 MINIOS_FS_TEST_FD_HOLE = 63;
    KASSERT(table->close(MINIOS_FS_TEST_FD_HOLE) && table->dup(0) == MINIOS_FS_TEST_FD_HOLE, "低号描述符未复用");
    for (i32 i = 0; i < MINIOS_FS_TEST_EXPECTED_FDS; ++i) {
        KASSERT(table->close(i), "描述符泄漏");
    }
    delete table;
    lib::kprintf("[limits] fd 1024 name 255 path 4096: PASS\n");
}

static void test_tmpfs_limits() {
    // 跨过原来的 64 页写回批次和两级索引的叶子边界，再从后备存储读回。
    constexpr usize MINIOS_FS_TEST_PAGE_COUNT = 65;
    constexpr u64 MINIOS_FS_TEST_FILE_OFFSET = (1ULL << 30) - 1;
    constexpr u8 MINIOS_FS_TEST_TAG_BYTE = 0xA5;
    constexpr auto MINIOS_FS_TEST_FILE_PATH = "/tmp/capacity";
    auto* file = open(MINIOS_FS_TEST_FILE_PATH,
                      MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK | MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(file, "无法创建稀疏文件");
    for (usize i = 0; i < MINIOS_FS_TEST_PAGE_COUNT; ++i) {
        file->offset = i * mm::MINIOS_MM_PAGE_SIZE_BYTES;
        KASSERT(write(file, &MINIOS_FS_TEST_TAG_BYTE, 1) == 1, "写入临时文件失败");
    }
    file->offset = MINIOS_FS_TEST_FILE_OFFSET;
    KASSERT(write(file, &MINIOS_FS_TEST_TAG_BYTE, 1) == 1, "无法写入最后一页");
    KASSERT(write(file, &MINIOS_FS_TEST_TAG_BYTE, 1) < 0, "未拒绝超长文件");
    KASSERT(fsync(file), "脏页未完全同步");
    page_cache::invalidate_inode(file->inode);
    u8 got = 0;
    file->offset = MINIOS_FS_TEST_FILE_OFFSET;
    KASSERT(read(file, &got, 1) == 1 && got == MINIOS_FS_TEST_TAG_BYTE, "末页写回失败");
    file->offset = (MINIOS_FS_TEST_PAGE_COUNT - 1) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(read(file, &got, 1) == 1 && got == MINIOS_FS_TEST_TAG_BYTE, "第 65 页写回失败");
    file->offset = MINIOS_FS_TEST_PAGE_COUNT * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(read(file, &got, 1) == 1 && got == 0, "文件空洞未填零");
    file->inode->iops->truncate(file->inode, 0);
    close(file);
    KASSERT(unlink(MINIOS_FS_TEST_FILE_PATH), "删除临时文件失败");
    lib::kprintf("[limits] tmpfs sparse 1 GiB + sync: PASS\n");
}

static void test_dirty_retry() {
    page_cache::shrink_lru(0);
    Inode node{};
    node.init_lists();
    InodeOps ops{};
    node.iops = &ops;
    ops.write_page = [](Inode* inode, u64, const void* ptr) {
        return inode->size != 0 && *static_cast<const u8*>(ptr) == 0x5a;
    };
    auto* page = page_cache::get_page(&node, 0, true);
    KASSERT(page, "dirty retry allocation");
    *arch::direct_ptr<u8>(page->data_pa) = 0x5a;
    page_cache::mark_dirty(page);
    page_cache::release_page(page);
    const auto dirty = page_cache::stats().dirty_pages;
    page_cache::shrink_lru(0);
    KASSERT(!node.cached_pages.empty() && page_cache::stats().dirty_pages == dirty,
            "dirty data lost after failed eviction");
    node.size = 1;
    KASSERT(page_cache::shrink_lru(0) > 0 && node.cached_pages.empty(), "dirty retry failed");
    lib::kprintf("[storage] dirty retry: PASS\n");
}

void run_phase6_selftests() {
    test_dirty_retry();
    test_tmpfs_limits();
    test_vfs_limits();
    // --- Test 1: tmpfs + hard links + negative dentry ---
    File* f =
        open("/tmp/hello.txt", MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(f != nullptr, "open /tmp/hello.txt failed");
    const char* msg = "Hello VFS + PageCache!";
    KASSERT(write(f, msg, strlen(msg)) == static_cast<isize>(strlen(msg)), "write failed");
    close(f);

    // Create hard link /tmp/alias.txt -> same inode!
    KASSERT(link("/tmp/hello.txt", "/tmp/alias.txt"), "hard link failed");
    KASSERT(unlink("/tmp/hello.txt"), "unlink original failed");

    // Verify negative dentry caches missing "/tmp/hello.txt" while hard link
    // still holds data!
    KASSERT(path_lookup("/tmp/hello.txt") == nullptr, "unlinked path should not exist");
    KASSERT(path_lookup("/tmp/hello.txt") == nullptr, "second lookup hits negative dentry");

    File* f2 = open("/tmp/alias.txt", MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(f2 != nullptr, "hard link alias should still open");
    char buf[128]{};
    isize n = read(f2, buf, sizeof(buf) - 1);
    close(f2);
    KASSERT(n == static_cast<isize>(strlen(msg)) && strcmp(buf, msg) == 0, "hard link data mismatch");
    lib::kprintf("[phase6] tmpfs + hard links + negative dentry: PASS\n");

    // --- Test 2: Dynamic /proc/meminfo & /proc/mounts ---
    File* pm = open("/proc/meminfo", MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(pm != nullptr, "open /proc/meminfo failed");
    char pbuf[512]{};
    isize pn = read(pm, pbuf, sizeof(pbuf) - 1);
    close(pm);
    KASSERT(pn > 20, "/proc/meminfo empty");
    lib::kprintf("[phase6] /proc/meminfo dynamic read (%ld bytes): PASS\n", pn);

    // --- Test 3: Dcache RCU-walk multi-lookup verification ---
    for (i32 i = 0; i < 100; ++i) {
        Dentry* d = path_lookup("/tmp/alias.txt");
        KASSERT(d != nullptr, "RCU-walk lookup failed");
    }
    DcacheStats ds = dcache_stats();
    KASSERT(ds.rcu_hits >= 100, "Expected >= 100 lock-free RCU-walk Dcache hits");
    lib::kprintf(
        "[phase6] Dcache RCU-walk (SeqLock+RCU): PASS (rcu_hits=%lu, "
        "neg_hits=%lu)\n",
        ds.rcu_hits, ds.negative_hits);

    // --- Test 4: minifs (ext2-like) on VirtIO-Blk + Page Cache + across-reboot
    // persistence ---
    File* persist_check = open("/mnt/boot_marker.txt", MINIOS_FS_OPEN_RDONLY_MODE);
    if (persist_check != nullptr) {
        char mbuf[64]{};
        isize mn = read(persist_check, mbuf, sizeof(mbuf) - 1);
        close(persist_check);
        lib::kprintf(
            "[phase6] minifs persistence across reboot: PASS (read '%s', "
            "%ld B)\n",
            mbuf, mn);
    } else {
        File* mf = open("/mnt/boot_marker.txt",
                        MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(mf != nullptr, "create /mnt/boot_marker.txt failed");
        const char* marker = "minifs-persisted-ok";
        KASSERT(write(mf, marker, strlen(marker)) == static_cast<isize>(strlen(marker)),
                "write /mnt/boot_marker.txt failed");
        KASSERT(fsync(mf), "fsync /mnt/boot_marker.txt failed");
        close(mf);

        // Verify read-back through Page Cache & after LRU eviction (forces real
        // VirtIO-Blk read!)
        page_cache::shrink_lru(0);
        File* mf2 = open("/mnt/boot_marker.txt", MINIOS_FS_OPEN_RDONLY_MODE);
        KASSERT(mf2 != nullptr, "reopen /mnt/boot_marker.txt failed");
        char mbuf[64]{};
        isize mn = read(mf2, mbuf, sizeof(mbuf) - 1);
        close(mf2);
        KASSERT(mn == static_cast<isize>(strlen(marker)) && strcmp(mbuf, marker) == 0,
                "minifs read-back after LRU eviction mismatch");
        lib::kprintf("[phase6] minifs + Page Cache + LRU eviction + VirtIO-Blk: PASS\n");
    }

    // --- Test 4b: minifs v3 ext4 Extent Coalescing + Depth-0->1 Tree Split +
    // Lazy BG ---
    {
        auto* page_buf = arch::direct_ptr<u8>(mm::buddy::alloc_page());
        KASSERT(page_buf != nullptr, "ext4 test buf OOM");

        // 1. Sequential 6-page write -> coalesces into 1 contiguous extent!
        File* sf = open("/mnt/ext_seq.bin",
                        MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(sf != nullptr, "create /mnt/ext_seq.bin failed");
        for (u32 p = 0; p < 6; ++p) {
            memset(page_buf, static_cast<i32>(0x20 + p), mm::MINIOS_MM_PAGE_SIZE_BYTES);
            KASSERT(write(sf, page_buf, mm::MINIOS_MM_PAGE_SIZE_BYTES) ==
                        static_cast<isize>(mm::MINIOS_MM_PAGE_SIZE_BYTES),
                    "ext_seq write failed");
        }
        KASSERT(fsync(sf), "ext_seq fsync failed");
        close(sf);

        // 2. Non-contiguous sparse writes (logical pages 0, 2, 4, 6, 8, 10) ->
        // forces 6 extents
        //    which overflows 4 inline extents and promotes Extent Tree from
        //    depth 0
        //    -> depth 1!
        File* ff = open("/mnt/ext_frag.bin",
                        MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(ff != nullptr, "create /mnt/ext_frag.bin failed");
        for (u32 k = 0; k < 6; ++k) {
            ff->offset = static_cast<u64>(k * 2) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
            memset(page_buf, static_cast<i32>(0x60 + k), mm::MINIOS_MM_PAGE_SIZE_BYTES);
            KASSERT(write(ff, page_buf, mm::MINIOS_MM_PAGE_SIZE_BYTES) ==
                        static_cast<isize>(mm::MINIOS_MM_PAGE_SIZE_BYTES),
                    "ext_frag write failed");
        }
        KASSERT(fsync(ff), "ext_frag fsync failed");
        close(ff);

        // Force disk read-back through depth-1 Extent Tree after full LRU
        // eviction
        page_cache::shrink_lru(0);
        File* ff_rd = open("/mnt/ext_frag.bin", MINIOS_FS_OPEN_RDONLY_MODE);
        KASSERT(ff_rd != nullptr, "reopen /mnt/ext_frag.bin failed");
        for (u32 k = 0; k < 6; ++k) {
            ff_rd->offset = static_cast<u64>(k * 2) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
            memset(page_buf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
            KASSERT(read(ff_rd, page_buf, mm::MINIOS_MM_PAGE_SIZE_BYTES) ==
                        static_cast<isize>(mm::MINIOS_MM_PAGE_SIZE_BYTES),
                    "ext_frag read failed");
            KASSERT(page_buf[0] == static_cast<u8>(0x60 + k) &&
                        page_buf[mm::MINIOS_MM_PAGE_SIZE_BYTES - 1] == static_cast<u8>(0x60 + k),
                    "ext_frag depth-1 extent readback mismatch");
        }
        close(ff_rd);

        // 3. Test Orlov subdirectory creation (touches Group 1 lazy UNINIT on
        // multi-group disks!)
        KASSERT(mkdir("/mnt/ext4_sub"), "mkdir /mnt/ext4_sub failed");
        File* subf = open("/mnt/ext4_sub/hello.txt",
                          MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(subf != nullptr, "create /mnt/ext4_sub/hello.txt failed");
        KASSERT(write(subf, "ok", 2) == 2 && fsync(subf), "write /mnt/ext4_sub/hello.txt failed");
        close(subf);

        MiniFsStats st{};
        KASSERT(get_minifs_stats(st), "get_minifs_stats failed");
        KASSERT(st.ext_coalesces >= 4 && st.ext_tree_splits >= 1,
                "Expected extent coalescing & depth-0->1 tree split!");

        // Clean up test files to verify extent & inode freeing too
        KASSERT(unlink("/mnt/ext4_sub/hello.txt"), "unlink /mnt/ext4_sub/hello.txt failed");
        KASSERT(unlink("/mnt/ext4_sub"), "unlink /mnt/ext4_sub failed");
        KASSERT(unlink("/mnt/ext_seq.bin"), "unlink /mnt/ext_seq.bin failed");
        KASSERT(unlink("/mnt/ext_frag.bin"), "unlink /mnt/ext_frag.bin failed");
        mm::buddy::free_page(arch::physical_address(page_buf));

        lib::kprintf(
            "[phase6] minifs v3 ext4 (groups=%u, inodes=%lu, coalesces=%lu, "
            "tree_splits=%lu): PASS\n",
            st.num_groups, st.total_inodes, st.ext_coalesces, st.ext_tree_splits);
    }

    // --- Test 5: WAL Journaling Crash-Injection & Replay Recovery ---
    {
        // Use the dedicated last block on disk (reserved from minifs data
        // allocator) Allocate 4 KiB buffers from Buddy (never put 4 KiB arrays
        // on kernel stack!)
        const u64 MINIOS_FS_TEST_JOURNAL_BLOCK = drivers::virtio_blk::total_blocks() - 1ULL;
        auto* old_blk = arch::direct_ptr<u8>(mm::buddy::alloc_page());
        auto* new_blk = arch::direct_ptr<u8>(mm::buddy::alloc_page());
        auto* verify_blk = arch::direct_ptr<u8>(mm::buddy::alloc_page());
        memset(old_blk, 0x11, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        memset(new_blk, 0x99, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(drivers::virtio_blk::write_block(MINIOS_FS_TEST_JOURNAL_BLOCK, old_blk), "seed block failed");

        // 未能暂存最后一块时，禁止把前面的块作为完整事务提交。
        KASSERT(journal::begin_tx(), "WAL overflow begin");
        for (usize index = 0; index < journal::MINIOS_FS_JOURNAL_BLOCK_LIMIT; ++index) {
            KASSERT(journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK - index, new_blk), "WAL fill");
        }
        KASSERT(!journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK - journal::MINIOS_FS_JOURNAL_BLOCK_LIMIT, new_blk),
                "WAL capacity");
        KASSERT(!journal::commit_tx(), "partial WAL committed");
        KASSERT(drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk) && verify_blk[0] == 0x11,
                "WAL overflow changed home block");

        // Inject power loss RIGHT AFTER TxHeader + Data + TxCommit (3 writes),
        // BEFORE Checkpoint!
        drivers::virtio_blk::set_crash_after_writes(4);
        KASSERT(journal::begin_tx(), "journal begin_tx failed");
        KASSERT(journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK, new_blk), "journal log_write failed");
        bool committed_and_checkpointed = journal::commit_tx();
        KASSERT(!committed_and_checkpointed, "Expected injected crash during checkpoint");

        // Simulate reboot: clear crash fault, verify home block still has OLD
        // data, then replay WAL!
        drivers::virtio_blk::clear_crash_injection();
        KASSERT(drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk), "read pre-replay failed");
        KASSERT(verify_blk[0] == 0x11, "Pre-replay home block should still contain old data");

        const auto before_replay = journal::stats().tx_replayed;
        for (u32 fail_at = 1; fail_at <= 3; ++fail_at) {
            drivers::virtio_blk::set_crash_after_writes(fail_at);
            const auto result = journal::replay();
            KASSERT(!journal::begin_tx(), "pending WAL overwritten");
            drivers::virtio_blk::clear_crash_injection();
            KASSERT(result < 0 && journal::stats().tx_replayed == before_replay, "WAL replay falsely reported success");
        }
        const auto replayed = journal::replay();
        KASSERT(replayed == 1, "WAL replay should recover exactly 1 committed transaction");
        KASSERT(drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk), "read post-replay failed");
        KASSERT(journal::replay() == 0 && journal::stats().tx_replayed == before_replay + 1, "WAL retried twice");
        lib::kprintf("[storage] WAL I/O failure + retry: PASS\n");
        KASSERT(verify_blk[0] == 0x99 && verify_blk[4095] == 0x99, "WAL replay did not restore committed block!");
        mm::buddy::free_page(arch::physical_address(old_blk));
        mm::buddy::free_page(arch::physical_address(new_blk));
        mm::buddy::free_page(arch::physical_address(verify_blk));
        lib::kprintf(
            "[phase6] WAL Journal crash-injection & replay recovery: PASS "
            "(replayed=%u)\n",
            replayed);
    }

    // --- Test 6: Mini OverlayFS (Lowerdir RO + Upperdir RW + Copy-Up +
    // Whiteout)
    // ---
    {
        File* lf = open("/lower/base.txt",
                        MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(lf != nullptr, "create /lower/base.txt failed");
        write(lf, "lower-v1", 8);
        close(lf);

        // Read through /overlay -> falls through to /lower!
        File* of1 = open("/overlay/base.txt", MINIOS_FS_OPEN_RDONLY_MODE);
        KASSERT(of1 != nullptr, "overlay read fallthrough failed");
        char obuf[32]{};
        read(of1, obuf, sizeof(obuf) - 1);
        close(of1);
        KASSERT(strcmp(obuf, "lower-v1") == 0, "overlay fallthrough content mismatch");

        // Write through /overlay -> triggers Copy-Up into /upper while /lower
        // stays untouched!
        File* of2 = open("/overlay/base.txt", MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(of2 != nullptr, "overlay open for copy-up write failed");
        write(of2, "upper-v2", 8);
        close(of2);

        memset(obuf, 0, sizeof(obuf));
        File* lf_check = open("/lower/base.txt", MINIOS_FS_OPEN_RDONLY_MODE);
        read(lf_check, obuf, sizeof(obuf) - 1);
        close(lf_check);
        KASSERT(strcmp(obuf, "lower-v1") == 0, "OverlayFS copy-up mutated lowerdir!");

        memset(obuf, 0, sizeof(obuf));
        File* of_check = open("/overlay/base.txt", MINIOS_FS_OPEN_RDONLY_MODE);
        read(of_check, obuf, sizeof(obuf) - 1);
        close(of_check);
        KASSERT(strcmp(obuf, "upper-v2") == 0, "OverlayFS upper write not visible!");

        // Unlink in /overlay -> creates whiteout in /upper, hides file in
        // /overlay, preserves /lower!
        KASSERT(unlink("/overlay/base.txt"), "overlay unlink whiteout failed");
        KASSERT(open("/overlay/base.txt", MINIOS_FS_OPEN_RDONLY_MODE) == nullptr, "whiteout failed to hide file");
        File* lf_still = open("/lower/base.txt", MINIOS_FS_OPEN_RDONLY_MODE);
        KASSERT(lf_still != nullptr, "whiteout deleted lowerdir file!");
        close(lf_still);
        lib::kprintf(
            "[phase6] OverlayFS Copy-Up & Whiteout (Docker layer model): "
            "PASS\n");
    }

    // --- Topic A3: Copy-on-Write Filesystem (B-Tree + O(1) Snapshots +
    // Reflink + Rollback) ---
    cowfs::run_selftests();

    // --- Topic A4: O_DIRECT Page-Cache Bypass + Sequential Readahead Window
    // ---
    {
        const char* rapath = "/mnt/ra_direct_test.bin";
        File* wf = open(rapath, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(wf != nullptr, "A4: create ra_direct_test.bin failed");
        auto* wpage = new u8[mm::MINIOS_MM_PAGE_SIZE_BYTES];
        for (usize p = 0; p < 4; ++p) {
            memset(wpage, static_cast<i32>(0x41 + p), mm::MINIOS_MM_PAGE_SIZE_BYTES);
            KASSERT(write(wf, wpage, mm::MINIOS_MM_PAGE_SIZE_BYTES) ==
                        static_cast<isize>(mm::MINIOS_MM_PAGE_SIZE_BYTES),
                    "A4: write page failed");
        }
        KASSERT(fsync(wf), "A4: fsync failed");
        Inode* ino = wf->inode;
        close(wf);

        // Evict file pages from Page Cache so we test real cold O_DIRECT &
        // sequential readahead!
        page_cache::invalidate_inode(ino);

        // 1. O_DIRECT read must bypass Page Cache completely (0 cache
        // hits/misses added!)
        PageCacheStats pc_before = page_cache::stats();
        File* df = open(rapath, MINIOS_FS_OPEN_RDONLY_MODE | MINIOS_FS_OPEN_DIRECT_MASK);
        KASSERT(df != nullptr, "A4: O_DIRECT open failed");
        memset(wpage, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(read(df, wpage, mm::MINIOS_MM_PAGE_SIZE_BYTES) == static_cast<isize>(mm::MINIOS_MM_PAGE_SIZE_BYTES),
                "A4: O_DIRECT read failed");
        KASSERT(wpage[0] == 0x41 && wpage[4095] == 0x41, "A4: O_DIRECT read data mismatch!");
        close(df);
        PageCacheStats pc_after_direct = page_cache::stats();
        KASSERT(pc_after_direct.misses == pc_before.misses && pc_after_direct.cached_pages == pc_before.cached_pages,
                "A4: O_DIRECT must NOT pollute Page Cache!");

        // 2. Normal sequential read triggers adaptive readahead window!
        File* rf = open(rapath, MINIOS_FS_OPEN_RDONLY_MODE);
        KASSERT(rf != nullptr, "A4: sequential read open failed");
        for (usize p = 0; p < 4; ++p) {
            KASSERT(read(rf, wpage, mm::MINIOS_MM_PAGE_SIZE_BYTES) == static_cast<isize>(mm::MINIOS_MM_PAGE_SIZE_BYTES),
                    "A4: sequential read failed");
            KASSERT(wpage[0] == static_cast<u8>(0x41 + p), "A4: sequential read data mismatch!");
        }
        close(rf);
        PageCacheStats pc_after_ra = page_cache::stats();
        KASSERT(pc_after_ra.readahead_pages > pc_after_direct.readahead_pages,
                "A4: sequential readahead did not prefetch pages!");

        delete[] wpage;
        unlink(rapath);
        lib::kprintf(
            "[topic-a] A4 O_DIRECT (0 cache pollution) + Sequential "
            "Readahead (prefetched=%lu pages): PASS\n",
            pc_after_ra.readahead_pages - pc_after_direct.readahead_pages);
    }
}

}  // namespace fs
