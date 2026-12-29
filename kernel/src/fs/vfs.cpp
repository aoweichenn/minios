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
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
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

constexpr const char* MINIOS_FS_BOOT_MOUNT_PATHS[] = {"/proc", "/tmp", "/mnt", "/lower", "/upper", "/overlay", "/cow"};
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
    // Keep the dentry as a negative cache entry so recreating the same name
    // reuses it instead of leaking a new Dentry on every unlink/create cycle.
    sync::SeqWriteGuard sw(d->d_seq);
    d->inode.store(nullptr, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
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

bool has_inode_ops(const Inode* inode) {
    return inode && inode->iops;
}
bool has_file_ops(const File* file) {
    return file && file->fops;
}

void inode_get_ref(Inode* inode) {
    if (inode) {
        inode->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    }
}

// The initial reference represents namespace membership; open files hold one
// more each. Only the final reference synchronizes with RCU readers and destroys
// the inode, so open files may safely outlive their directory entry.
void inode_put_ref(Inode* inode) {
    if (!inode) {
        return;
    }
    if (inode->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER) != 1) {
        return;
    }
    if (inode->nlink != 0) {
        return;
    }
    sync::rcu::synchronize();
    if (inode->iops && inode->iops->destroy) {
        inode->iops->destroy(inode);
    }
}

bool directory_is_empty(Inode* inode) {
    if (!inode || inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return true;
    }
    if (!inode->iops || !inode->iops->readdir) {
        return false;
    }
    DirEntryInfo child{};
    return inode->iops->readdir(inode, &child, 1) == 0;
}

void mount_required(const char* path, Superblock* sb, const char* driver) {
    if (!sb) {
        KPANIC("Failed to mount %s (%s)", path, driver);
    }
    const auto mounted = mount(path, sb);
    if (!mounted) {
        KPANIC("Failed to mount %s (%s)", path, driver);
    }
}
}  // namespace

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
    if (!mountpoint || !sb) {
        return false;
    }
    if (!sb->root) {
        return false;
    }
    if (g_num_mounts >= MINIOS_FS_VFS_MOUNT_LIMIT) {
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
    lib::ScopedOwner<Inode> ino(new Inode());
    if (!ino) {
        return nullptr;
    }
    ino->type = type;
    ino->fops = fops;
    ino->init_lists();

    auto* f = new File();
    if (!f) {
        return nullptr;
    }
    f->inode = ino.release();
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
        // Anonymous files own their lightweight inode.
        if (f->dentry == nullptr) {
            if (f->inode != nullptr) {
                delete f->inode;
            }
        } else {
            inode_put_ref(f->inode);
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
        if (!has_inode_ops(dir) || !dir->iops->create) {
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
    inode_get_ref(ino);

    const auto can_truncate = ino->iops && ino->iops->truncate;
    if ((flags & MINIOS_FS_OPEN_TRUNCATE_MASK) && can_truncate) {
        ino->iops->truncate(ino, 0);
    }

    auto* f = new File();
    if (!f) {
        inode_put_ref(ino);
        return nullptr;
    }
    f->dentry = d;
    f->inode = ino;
    f->offset = (flags & MINIOS_FS_OPEN_APPEND_MASK) ? ino->size : 0;
    f->flags = flags;
    f->fops = ino->fops ? ino->fops : &MINIOS_FS_CACHE_FILE_OPS;
    f->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return f;
}

isize read(File* file, void* buf, usize len) {
    if (!has_file_ops(file) || !file->fops->read) {
        return -1;
    }
    u64 t0 = arch::read_time();
    isize r = file->fops->read(file, buf, len);
    bpf::trace_event(bpf::TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID, arch::read_time() - t0);
    return r;
}

isize write(File* file, const void* buf, usize len) {
    if (!has_file_ops(file) || !file->fops->write) {
        return -1;
    }
    return file->fops->write(file, buf, len);
}

bool fsync(File* file) {
    if (!has_file_ops(file) || !file->fops->sync) {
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
    if (!has_inode_ops(dir) || !dir->iops->mkdir) {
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

    Dentry* target_d = path_lookup(path, /*allow_negative=*/false);
    if (!target_d) {
        return false;
    }
    Inode* target = target_d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!target) {
        return false;
    }
    if (!directory_is_empty(target)) {
        return false;
    }

    Inode* dir = parent->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!has_inode_ops(dir) || !dir->iops->unlink) {
        return false;
    }

    inode_get_ref(target);
    if (!dir->iops->unlink(dir, name)) {
        inode_put_ref(target);
        return false;
    }

    Dentry* existing = dcache_lookup_ref(parent, name);
    if (existing) {
        dcache_drop(existing);
    }
    if (target->nlink == 0) {
        inode_put_ref(target);
    }
    inode_put_ref(target);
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
    if (!has_inode_ops(dir) || !dir->iops->link) {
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
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return 0;
    }
    if (!dir->iops || !dir->iops->readdir) {
        return 0;
    }
    return dir->iops->readdir(dir, out, max_entries);
}

// ---------------------------------------------------------------------------
// VFS initialization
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

    mount_required("/", create_tmpfs(), "tmpfs");
    for (const auto* path : MINIOS_FS_BOOT_MOUNT_PATHS) {
        const auto created = mkdir(path);
        if (!created) {
            KPANIC("Cannot create mount point %s", path);
        }
    }
    mount_required("/proc", create_procfs(), "procfs");

    drivers::virtio_blk::init();
    mount_required("/mnt", create_minifs(/*format_if_needed=*/true), "minifs");
    mount_required("/overlay", create_overlayfs("/lower", "/upper"), "overlayfs");
    mount_required("/cow", cowfs::create_cowfs(), "cowfs");

    lib::kprintf(
        "[vfs] Mounted: / (tmpfs), /proc (procfs), /mnt (minifs+WAL), "
        "/overlay (overlayfs), /cow (cowfs)\n");
}

}  // namespace fs
