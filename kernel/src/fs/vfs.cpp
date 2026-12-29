#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <bpf/minibpf.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/cowfs.hpp>
#include <fs/epoll.hpp>
#include <fs/journal.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>
#include <sync/rcu.hpp>

namespace fs {
using enum abi::PublishResult;

namespace {
constexpr u32 MINIOS_FS_DCACHE_RETIRED_COUNT = UINT32_MAX;
}

u64 Superblock::lookup_version() const {
    auto version = this->namespace_version.load();
    // 任一层发布名字或切换快照后，旧的正、负目录项都必须重查。
    const Superblock* layers[]{this->lower, this->upper == this->lower ? nullptr : this->upper};
    for (const auto* layer : layers) {
        if (layer) {
            version += layer->name_changes.load() + layer->namespace_version.load();
        }
    }
    return version;
}

DentryRef::DentryRef(Dentry* entry) {
    if (!entry) {
        return;
    }
    auto pins = entry->pins.load();
    while (pins != MINIOS_FS_DCACHE_RETIRED_COUNT) {
        const auto held = entry->pins.compare_exchange_weak(pins, pins + 1);
        if (held) {
            this->entry_ = entry;
            return;
        }
    }
}

DentryRef& DentryRef::operator=(DentryRef other) {
    auto* const old = this->entry_;
    this->entry_ = other.entry_;
    other.entry_ = old;
    return *this;
}

DentryRef::~DentryRef() {
    if (this->entry_) {
        this->entry_->pins.fetch_sub(1);
    }
}

namespace {

// 路径遍历可以嵌套。同核读者只写本核缓存行，改名按固定顺序排空所有读者。
// 这里保护目录项的名称和拓扑，文件数据 I/O 使用 inode 自己的锁。
// 读区不得调度。读区内可能发起 RCU 回收，因此不能复用 RCU 的读者计数。
struct alignas(arch::MINIOS_ARCH_CACHE_LINE_BYTES) PathSlot {
    sync::TicketSpinLock lock;
    usize depth = 0;
};
PathSlot g_path_slots[arch::MINIOS_ARCH_SMP_CPU_LIMIT];
u64 g_rename_epoch = 0;  // 只在路径读写区内访问。

class PathRead {
public:
    PathRead() : enabled_(arch::irq_enabled()) {
        arch::disable_irq();
        auto& slot = g_path_slots[arch::current_cpu().cpu_index];
        if (!slot.depth) {
            slot.lock.lock();
        }
        ++slot.depth;
    }
    ~PathRead() {
        auto& slot = g_path_slots[arch::current_cpu().cpu_index];
        --slot.depth;
        if (!slot.depth) {
            slot.lock.unlock();
        }
        if (this->enabled_) {
            arch::enable_irq();
        }
    }
    PathRead(const PathRead&) = delete;
    PathRead& operator=(const PathRead&) = delete;

private:
    bool enabled_;
};

class PathWrite {
public:
    PathWrite() : enabled_(arch::irq_enabled()) {
        arch::disable_irq();
        // overlay 写入路径可能已持有 inode 锁再进入路径查找。不能持有部分槽等待它退出。
        for (;;) {
            usize acquired = 0;
            for (auto& slot : g_path_slots) {
                const auto locked = slot.lock.try_lock();
                if (!locked) {
                    break;
                }
                ++acquired;
            }
            if (acquired == arch::MINIOS_ARCH_SMP_CPU_LIMIT) {
                break;
            }
            while (acquired) {
                --acquired;
                g_path_slots[acquired].lock.unlock();
            }
            arch::cpu_relax();
        }
        ++g_path_slots[arch::current_cpu().cpu_index].depth;
    }
    ~PathWrite() {
        --g_path_slots[arch::current_cpu().cpu_index].depth;
        for (auto& slot : g_path_slots) {
            slot.lock.unlock();
        }
        if (this->enabled_) {
            arch::enable_irq();
        }
    }
    PathWrite(const PathWrite&) = delete;
    PathWrite& operator=(const PathWrite&) = delete;

private:
    bool enabled_;
};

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
lib::Atomic<Dentry*> g_dcache_buckets[MINIOS_FS_DCACHE_HASH_BUCKETS];
Dentry* g_root_dentry = nullptr;

MountPoint g_mounts[MINIOS_FS_VFS_MOUNT_LIMIT];
usize g_num_mounts = 0;

lib::Atomic<u64> g_rcu_hits{0};
lib::Atomic<u64> g_ref_hits{0};
lib::Atomic<u64> g_misses{0};
lib::Atomic<u64> g_neg_hits{0};
lib::ListHead g_negatives;
lib::Atomic<u64> g_negative_entries{0};
lib::Atomic<u64> g_evictions{0};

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
DentryRef dcache_lookup_rcu(Dentry* parent, const char* name) {
    usize bucket = dcache_hash(parent, name);
    sync::rcu::ReadGuard rcu_guard;

    auto* const head = g_dcache_buckets[bucket].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (auto* d = head; d; d = d->hash_next.load()) {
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
            return DentryRef(d);
        }
    }
    return nullptr;
}

DentryRef dcache_lookup_ref(Dentry* parent, const char* name) {
    usize bucket = dcache_hash(parent, name);
    sync::IrqLockGuard g(g_dcache_lock);
    auto* const head = g_dcache_buckets[bucket].load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    for (auto* d = head; d; d = d->hash_next.load()) {
        if (d->parent == parent && strcmp(d->name, name) == 0) {
            g_ref_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            if (d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) == nullptr) {
                g_neg_hits.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
            }
            return DentryRef(d);
        }
    }
    return nullptr;
}

void dcache_insert(Dentry* d) {
    usize bucket = dcache_hash(d->parent, d->name);
    sync::IrqLockGuard g(g_dcache_lock);
    d->parent->pins.fetch_add(1);
    d->hash_next.store(g_dcache_buckets[bucket].load());
    g_dcache_buckets[bucket].store(d, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
}

// 先封住引用入口，再从桶中摘链。经过 RCU 宽限期后，慢读者也不再遍历旧的 next。
Dentry* retire_negative_locked() {
    for (auto* link = g_negatives.next; link != &g_negatives; link = link->next) {
        auto* const item = lib::container_of(link, &Dentry::negative_link);
        u32 expected = 0;
        const auto retired = item->pins.compare_exchange_strong(expected, MINIOS_FS_DCACHE_RETIRED_COUNT);
        if (!retired) {
            continue;
        }
        auto* slot = &g_dcache_buckets[dcache_hash(item->parent, item->name)];
        while (slot->load() != item) {
            slot = &slot->load()->hash_next;
        }
        slot->store(item->hash_next.load());
        // 摘链时归还父引用。宽限期结束时父目录可能已经随私有挂载释放。
        item->parent->pins.fetch_sub(1);
        link->unlink();
        g_negative_entries.fetch_sub(1);
        g_evictions.fetch_add(1);
        return item;
    }
    return nullptr;
}

// 调用者持有该名字，且已结束序列锁写入。上限不强制回收仍在使用中的名字。
void account_name(Dentry* name) {
    Dentry* victim = nullptr;
    {
        sync::IrqLockGuard guard(g_dcache_lock);
        if (!name->negative_link.empty()) {
            name->negative_link.unlink();
            g_negative_entries.fetch_sub(1);
        }
        if (!name->inode.load()) {
            g_negatives.push_back(&name->negative_link);
            g_negative_entries.fetch_add(1);
        }
        if (g_negative_entries.load() > MINIOS_FS_DCACHE_NEGATIVE_LIMIT) {
            victim = retire_negative_locked();
        }
    }
    if (victim) {
        sync::rcu::synchronize();
        delete victim;
    }
}

void publish_name(Dentry* name, Inode* inode) {
    {
        sync::SeqWriteGuard writer(name->d_seq);
        name->inode.store(inode);
    }
    if (name->owner_sb) {
        name->owner_sb->name_changes.fetch_add(1);
    }
    account_name(name);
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

DentryRef lookup_child(Dentry* parent, const char* name, bool allow_negative, FileError& error) {
    parent = follow_mount(parent);
    if (!parent) {
        return nullptr;
    }

    // A path reader pins topology and names. Check the version
    // after reading the cached result, so a concurrent rollback forces retry.
    auto d = dcache_lookup_rcu(parent, name);
    if (d && d->owner_sb) {
        const auto version = d->namespace_version.load();
        const auto present = d->inode.load() != nullptr;
        if (version == d->owner_sb->lookup_version()) {
            if (!allow_negative && !present) {
                return nullptr;
            }
            return DentryRef(follow_mount(d.get()));
        }
    }
    // 同一父目录下只允许一个发布者。先取父锁，再取子项锁。
    sync::IrqLockGuard directory(parent->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return nullptr;
    }
    // Recheck the bucket after taking the lock, even on a previous miss.
    d = dcache_lookup_ref(parent, name);
    const auto version = dir->sb ? dir->sb->lookup_version() : 0;
    if (!d || d->namespace_version.load() != version) {
        if (!dir->iops || !dir->iops->lookup) {
            return nullptr;
        }
        g_misses.fetch_add(1);
        auto* const owner = proc::container::allocation_group();
        const auto shared = dir->sb && !dir->sb->private_mount;
        proc::container::AllocationScope allocation(shared ? nullptr : owner);
        Dentry* fresh = nullptr;
        if (!d) {
            fresh = new Dentry();
            if (!fresh) {
                error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
                return nullptr;
            }
        }
        lib::ScopedOwner<Dentry> pending(fresh);
        auto* const cached = d ? d->inode.load() : nullptr;
        const auto result = dir->iops->lookup(dir, name, cached);
        if (result.failed) {
            error = result.error;
            return nullptr;
        }
        if (d) {
            sync::IrqLockGuard guard(d->lifetime_lock);
            auto* const old = d->inode.exchange(result.inode);
            d->namespace_version.store(version);
            account_name(d.get());
            if (old && old != result.inode) {
                old->nlink = 0;
                inode_put_ref(old);
            }
        } else {
            d = DentryRef(pending.release());
            memcpy(d->name, name, strlen(name) + 1);
            d->parent = parent;
            d->owner_sb = dir->sb;
            d->namespace_version.store(version);
            d->inode.store(result.inode);
            d->init_lists();
            dcache_insert(d.get());
            account_name(d.get());
        }
    }
    if (!allow_negative && !d->inode.load()) {
        return nullptr;
    }
    return DentryRef(follow_mount(d.get()));
}

Dentry* path_root(const char*& path) {
    const auto* const task = sched::current();
    if (task && task->mnt_ns) {
        if (!task->backing_path_depth) {
            return task->mnt_ns->root;
        }
        if (task->backing_path_depth == 1 && task->mnt_ns->upper) {
            const auto length = strlen(MINIOS_FS_PRIVATE_UPPER_PATH);
            if (!strncmp(path, MINIOS_FS_PRIVATE_UPPER_PATH, length)) {
                if (!path[length] || path[length] == '/') {
                    path += length;
                    return task->mnt_ns->upper->root;
                }
            }
        }
    }
    return follow_mount(g_root_dentry);
}

// Split "/a/b/c" into parent directory Dentry ("/a/b") and final component name
// ("c")
FileError resolve_parent(const char* path, DentryRef& out_parent, char out_name[abi::MINIOS_ABI_FILE_NAME_BYTES]) {
    using enum FileError;
    if (!valid_path(path)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }

    auto* const root = path_root(path);
    DentryRef cur(root);
    const char* p = path;
    while (*p == '/') {
        ++p;
    }
    if (*p == '\0') {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }

    while (true) {
        const char* slash = p;
        while (*slash != '\0' && *slash != '/') {
            ++slash;
        }

        usize len = static_cast<usize>(slash - p);
        if (len == 0 || len > abi::MINIOS_ABI_FILE_NAME_LIMIT) {
            return MINIOS_FS_ERROR_NAME_LENGTH_CODE;
        }

        char comp[abi::MINIOS_ABI_FILE_NAME_BYTES];
        memcpy(comp, p, len);
        comp[len] = '\0';

        const char* next = slash;
        while (*next == '/') {
            ++next;
        }

        if (*next == '\0') {
            if (strcmp(comp, ".") == 0 || strcmp(comp, "..") == 0) {
                return MINIOS_FS_ERROR_BUSY_CODE;
            }
            out_parent = DentryRef(follow_mount(cur.get()));
            memcpy(out_name, comp, len + 1);
            return out_parent ? MINIOS_FS_ERROR_NONE_CODE : MINIOS_FS_ERROR_MISSING_CODE;
        }

        if (strcmp(comp, ".") == 0) {
            // stay
        } else if (strcmp(comp, "..") == 0) {
            if (cur != root && cur->parent) {
                cur = DentryRef(cur->parent);
            }
        } else {
            FileError error = MINIOS_FS_ERROR_MISSING_CODE;
            cur = lookup_child(cur.get(), comp, false, error);
            if (!cur) {
                return error;
            }
        }
        {
            sync::IrqLockGuard guard(cur->lifetime_lock);
            const auto* const node = cur->inode.load();
            if (!node || node->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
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
}  // namespace

void inode_get_ref(Inode* inode) {
    if (inode) {
        inode->refcount.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    }
}

// 目录树持有初始引用，每个打开文件额外持有一个。最后一次释放要等待 RCU 读者退出。
void inode_put_ref(Inode* inode) {
    if (!inode) {
        return;
    }
    const auto previous = inode->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous != 1) {
        return;
    }
    if (inode->nlink != 0) {
        return;
    }
    if (inode->anonymous) {
        page_cache::discard_inode(inode);
        delete inode;
        return;
    }
    sync::rcu::synchronize();
    if (inode->iops && inode->iops->destroy) {
        inode->iops->destroy(inode);
    }
}

namespace {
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

namespace {
// 卸载前没有外部持有者。哈希桶中旧 next 仍可能被 RCU 读者访问，暂借负缓存节点串起待释放项。
void retire_mount_names(Superblock* sb, lib::ListHead& retired) {
    sync::IrqLockGuard guard(g_dcache_lock);
    for (auto& bucket : g_dcache_buckets) {
        auto* slot = &bucket;
        while (auto* entry = slot->load()) {
            if (entry->owner_sb != sb) {
                slot = &entry->hash_next;
                continue;
            }
            slot->store(entry->hash_next.load());
            entry->parent->pins.fetch_sub(1);
            if (!entry->negative_link.empty()) {
                entry->negative_link.unlink();
                g_negative_entries.fetch_sub(1);
            }
            retired.push_back(&entry->negative_link);
        }
    }
}

void release_private_tree(Superblock* sb) {
    lib::ListHead retired;
    retire_mount_names(sb, retired);
    sync::rcu::synchronize();
    retired.push_back(&sb->root->negative_link);
    while (!retired.empty()) {
        auto* const link = retired.pop_front();
        auto* const entry = lib::container_of(link, &Dentry::negative_link);
        auto* const inode = entry->inode.load();
        if (inode) {
            // 私有视图的正目录项常驻缓存，每个硬链接只撤销一次。
            --inode->nlink;
            if (!inode->nlink) {
                inode_put_ref(inode);
            }
        }
        delete entry;
    }
    delete sb;
}
}  // namespace

void release_private_mount(Dentry* view, Superblock* upper) {
    if (view) {
        // 先关闭联合 inode 私有的后备句柄，再释放上层的目录树。
        release_private_tree(view->inode.load()->sb);
    }
    if (upper) {
        release_private_tree(upper);
    }
}

Dentry* root_dentry() {
    return g_root_dentry;
}
FdTable& kernel_fd_table() {
    return *g_kernel_fdt;
}

DcacheStats dcache_stats() {
    return DcacheStats{
        .negative_entries = g_negative_entries.load(),
        .evictions = g_evictions.load(),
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
    PathRead paths;
    if (!mountpoint || !sb) {
        return false;
    }
    if (!sb->root || sb->root->mount_root) {
        return false;
    }
    if (g_num_mounts >= MINIOS_FS_VFS_MOUNT_LIMIT) {
        return false;
    }

    for (usize i = 0; i < g_num_mounts; ++i) {
        if (strcmp(g_mounts[i].path, mountpoint) == 0) {
            return false;
        }
    }
    if (strcmp(mountpoint, "/") == 0) {
        g_root_dentry = sb->root;
        g_root_dentry->mount_root = true;
        strncpy(g_mounts[g_num_mounts].path, "/", sizeof(g_mounts[0].path) - 1);
        g_mounts[g_num_mounts].sb = sb;
        g_mounts[g_num_mounts].mountpoint_dentry = g_root_dentry;
        ++g_num_mounts;
        return true;
    }

    const auto mp = path_lookup(mountpoint, /*allow_negative=*/false);
    if (!mp || mp->mount_root) {
        return false;
    }
    sync::IrqLockGuard guard(mp->lifetime_lock);
    const auto* const dir = mp->inode.load();
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    sb->root->mount_root = true;
    sb->root->parent = mp->parent;
    mp->mounted.store(sb, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);

    strncpy(g_mounts[g_num_mounts].path, mountpoint, sizeof(g_mounts[0].path) - 1);
    g_mounts[g_num_mounts].sb = sb;
    g_mounts[g_num_mounts].mountpoint_dentry = mp.get();
    ++g_num_mounts;
    return true;
}

static DentryRef walk_path(const char* path, bool allow_negative, FileError& error) {
    error = FileError::MINIOS_FS_ERROR_MISSING_CODE;
    if (!valid_path(path) || !g_root_dentry) {
        return nullptr;
    }

    auto* const root = path_root(path);
    DentryRef cur(root);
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
            error = FileError::MINIOS_FS_ERROR_NAME_LENGTH_CODE;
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
            if (cur != root && cur->parent) {
                cur = DentryRef(cur->parent);
            }
        } else {
            cur = lookup_child(cur.get(), comp, is_last && allow_negative, error);
            if (!cur) {
                return nullptr;
            }
        }
        if (slash != next) {
            sync::IrqLockGuard guard(cur->lifetime_lock);
            const auto* const node = cur->inode.load();
            if (!node) {
                return nullptr;
            }
            if (node->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                error = FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
                return nullptr;
            }
        }
        p = next;
    }
    return cur;
}

DentryRef path_lookup(const char* path, bool allow_negative, FileError* failure) {
    PathRead paths;
    FileError error{};
    auto result = walk_path(path, allow_negative, error);
    if (!result && failure) {
        *failure = error;
    }
    return result;
}

namespace {
Inode* pin_entry(const DentryRef& entry) {
    if (!entry) {
        return nullptr;
    }
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const inode = entry->inode.load();
    inode_get_ref(inode);
    return inode;
}
}  // namespace

Inode* lookup_inode(const char* path, FileError* failure) {
    PathRead paths;
    return pin_entry(path_lookup(path, false, failure));
}

File* create_anon_file(InodeType type, const FileOps* fops, void* priv) {
    lib::ScopedOwner<Inode> ino(new Inode());
    if (!ino) {
        return nullptr;
    }
    ino->type = type;
    ino->anonymous = true;
    ino->nlink = 0;
    ino->fops = fops;
    ino->init_lists();

    auto* f = new File();
    if (!f) {
        return nullptr;
    }
    f->inode = ino.release();
    f->flags = MINIOS_FS_OPEN_RDWR_MODE;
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
    const auto previous = f->refcount.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        if (f->watchers.load()) {
            epoll_detach(*f);
        }
        if (f->fops && f->fops->close) {
            f->fops->close(f);
        }
        delete[] f->directory.entries;
        inode_put_ref(f->inode);
        delete f;
    }
}

namespace {
bool can_open(const Inode& inode, u32 mode, bool truncate) {
    if (inode.type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return mode == MINIOS_FS_OPEN_RDONLY_MODE && !truncate;
    }
    if (truncate) {
        return inode.iops && inode.iops->truncate;
    }
    return true;
}
// Creation requires the caller to hold the parent lock before the child lock.
Inode* acquire_open_inode(Dentry* d, u32 flags, u32 mode, bool& truncate, Inode* stage, FileError& error) {
    const auto create = (flags & MINIOS_FS_OPEN_CREATE_MASK) != 0;
    sync::IrqLockGuard guard(d->lifetime_lock);
    auto* ino = d->inode.load();
    if (ino && create) {
        if (flags & MINIOS_FS_OPEN_EXCLUSIVE_MASK) {
            error = FileError::MINIOS_FS_ERROR_EXISTS_CODE;
            return nullptr;
        }
    }
    if (!ino) {
        if (!create || !d->parent) {
            return nullptr;
        }
        if (d->parent == d) {
            return nullptr;
        }
        auto* const dir = d->parent->inode.load();
        if (!has_inode_ops(dir) || !dir->iops->create) {
            error = FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
            return nullptr;
        }
        error = FileError::MINIOS_FS_ERROR_IO_CODE;
        ino = dir->iops->create(dir, d->name, stage, error);
        if (!ino) {
            return nullptr;
        }
        // 新建普通文件已在创建事务中设置长度。再次截断会产生第二个独立提交点。
        truncate = false;
        publish_name(d, ino);
    }
    const auto directory = ino->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    if ((flags & MINIOS_FS_OPEN_DIRECTORY_MASK) && !directory) {
        error = FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
        return nullptr;
    }
    if (directory && create) {
        error = FileError::MINIOS_FS_ERROR_DIRECTORY_CODE;
        return nullptr;
    }
    if (!can_open(*ino, mode, truncate)) {
        error = directory ? FileError::MINIOS_FS_ERROR_DIRECTORY_CODE : FileError::MINIOS_FS_ERROR_READ_ONLY_CODE;
        return nullptr;
    }
    inode_get_ref(ino);
    return ino;
}
}  // namespace

static File* open_file(const char* path, u32 flags, Inode* stage, FileError& error, OpenPolicy policy) {
    PathRead paths;
    error = FileError::MINIOS_FS_ERROR_INVALID_CODE;
    constexpr u32 MINIOS_FS_OPEN_ACCESS_MASK = MINIOS_FS_OPEN_WRONLY_MODE | MINIOS_FS_OPEN_RDWR_MODE;
    const auto mode = flags & MINIOS_FS_OPEN_ACCESS_MASK;
    auto truncate = (flags & MINIOS_FS_OPEN_TRUNCATE_MASK) != 0;
    if (mode == MINIOS_FS_OPEN_ACCESS_MASK) {
        return nullptr;
    }
    if (truncate && mode == MINIOS_FS_OPEN_RDONLY_MODE) {
        if (policy == OpenPolicy::MINIOS_FS_OPEN_NATIVE_POLICY) {
            return nullptr;
        }
    }
    const auto create = (flags & MINIOS_FS_OPEN_CREATE_MASK) != 0;
    if (create && (flags & MINIOS_FS_OPEN_DIRECTORY_MASK)) {
        return nullptr;
    }
    const auto d = walk_path(path, create, error);
    if (!d) {
        return nullptr;
    }
    lib::ScopedOwner<File> f(new File());
    if (!f) {
        error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        return nullptr;
    }
    // 本次创建或截断本身也可能提交后写回失败，游标须在后端操作前采样。
    f->writeback_cursor = page_cache::writeback_cursor();
    Inode* ino = nullptr;
    const auto has_parent = d->parent && d->parent != d;
    const auto can_create = has_parent && !d->mount_root;
    if (create && can_create) {
        sync::IrqLockGuard parent(d->parent->lifetime_lock);
        ino = acquire_open_inode(d.get(), flags, mode, truncate, stage, error);
    } else {
        ino = acquire_open_inode(d.get(), flags, mode, truncate, stage, error);
    }
    if (!ino) {
        return nullptr;
    }
    if (truncate) {
        bool resized = false;
        {
            sync::IrqLockGuard mutation(ino->mutation_lock);
            resized = ino->iops->truncate(ino, 0);
        }
        if (!resized) {
            error = FileError::MINIOS_FS_ERROR_IO_CODE;
            inode_put_ref(ino);
            return nullptr;
        }
    }
    error = FileError::MINIOS_FS_ERROR_NONE_CODE;
    f->dentry = d;
    f->inode = ino;
    // O_APPEND selects EOF for each write under the backend lock, never for reads.
    f->offset = 0;
    f->flags = flags;
    f->fops = ino->fops ? ino->fops : &MINIOS_FS_CACHE_FILE_OPS;
    f->refcount.store(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return f.release();
}

File* open_checked(const char* path, u32 flags, FileError& error, OpenPolicy policy) {
    return open_file(path, flags, nullptr, error, policy);
}

File* open(const char* path, u32 flags) {
    FileError error{};
    return open_checked(path, flags, error);
}

File* create_from_stage(const char* path, Inode* stage) {
    if (!stage || stage->sb) {
        return nullptr;
    }
    if (stage->nlink || stage->refcount.load() != 1) {
        return nullptr;
    }
    constexpr u32 MINIOS_FS_COPY_CREATE_FLAGS =
        MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_EXCLUSIVE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
    FileError error{};
    return open_file(path, MINIOS_FS_COPY_CREATE_FLAGS, stage, error, OpenPolicy::MINIOS_FS_OPEN_NATIVE_POLICY);
}

isize read(File* file, void* buf, usize len) {
    if (!has_file_ops(file) || !file->fops->read) {
        return -1;
    }
    if (file->flags & MINIOS_FS_OPEN_WRONLY_MODE) {
        return -1;
    }
    if (file->inode && file->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return -1;
    }
    u64 t0 = arch::read_time();
    isize r = file->fops->read(file, buf, len);
    bpf::trace_event(bpf::TracePoint::MINIOS_BPF_TRACE_VFS_READ_ID, arch::read_time() - t0);
    return r;
}

static isize write_chunk(File* file, const void* buf, usize len) {
    if (!has_file_ops(file) || !file->fops->write) {
        return -1;
    }
    if (!(file->flags & (MINIOS_FS_OPEN_WRONLY_MODE | MINIOS_FS_OPEN_RDWR_MODE))) {
        return -1;
    }
    if (file->inode && file->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return -1;
    }
    return file->fops->write(file, buf, len);
}

isize write(File* file, const void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    if (file->inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        sync::IrqLockGuard mutation(file->inode->mutation_lock);
        return write_chunk(file, buf, len);
    }
    return write_chunk(file, buf, len);
}

FileWriter::FileWriter(File& file) : file_(file) {
    if (file.inode && file.inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        this->position_irq_ = file.position_lock.lock_irqsave();
        this->mutation_irq_ = file.inode->mutation_lock.lock_irqsave();
        this->locked_ = true;
    }
}

FileWriter::~FileWriter() {
    if (this->locked_) {
        this->file_.inode->mutation_lock.unlock_irqrestore(this->mutation_irq_);
        this->file_.position_lock.unlock_irqrestore(this->position_irq_);
    }
}

isize FileWriter::write(const void* data, usize bytes) {
    return write_chunk(&this->file_, data, bytes);
}

bool fsync(File* file) {
    if (!has_file_ops(file) || !file->fops->sync) {
        return true;
    }
    return file->fops->sync(file->inode, file->writeback_cursor);
}

void close(File* file) {
    file_put(file);
}

bool mkdir(const char* path) {
    PathRead paths;
    DentryRef parent;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto resolved = resolve_parent(path, parent, name);
    if (resolved != FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return false;
    }

    FileError error{};
    const auto entry = lookup_child(parent.get(), name, true, error);
    if (!entry || entry->mount_root) {
        return false;
    }
    if (entry->parent != parent) {
        return false;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (!has_inode_ops(dir) || !dir->iops->mkdir) {
        return false;
    }
    if (entry->inode.load()) {
        return false;
    }
    auto* const created = dir->iops->mkdir(dir, name);
    if (!created) {
        return false;
    }
    publish_name(entry.get(), created);
    return true;
}

namespace {
Inode* pin_file(Inode& inode) {
    if (inode.iops && inode.iops->pin_backing) {
        return inode.iops->pin_backing(&inode);
    }
    inode_get_ref(&inode);
    return &inode;
}

// 当另一条路径直接位于本视图的上层时，还要比较即将创建的名字。
bool separate_write_name(const DentryRef& view, const DentryRef& other) {
    if (!view->owner_sb || !other->owner_sb) {
        return true;
    }
    if (view->owner_sb->upper != other->owner_sb) {
        return true;
    }
    lib::ScopedOwner<Inode, inode_put_ref> parent(pin_entry(DentryRef(view->parent)));
    if (!parent || !parent->iops) {
        return false;
    }
    if (!parent->iops->separate_write_name) {
        return false;
    }
    return parent->iops->separate_write_name(parent.get(), view->name, *other.get());
}

bool unlink_name(const char* path, const Inode* expected) {
    PathRead paths;
    DentryRef parent;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    const auto resolved = resolve_parent(path, parent, name);
    if (resolved != FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return false;
    }

    const auto target_d = path_lookup(path, /*allow_negative=*/false);
    if (!target_d || target_d->mount_root) {
        return false;
    }
    if (target_d->parent != parent || target_d == parent.get()) {
        return false;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (!has_inode_ops(dir) || !dir->iops->unlink) {
        return false;
    }

    Inode* target = nullptr;
    bool last_link = false;
    {
        // 与 open 取引用互斥。后端在自己的目录锁内确认名字、目标和空目录条件。
        sync::IrqLockGuard guard(target_d->lifetime_lock);
        target = target_d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
        if (!target || target->sb != dir->sb) {
            return false;
        }
        if (expected && expected != target) {
            return false;
        }
        sync::IrqLockGuard links(target->links_lock);
        const auto removed = dir->iops->unlink(dir, name, target);
        if (!removed) {
            return false;
        }
        publish_name(target_d.get(), nullptr);
        last_link = target->nlink == 0;
    }
    if (last_link) {
        inode_put_ref(target);
    }
    return true;
}

}  // namespace

namespace {
using enum FileError;

bool below(const Dentry* node, const Dentry* ancestor) {
    while (node) {
        if (node == ancestor) {
            return true;
        }
        if (node == node->parent) {
            break;
        }
        node = node->parent;
    }
    return false;
}

FileError rename_endpoint(const char* path, DentryRef& entry) {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    DentryRef parent;
    const auto resolved = resolve_parent(path, parent, name);
    if (resolved != MINIOS_FS_ERROR_NONE_CODE) {
        return resolved;
    }
    FileError error = MINIOS_FS_ERROR_MISSING_CODE;
    entry = lookup_child(parent.get(), name, true, error);
    if (!entry) {
        return error;
    }
    if (entry->mount_root || entry->parent != parent) {
        return MINIOS_FS_ERROR_BUSY_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

FileError validate_rename(const RenameEntry& from, const RenameEntry& to, bool no_replace, const Inode* expected) {
    if (!from.inode) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (expected && from.inode != expected) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (!from.directory || !to.directory) {
        return MINIOS_FS_ERROR_MISSING_CODE;
    }
    if (from.directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ||
        to.directory->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (from.directory->sb != to.directory->sb) {
        return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
    }
    if (!to.inode) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    if (no_replace) {
        return MINIOS_FS_ERROR_EXISTS_CODE;
    }
    if (expected && from.inode == to.inode) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    const auto src_dir = from.inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    const auto dst_dir = to.inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    if (src_dir != dst_dir) {
        return src_dir ? MINIOS_FS_ERROR_NOT_DIRECTORY_CODE : MINIOS_FS_ERROR_DIRECTORY_CODE;
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}

void remove_hash_locked(Dentry& entry) {
    auto* slot = &g_dcache_buckets[dcache_hash(entry.parent, entry.name)];
    while (slot->load() != &entry) {
        slot = &slot->load()->hash_next;
    }
    slot->store(entry.hash_next.load());
}

void insert_hash_locked(Dentry& entry) {
    auto& head = g_dcache_buckets[dcache_hash(entry.parent, entry.name)];
    entry.hash_next.store(head.load());
    head.store(&entry);
}

// 两个父目录的子项数不变。移动源目录项本身，子树、已打开文件和挂载根的父链仍然有效。
void exchange_names(Dentry& from, Dentry& to) {
    sync::IrqLockGuard guard(g_dcache_lock);
    remove_hash_locked(from);
    remove_hash_locked(to);
    auto* const original = from.parent;
    from.parent = to.parent;
    to.parent = original;
    char saved[abi::MINIOS_ABI_FILE_NAME_BYTES];
    memcpy(saved, from.name, sizeof(saved));
    memcpy(from.name, to.name, sizeof(from.name));
    memcpy(to.name, saved, sizeof(to.name));
    insert_hash_locked(from);
    insert_hash_locked(to);
}

FileError move_names(Dentry& source, Dentry& destination, bool no_replace, const Inode* expected, bool trailing) {
    const RenameEntry from{source.parent->inode.load(), source.name, source.inode.load()};
    const RenameEntry to{destination.parent->inode.load(), destination.name, destination.inode.load()};
    const auto validation = validate_rename(from, to, no_replace, expected);
    if (validation != MINIOS_FS_ERROR_NONE_CODE) {
        return validation;
    }
    if (trailing && from.inode->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (from.inode == to.inode) {
        return MINIOS_FS_ERROR_NONE_CODE;
    }
    if (below(destination.parent, &source)) {
        return MINIOS_FS_ERROR_INVALID_CODE;
    }
    if (below(source.parent, &destination)) {
        return MINIOS_FS_ERROR_NOT_EMPTY_CODE;
    }
    if (!has_inode_ops(from.directory) || !from.directory->iops->rename) {
        return MINIOS_FS_ERROR_UNSUPPORTED_CODE;
    }
    const auto moved = from.directory->iops->rename(from, to);
    if (moved != MINIOS_FS_ERROR_NONE_CODE) {
        return moved;
    }
    exchange_names(source, destination);
    ++g_rename_epoch;
    publish_name(&destination, nullptr);
    if (to.inode && !to.inode->nlink) {
        inode_put_ref(to.inode);
    }
    return MINIOS_FS_ERROR_NONE_CODE;
}
}  // namespace

FileError rename(const char* source, const char* destination, bool no_replace, const Inode* expected) {
    for (;;) {
        DentryRef from;
        DentryRef to;
        u64 epoch;
        {
            PathRead paths;
            epoch = g_rename_epoch;
            const auto first = rename_endpoint(source, from);
            if (first != MINIOS_FS_ERROR_NONE_CODE) {
                return first;
            }
            if (!from->inode.load()) {
                return MINIOS_FS_ERROR_MISSING_CODE;
            }
            const auto second = rename_endpoint(destination, to);
            if (second != MINIOS_FS_ERROR_NONE_CODE) {
                return second;
            }
            if (from->owner_sb != to->owner_sb) {
                return MINIOS_FS_ERROR_CROSS_DEVICE_CODE;
            }
        }
        // 慢路径解析可以递归进入 overlay。只在复查和提交时独占路径，改名竞争后重走父链。
        PathWrite writer;
        if (epoch != g_rename_epoch) {
            continue;
        }
        const auto trailing = source[strlen(source) - 1] == '/' || destination[strlen(destination) - 1] == '/';
        return move_names(*from.get(), *to.get(), no_replace, expected, trailing);
    }
}

abi::RenameResult rename_matching(const char* source, const char* destination, const Inode& expected) {
    using enum abi::RenameResult;
    const auto result = rename(source, destination, false, &expected);
    if (result == MINIOS_FS_ERROR_NONE_CODE) {
        return MINIOS_ABI_RENAME_COMPLETE_RESULT;
    }
    if (result == MINIOS_FS_ERROR_CROSS_DEVICE_CODE || result == MINIOS_FS_ERROR_UNSUPPORTED_CODE) {
        return MINIOS_ABI_RENAME_COPY_RESULT;
    }
    return MINIOS_ABI_RENAME_FAILED_RESULT;
}

bool unlink(const char* path) {
    return unlink_name(path, nullptr);
}

bool unlink_matching(const char* path, const Inode& expected) {
    return unlink_name(path, &expected);
}

bool same_file(Inode& left, Inode& right) {
    if (&left == &right) {
        return true;
    }
    lib::ScopedOwner<Inode, inode_put_ref> first(pin_file(left));
    lib::ScopedOwner<Inode, inode_put_ref> second(pin_file(right));
    if (!first || !second) {
        return true;
    }
    return first->sb == second->sb && first->ino == second->ino;
}

u64 file_size(Inode& inode) {
    lib::ScopedOwner<Inode, inode_put_ref> backing(pin_file(inode));
    sync::IrqLockGuard io(backing->io_lock);
    return backing->size;
}

bool distinct_targets(const char* first, const char* second) {
    PathRead paths;
    const auto left = path_lookup(first, true);
    if (!left) {
        return false;
    }
    const auto right = path_lookup(second, true);
    if (!right || left == right.get()) {
        return false;
    }
    lib::ScopedOwner<Inode, inode_put_ref> a(pin_entry(left));
    lib::ScopedOwner<Inode, inode_put_ref> b(pin_entry(right));
    if (a && b) {
        return !same_file(*a, *b);
    }
    const auto separate = separate_write_name(left, right);
    if (!separate) {
        return false;
    }
    return separate_write_name(right, left);
}

abi::PublishResult copy_to_path(File* source, const char* path, bool append) {
    if (!source || !source->inode) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    if (source->inode->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    FileError error{};
    lib::ScopedOwner<File, close> destination(open_checked(path, MINIOS_FS_OPEN_RDWR_MODE, error));
    if (destination) {
        return replace_contents(source, destination.get(), append);
    }
    if (error != FileError::MINIOS_FS_ERROR_MISSING_CODE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    // 先完成所有源读取。目录项和新内容一起提交，避免设备故障时依赖第二笔删除事务。
    lib::ScopedOwner<File, close> stage(open_temporary());
    if (!stage) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    const auto staged = replace_contents(source, stage.get());
    if (staged != MINIOS_ABI_FILE_PUBLISH_COMPLETE) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    lib::ScopedOwner<File, close> created(create_from_stage(path, stage->inode));
    if (created) {
        const auto synced = fsync(created.get());
        return synced ? MINIOS_ABI_FILE_PUBLISH_COMPLETE : MINIOS_ABI_FILE_SYNC_PENDING;
    }
    if (!append) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    // 两个追加者同时看见空名字，独占创建只允许一个成功。
    lib::ScopedOwner<File, close> existing(open(path, MINIOS_FS_OPEN_RDWR_MODE));
    return replace_contents(source, existing.get(), true);
}

bool link(const char* old_path, const char* new_path) {
    PathRead paths;
    lib::ScopedOwner<Inode, inode_put_ref> source(lookup_inode(old_path));
    auto* const target = source.get();
    if (!target || target->type != InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return false;
    }
    DentryRef parent;
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    if (!valid_path(new_path)) {
        return false;
    }
    const auto length = strlen(new_path);
    if (!length || new_path[length - 1] == '/') {
        return false;
    }
    const auto resolved = resolve_parent(new_path, parent, name);
    if (resolved != FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return false;
    }
    FileError error{};
    const auto entry = lookup_child(parent.get(), name, true, error);
    if (!entry || entry->mount_root) {
        return false;
    }
    if (entry->parent != parent) {
        return false;
    }
    sync::IrqLockGuard directory(parent->lifetime_lock);
    sync::IrqLockGuard guard(entry->lifetime_lock);
    auto* const dir = parent->inode.load();
    if (!has_inode_ops(dir) || !dir->iops->link) {
        return false;
    }
    if (target->sb != dir->sb || entry->inode.load()) {
        return false;
    }
    sync::IrqLockGuard links(target->links_lock);
    if (!target->nlink || target->nlink == UINT32_MAX) {
        return false;
    }
    const auto linked = dir->iops->link(dir, name, target);
    if (!linked) {
        return false;
    }
    publish_name(entry.get(), target);
    return true;
}

i64 seek(File* file, i64 offset, i32 whence) {
    if (!file || !file->inode) {
        return -1;
    }
    sync::IrqLockGuard guard(file->position_lock);
    if (file->inode->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        if (whence || offset < 0) {
            return -1;
        }
        if (!offset) {
            delete[] file->directory.entries;
            file->directory = {};
        }
        file->offset = static_cast<u64>(offset);
        return offset;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return -1;
    }
    u64 base = 0;
    if (whence == 1) {
        base = file->offset;
    } else if (whence == 2) {
        base = file_size(*file->inode);
    } else if (whence != 0) {
        return -1;
    }
    i64 next{};
    if (base > INT64_MAX) {
        return -1;
    }
    const auto overflow = __builtin_add_overflow(static_cast<i64>(base), offset, &next);
    if (overflow || next < 0) {
        return -1;
    }
    file->offset = static_cast<u64>(next);
    return next;
}

FileError snapshot_directory(File& file) {
    PathRead paths;
    if (file.directory.entries) {
        return FileError::MINIOS_FS_ERROR_NONE_CODE;
    }
    auto* const dir = file.inode;
    if (!dir || !file.dentry) {
        return FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return FileError::MINIOS_FS_ERROR_NOT_DIRECTORY_CODE;
    }
    if (!dir->iops || !dir->iops->readdir) {
        return FileError::MINIOS_FS_ERROR_IO_CODE;
    }
    // 每次从头枚举，只有一次完整枚举成功才发布。VFS 增删同一目录也持有此锁。
    sync::IrqLockGuard directory(file.dentry->lifetime_lock);
    constexpr usize MINIOS_FS_DIRECTORY_INITIAL_ENTRIES = 16;
    for (auto capacity = MINIOS_FS_DIRECTORY_INITIAL_ENTRIES; capacity <= INTPTR_MAX / sizeof(DirEntryInfo);
         capacity *= 2) {
        auto* const entries = new DirEntryInfo[capacity];
        if (!entries) {
            return FileError::MINIOS_FS_ERROR_MEMORY_CODE;
        }
        const auto count = dir->iops->readdir(dir, entries, capacity, 0);
        if (count < 0 || static_cast<usize>(count) > capacity) {
            delete[] entries;
            return FileError::MINIOS_FS_ERROR_IO_CODE;
        }
        if (static_cast<usize>(count) < capacity) {
            file.directory = {entries, static_cast<usize>(count)};
            return FileError::MINIOS_FS_ERROR_NONE_CODE;
        }
        delete[] entries;
    }
    return FileError::MINIOS_FS_ERROR_MEMORY_CODE;
}

isize readdir(const char* path, DirEntryInfo* out, usize max_entries, usize skip) {
    PathRead paths;
    if (!out || !max_entries) {
        return -1;
    }
    const auto d = path_lookup(path, /*allow_negative=*/false);
    if (!d) {
        return -1;
    }
    sync::IrqLockGuard guard(d->lifetime_lock);
    Inode* dir = d->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (!dir || dir->type != InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return -1;
    }
    if (!dir->iops || !dir->iops->readdir) {
        return -1;
    }
    const auto count = dir->iops->readdir(dir, out, max_entries, skip);
    return count;
}

// ---------------------------------------------------------------------------
// VFS initialization
// ---------------------------------------------------------------------------

void init() {
    g_kernel_fdt = new FdTable();
    KASSERT(g_kernel_fdt, "kernel fd table");
    for (usize i = 0; i < MINIOS_FS_DCACHE_HASH_BUCKETS; ++i) {
        g_dcache_buckets[i].store(nullptr);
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

    const auto disk_ready = drivers::virtio_blk::init();
    KASSERT(disk_ready, "VirtIO block negotiation failed");
    mount_required("/mnt", create_minifs(/*format_if_needed=*/true), "minifs");
    mount_required("/overlay", create_overlayfs("/lower", "/upper"), "overlayfs");
    mount_required("/cow", cowfs::create_cowfs(), "cowfs");

    lib::kprintf(
        "[vfs] Mounted: / (tmpfs), /proc (procfs), /mnt (minifs+WAL), "
        "/overlay (overlayfs), /cow (cowfs)\n");
}

}  // namespace fs
