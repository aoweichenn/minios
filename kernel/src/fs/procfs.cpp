#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/kasan.hpp>
#include <mm/slub.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>

namespace fs {

namespace {

enum class ProcEntryKind : u8 {
    MINIOS_FS_PROCFS_ROOT_KIND = 0,
    MINIOS_FS_PROCFS_MEM_INFO_KIND = 1,
    MINIOS_FS_PROCFS_STAT_KIND = 2,
    MINIOS_FS_PROCFS_MOUNTS_KIND = 3,
    MINIOS_FS_PROCFS_VM_STAT_KIND = 4,
    MINIOS_FS_PROCFS_CGROUPS_KIND = 5,
    MINIOS_FS_PROCFS_STATUS_KIND = 6,
    MINIOS_FS_PROCFS_PID_DIR_KIND = 7
};

constexpr usize MINIOS_FS_PROCFS_BUFFER_BYTES = 1536;
constexpr usize MINIOS_FS_PROCFS_PID_ENTRY_LIMIT = 64;
constexpr usize MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT = 6;
constexpr usize MINIOS_FS_PROCFS_KEY_KIND_SHIFT = 32;
constexpr u64 MINIOS_FS_PROCFS_KEY_PID_MASK = 0xFFFFFFFFULL;
struct Snapshot {
    char bytes[MINIOS_FS_PROCFS_BUFFER_BYTES]{};
    usize size = 0;
};

usize proc_key(ProcEntryKind kind, u32 pid = 0) {
    return (static_cast<usize>(kind) << MINIOS_FS_PROCFS_KEY_KIND_SHIFT) |
           (static_cast<usize>(pid) & MINIOS_FS_PROCFS_KEY_PID_MASK);
}

ProcEntryKind proc_key_kind(const Inode* inode) {
    const auto value = reinterpret_cast<usize>(inode->fs_priv);
    return static_cast<ProcEntryKind>(value >> MINIOS_FS_PROCFS_KEY_KIND_SHIFT);
}

u32 proc_key_pid(const Inode* inode) {
    const auto value = reinterpret_cast<usize>(inode->fs_priv);
    return static_cast<u32>(value & MINIOS_FS_PROCFS_KEY_PID_MASK);
}

struct StatusInfo {
    bool present = false;
    char name[32]{};
    sched::TaskState state = sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE;
    u32 pid = 0;
    u32 tgid = 0;
    u32 ppid = 0;
    u32 uid = 0;
    u32 euid = 0;
    u32 suid = 0;
    u32 fsuid = 0;
    u32 gid = 0;
    u32 egid = 0;
    u32 sgid = 0;
    u32 fsgid = 0;
    u32 umask = 0;
    u32 group_count = 0;
    u32 groups[sched::MINIOS_PROC_CRED_GROUP_LIMIT]{};
    u64 cap_inheritable = 0;
    u64 cap_permitted = 0;
    u64 cap_effective = 0;
    u64 cap_bounding = 0;
    u64 cap_ambient = 0;
};

void capture_status(sched::Task* task, StatusInfo& info) {
    if (!task) {
        return;
    }
    info.present = true;
    memcpy(info.name, task->name, sizeof(info.name));
    info.state = task->state;
    info.pid = task->visible_pid();
    info.tgid = task->group_leader().visible_pid();
    info.ppid = task->visible_ppid();
    const auto* const process = task->process;
    if (!process) {
        return;
    }
    info.uid = process->uid;
    info.euid = process->euid;
    info.suid = process->suid;
    info.fsuid = process->fsuid;
    info.gid = process->gid;
    info.egid = process->egid;
    info.sgid = process->sgid;
    info.fsgid = process->fsgid;
    info.umask = process->umask;
    info.group_count = process->group_count;
    memcpy(info.groups, process->groups, sizeof(info.groups));
    info.cap_inheritable = process->cap_inheritable;
    info.cap_permitted = process->cap_permitted;
    info.cap_effective = process->cap_effective;
    info.cap_bounding = process->cap_bounding;
    info.cap_ambient = process->cap_ambient;
}

struct StatusSearch {
    u32 pid = 0;
    const proc::PidNamespace* pid_ns = nullptr;
    StatusInfo info{};
};

void find_status_task(sched::Task* task, void* raw) {
    auto& search = *static_cast<StatusSearch*>(raw);
    if (search.info.present || !task) {
        return;
    }
    if (task->pid_ns != search.pid_ns) {
        return;
    }
    if (task->visible_pid() != search.pid) {
        return;
    }
    capture_status(task, search.info);
}

bool status_task_exists(u32 pid) {
    if (!pid) {
        return true;
    }
    const auto* const viewer = sched::current();
    StatusSearch search{pid, viewer ? viewer->pid_ns : nullptr};
    sched::for_each_task(find_status_task, &search);
    return search.info.present;
}

usize render_status(char* tmp, usize capacity, u32 pid) {
    StatusInfo info{};
    if (pid == 0) {
        capture_status(sched::current(), info);
    } else {
        const auto* const viewer = sched::current();
        StatusSearch search{pid, viewer ? viewer->pid_ns : nullptr};
        sched::for_each_task(find_status_task, &search);
        info = search.info;
    }
    if (!info.present) {
        return lib::ksnprintf(tmp, capacity, "Name:\t-\n");
    }
    const char* state = "R (running)";
    switch (info.state) {
        case sched::TaskState::MINIOS_SCHED_TASK_SLEEPING_STATE: {
            state = "S (sleeping)";
            break;
        }
        case sched::TaskState::MINIOS_SCHED_TASK_ZOMBIE_STATE: {
            state = "Z (zombie)";
            break;
        }
        case sched::TaskState::MINIOS_SCHED_TASK_RUNNABLE_STATE: {
            state = "R (runnable)";
            break;
        }
        default: {
            break;
        }
    }
    usize used = 0;
    auto append = [&](const char* format, const auto&... values) {
        if (used >= capacity) {
            return;
        }
        const auto written = lib::ksnprintf(tmp + used, capacity - used, format, values...);
        used += written;
        if (used >= capacity) {
            used = capacity - 1;
        }
    };
    append("Name:\t%s\n", info.name);
    append("Umask:\t%04o\n", info.umask);
    append("State:\t%s\n", state);
    append("Tgid:\t%u\n", info.tgid);
    append("Pid:\t%u\n", info.pid);
    append("PPid:\t%u\n", info.ppid);
    append("Uid:\t%u\t%u\t%u\t%u\n", info.uid, info.euid, info.suid, info.fsuid);
    append("Gid:\t%u\t%u\t%u\t%u\n", info.gid, info.egid, info.sgid, info.fsgid);
    append("%s", "Groups:");
    for (u32 i = 0; i < info.group_count; ++i) {
        append("\t%u", info.groups[i]);
    }
    append("%s", "\n");
    append("CapInh:\t%016lx\n", info.cap_inheritable);
    append("CapPrm:\t%016lx\n", info.cap_permitted);
    append("CapEff:\t%016lx\n", info.cap_effective);
    append("CapBnd:\t%016lx\n", info.cap_bounding);
    append("CapAmb:\t%016lx\n", info.cap_ambient);
    return used;
}

usize render_snapshot(ProcEntryKind kind, char* tmp, u32 pid = 0) {
    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_STATUS_KIND) {
        return render_status(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES, pid);
    }
    usize total = 0;

    if (kind == ProcEntryKind::MINIOS_FS_PROCFS_MEM_INFO_KIND) {
        mm::BuddyStats bs = mm::buddy::stats();
        mm::slub::SlubStats ss = mm::slub::stats();
        PageCacheStats ps = page_cache::stats();
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "MemTotal:   %lu kB\n"
                               "MemFree:    %lu kB\n"
                               "SlubSlabs:  %lu\n"
                               "SlubLive:   %lu objects\n"
                               "PageCache:  %lu pages (dirty=%lu, hits=%lu, misses=%lu)\n",
                               bs.total_pages * 4UL, bs.free_pages * 4UL, ss.active_slabs, ss.live_objects,
                               ps.cached_pages, ps.dirty_pages, ps.hits, ps.misses);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND) {
        DcacheStats ds = dcache_stats();
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "cpus_online: %u\n"
                               "ticks_100hz: %lu\n"
                               "tasks:       %lu\n"
                               "ctxt_switch: %lu\n"
                               "dcache_rcu:  %lu hits\n",
                               arch::smp::online_cpus(), arch::timer::ticks(), sched::total_tasks(),
                               sched::total_switches(), ds.rcu_hits);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_MOUNTS_KIND) {
        total = list_mounts(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_VM_STAT_KIND) {
        mm::BuddyStats bs = mm::buddy::stats();
        mm::VmScanStats vs = mm::vmscan::stats();
        mm::kasan::KasanStats ks = mm::kasan::stats();
        arch::smp::TlbStats ts = arch::smp::tlb_stats();
        PageCacheStats ps = page_cache::stats();
        total = lib::ksnprintf(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES,
                               "nr_free_pages       %lu\n"
                               "nr_managed_pages    %lu\n"
                               "nr_active_anon      %lu\n"
                               "nr_inactive_anon    %lu\n"
                               "nr_rmap_entries     %lu\n"
                               "nr_file_pages       %lu (dirty=%lu)\n"
                               "pgscan_pte_a_hit    %lu\n"
                               "pglru_demotions     %lu\n"
                               "pglru_promotions    %lu\n"
                               "pswpin              %lu\n"
                               "pswpout             %lu\n"
                               "swap_slots_used     %lu / %lu\n"
                               "zswap_compressed    %lu active (%lu total, %lu bytes)\n"
                               "oom_kills           %lu\n"
                               "hugepages_2m_alloc  %lu\n"
                               "hugepages_2m_split  %lu\n"
                               "file_mmap_faults    %lu\n"
                               "mprotect_calls      %lu\n"
                               "tlb_shootdowns      %lu (targeted=%lu, ipi_sent=%lu, saved=%lu)\n"
                               "watermarks_pages    min=%lu low=%lu high=%lu\n"
                               "kasan_checks        %lu (oob=%lu, uaf=%lu, dfree=%lu, q=%lu)\n"
                               "buddy_orders_0_10   %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu %lu\n",
                               bs.free_pages, bs.managed_pages, vs.active_pages, vs.inactive_pages, vs.rmap_entries,
                               ps.cached_pages, ps.dirty_pages, vs.pte_a_refreshes, vs.lru_demotions, vs.lru_promotions,
                               vs.swap_ins, vs.swap_outs, vs.swap_used_slots, vs.swap_total_slots,
                               vs.zswap_compressed_pages, vs.zswap_total_compressed, vs.zswap_stored_bytes,
                               vs.oom_kills, vs.huge_allocs, vs.huge_splits, vs.file_mmap_faults, vs.mprotect_calls,
                               ts.total_shootdowns, ts.targeted_shootdowns, ts.remote_ipis_sent, ts.remote_ipis_saved,
                               vs.wmark_min, vs.wmark_low, vs.wmark_high, ks.checks_passed, ks.oob_caught,
                               ks.uaf_caught, ks.double_free_caught, ks.quarantined, bs.free_blocks[0],
                               bs.free_blocks[1], bs.free_blocks[2], bs.free_blocks[3], bs.free_blocks[4],
                               bs.free_blocks[5], bs.free_blocks[6], bs.free_blocks[7], bs.free_blocks[8],
                               bs.free_blocks[9], bs.free_blocks[10]);
    } else if (kind == ProcEntryKind::MINIOS_FS_PROCFS_CGROUPS_KIND) {
        total = proc::container::format_proc_cgroups(tmp, MINIOS_FS_PROCFS_BUFFER_BYTES);
    }

    // ksnprintf 的容量包含末尾零，read 只返回正文。
    return total < MINIOS_FS_PROCFS_BUFFER_BYTES ? total : MINIOS_FS_PROCFS_BUFFER_BYTES - 1;
}

isize proc_read(File* file, void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    sync::IrqLockGuard io(file->inode->io_lock);
    auto* snapshot = static_cast<Snapshot*>(file->priv);
    if (!snapshot) {
        snapshot = new Snapshot();
        if (!snapshot) {
            return -1;
        }
        file->priv = snapshot;
    }
    if (!file->offset || !snapshot->size) {
        const auto kind = proc_key_kind(file->inode);
        snapshot->size = render_snapshot(kind, snapshot->bytes, proc_key_pid(file->inode));
    }
    if (file->offset >= snapshot->size) {
        return 0;
    }
    const auto available = snapshot->size - file->offset;
    const auto count = len < available ? len : available;
    memcpy(buf, snapshot->bytes + file->offset, count);
    file->offset += count;
    return static_cast<isize>(count);
}

void proc_close(File* file) {
    delete static_cast<Snapshot*>(file->priv);
}

const FileOps MINIOS_FS_PROCFS_FILE_OPS = {
    .read = proc_read,
    .write = nullptr,
    .poll = nullptr,
    .sync = nullptr,
    .close = proc_close,
};

extern const InodeOps MINIOS_FS_PROCFS_PID_DIR_INODE_OPS;

Inode* make_proc_file(Superblock* sb, u64 ino_num, ProcEntryKind kind, u32 pid = 0) {
    auto* const ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    ino->mode = MINIOS_FS_MODE_REGULAR_DEFAULT;
    ino->sb = sb;
    ino->fops = &MINIOS_FS_PROCFS_FILE_OPS;
    ino->fs_priv = reinterpret_cast<void*>(proc_key(kind, pid));
    ino->init_lists();
    return ino;
}

Inode* make_proc_pid_dir(Superblock* sb, u64 ino_num, u32 pid) {
    auto* const ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    ino->mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    ino->sb = sb;
    ino->iops = &MINIOS_FS_PROCFS_PID_DIR_INODE_OPS;
    ino->fs_priv = reinterpret_cast<void*>(proc_key(ProcEntryKind::MINIOS_FS_PROCFS_PID_DIR_KIND, pid));
    ino->init_lists();
    return ino;
}

Inode* g_proc_meminfo = nullptr;
Inode* g_proc_stat = nullptr;
Inode* g_proc_mounts = nullptr;
Inode* g_proc_vmstat = nullptr;
Inode* g_proc_cgroups = nullptr;

lib::Atomic<u64> g_proc_next_ino{200};

bool parse_pid(const char* text, u32& out) {
    if (!text || !text[0]) {
        return false;
    }
    u64 value = 0;
    for (const char* p = text; *p; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        value = value * 10 + static_cast<u64>(*p - '0');
        if (value > UINT32_MAX) {
            return false;
        }
    }
    if (!value) {
        return false;
    }
    out = static_cast<u32>(value);
    return true;
}

LookupResult proc_lookup(Inode* dir, const char* name, Inode*) {
    if (strcmp(name, "meminfo") == 0) {
        return {g_proc_meminfo};
    }
    if (strcmp(name, "stat") == 0) {
        return {g_proc_stat};
    }
    if (strcmp(name, "mounts") == 0) {
        return {g_proc_mounts};
    }
    if (strcmp(name, "vmstat") == 0) {
        return {g_proc_vmstat};
    }
    if (strcmp(name, "cgroups") == 0) {
        return {g_proc_cgroups};
    }
    if (strcmp(name, "self") == 0) {
        auto* const inode = make_proc_pid_dir(dir->sb, g_proc_next_ino.fetch_add(1), 0);
        return {inode};
    }
    u32 pid = 0;
    if (!parse_pid(name, pid)) {
        return {};
    }
    if (!status_task_exists(pid)) {
        return {};
    }
    auto* const inode = make_proc_pid_dir(dir->sb, g_proc_next_ino.fetch_add(1), pid);
    return {inode};
}

struct ProcPidList {
    u32 pids[MINIOS_FS_PROCFS_PID_ENTRY_LIMIT]{};
    usize count = 0;
    const proc::PidNamespace* pid_ns = nullptr;
};

void collect_proc_pid(sched::Task* task, void* raw) {
    auto& list = *static_cast<ProcPidList*>(raw);
    if (!task) {
        return;
    }
    if (task->pid_ns != list.pid_ns) {
        return;
    }
    const auto pid = task->visible_pid();
    if (!pid) {
        return;
    }
    for (usize i = 0; i < list.count; ++i) {
        if (list.pids[i] == pid) {
            return;
        }
    }
    if (list.count < MINIOS_FS_PROCFS_PID_ENTRY_LIMIT) {
        list.pids[list.count++] = pid;
    }
}

usize format_pid_name(char* out, u32 pid) {
    char digits[16]{};
    usize count = 0;
    auto value = pid;
    do {
        digits[count++] = static_cast<char>('0' + value % 10);
        value /= 10;
    } while (value);
    for (usize i = 0; i < count; ++i) {
        out[i] = digits[count - 1 - i];
    }
    out[count] = '\0';
    return count;
}

LookupResult proc_pid_lookup(Inode* dir, const char* name, Inode*) {
    if (strcmp(name, "status") != 0) {
        return {};
    }
    const auto pid = proc_key_pid(dir);
    if (pid != 0 && !status_task_exists(pid)) {
        return {};
    }
    auto* const inode =
        make_proc_file(dir->sb, g_proc_next_ino.fetch_add(1), ProcEntryKind::MINIOS_FS_PROCFS_STATUS_KIND, pid);
    return {inode};
}

isize proc_pid_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    if (skip || !max_entries) {
        return 0;
    }
    memset(&out[0], 0, sizeof(out[0]));
    memcpy(out[0].name, "status", sizeof("status"));
    out[0].ino = 300;
    out[0].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    out[0].size = 0;
    return 1;
}

const InodeOps MINIOS_FS_PROCFS_PID_DIR_INODE_OPS = {
    .lookup = proc_pid_lookup,
    .readdir = proc_pid_readdir,
};

isize proc_readdir(Inode*, DirEntryInfo* out, usize max_entries, usize skip) {
    const char* const names[MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT] = {"meminfo", "stat",    "mounts",
                                                                    "vmstat",  "cgroups", "self"};
    ProcPidList pids{};
    const auto* const viewer = sched::current();
    pids.pid_ns = viewer ? viewer->pid_ns : nullptr;
    sched::for_each_task(collect_proc_pid, &pids);
    const auto total = MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT + pids.count;
    if (skip >= total) {
        return 0;
    }
    const auto available = total - skip;
    const auto n = max_entries < available ? max_entries : available;
    for (usize i = 0; i < n; ++i) {
        memset(&out[i], 0, sizeof(out[i]));
        const auto index = skip + i;
        if (index < MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT) {
            const auto* const name = names[index];
            memcpy(out[i].name, name, strlen(name) + 1);
            out[i].ino = 100 + index;
            out[i].type = index == MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT - 1 ? InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE
                                                                           : InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
        } else {
            const auto pid = pids.pids[index - MINIOS_FS_PROCFS_STATIC_ENTRY_COUNT];
            (void)format_pid_name(out[i].name, pid);
            out[i].ino = 1000 + pid;
            out[i].type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
        }
        out[i].size = 0;
    }
    return n;
}

const InodeOps MINIOS_FS_PROCFS_DIR_INODE_OPS = {
    .lookup = proc_lookup,
    .readdir = proc_readdir,
};

}  // namespace

Superblock* create_procfs() {
    if (g_proc_meminfo) {
        return nullptr;
    }
    lib::ScopedOwner<Superblock> sb(new Superblock());
    lib::ScopedOwner<Inode> root_ino(new Inode());
    lib::ScopedOwner<Dentry> root_d(new Dentry());
    if (!sb) {
        return nullptr;
    }
    if (!root_ino || !root_d) {
        return nullptr;
    }
    memcpy(sb->fs_type, "procfs", sizeof("procfs"));
    lib::ScopedOwner<Inode> meminfo(make_proc_file(sb.get(), 100, ProcEntryKind::MINIOS_FS_PROCFS_MEM_INFO_KIND));
    if (!meminfo) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> stat(make_proc_file(sb.get(), 101, ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND));
    if (!stat) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> mounts(make_proc_file(sb.get(), 102, ProcEntryKind::MINIOS_FS_PROCFS_MOUNTS_KIND));
    if (!mounts) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> vmstat(make_proc_file(sb.get(), 103, ProcEntryKind::MINIOS_FS_PROCFS_VM_STAT_KIND));
    if (!vmstat) {
        return nullptr;
    }
    lib::ScopedOwner<Inode> cgroups(make_proc_file(sb.get(), 104, ProcEntryKind::MINIOS_FS_PROCFS_CGROUPS_KIND));
    if (!cgroups) {
        return nullptr;
    }
    g_proc_meminfo = meminfo.release();
    g_proc_stat = stat.release();
    g_proc_mounts = mounts.release();
    g_proc_vmstat = vmstat.release();
    g_proc_cgroups = cgroups.release();
    root_ino->ino = 99;
    root_ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    root_ino->mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    root_ino->sb = sb.get();
    root_ino->iops = &MINIOS_FS_PROCFS_DIR_INODE_OPS;
    root_ino->init_lists();

    strncpy(root_d->name, "proc", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino.release(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d.release();
    return sb.release();
}

}  // namespace fs
