#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/kasan.hpp>
#include <mm/slub.hpp>
#include <mm/vmscan.hpp>
#include <proc/container.hpp>
#include <sched/sched.hpp>

namespace fs {

namespace {

enum class ProcEntryKind : u8 {
    MINIOS_FS_PROCFS_ROOT_KIND = 0,
    MINIOS_FS_PROCFS_MEM_INFO_KIND = 1,
    MINIOS_FS_PROCFS_STAT_KIND = 2,
    MINIOS_FS_PROCFS_MOUNTS_KIND = 3,
    MINIOS_FS_PROCFS_VM_STAT_KIND = 4,
    MINIOS_FS_PROCFS_CGROUPS_KIND = 5
};

isize proc_read(File* file, void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    auto kind = static_cast<ProcEntryKind>(reinterpret_cast<usize>(file->inode->fs_priv));

    constexpr usize MINIOS_FS_PROCFS_BUFFER_BYTES = 1536;
    char* tmp = new char[MINIOS_FS_PROCFS_BUFFER_BYTES];
    if (!tmp) {
        return -1;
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

    if (file->offset >= total) {
        delete[] tmp;
        return 0;
    }
    usize avail = total - static_cast<usize>(file->offset);
    usize n = len < avail ? len : avail;
    memcpy(buf, tmp + file->offset, n);
    delete[] tmp;
    file->offset += n;
    return static_cast<isize>(n);
}

const FileOps MINIOS_FS_PROCFS_FILE_OPS = {
    .read = proc_read,
    .write = nullptr,
    .poll = nullptr,
    .sync = nullptr,
    .close = nullptr,
};

Inode* make_proc_file(Superblock* sb, u64 ino_num, ProcEntryKind kind) {
    auto* ino = new Inode();
    ino->ino = ino_num;
    ino->type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    ino->sb = sb;
    ino->fops = &MINIOS_FS_PROCFS_FILE_OPS;
    ino->fs_priv = reinterpret_cast<void*>(static_cast<usize>(kind));
    ino->init_lists();
    return ino;
}

Inode* g_proc_meminfo = nullptr;
Inode* g_proc_stat = nullptr;
Inode* g_proc_mounts = nullptr;
Inode* g_proc_vmstat = nullptr;
Inode* g_proc_cgroups = nullptr;

LookupResult proc_lookup(Inode* dir, const char* name) {
    (void)dir;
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
    return {};
}

usize proc_readdir(Inode*, DirEntryInfo* out, usize max_entries) {
    const char* names[5] = {"meminfo", "stat", "mounts", "vmstat", "cgroups"};
    usize n = max_entries < 5 ? max_entries : 5;
    for (usize i = 0; i < n; ++i) {
        strncpy(out[i].name, names[i], sizeof(out[i].name) - 1);
        out[i].ino = 100 + i;
        out[i].type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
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
    auto* sb = new Superblock();
    strncpy(sb->fs_type, "procfs", sizeof(sb->fs_type) - 1);

    g_proc_meminfo = make_proc_file(sb, 100, ProcEntryKind::MINIOS_FS_PROCFS_MEM_INFO_KIND);
    g_proc_stat = make_proc_file(sb, 101, ProcEntryKind::MINIOS_FS_PROCFS_STAT_KIND);
    g_proc_mounts = make_proc_file(sb, 102, ProcEntryKind::MINIOS_FS_PROCFS_MOUNTS_KIND);
    g_proc_vmstat = make_proc_file(sb, 103, ProcEntryKind::MINIOS_FS_PROCFS_VM_STAT_KIND);
    g_proc_cgroups = make_proc_file(sb, 104, ProcEntryKind::MINIOS_FS_PROCFS_CGROUPS_KIND);

    auto* root_ino = new Inode();
    root_ino->ino = 99;
    root_ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    root_ino->sb = sb;
    root_ino->iops = &MINIOS_FS_PROCFS_DIR_INODE_OPS;
    root_ino->init_lists();

    auto* root_d = new Dentry();
    strncpy(root_d->name, "proc", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d;
    return sb;
}

}  // namespace fs
