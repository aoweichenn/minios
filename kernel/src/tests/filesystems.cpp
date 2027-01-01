#include <abi/limits.hpp>
#include <arch/address.hpp>
#include <arch/csr.hpp>
#include <arch/smp.hpp>
#include <drivers/virtio.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/cowfs.hpp>
#include <fs/detail/minifs_layout.hpp>
#include <fs/journal.hpp>
#include <fs/keyring.hpp>
#include <fs/page_cache.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <mm/slub.hpp>
#include <mm/vma.hpp>
#include <proc/container.hpp>
#include <proc/detail/calls.hpp>
#include <proc/ipc.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::fs;
using enum abi::PublishResult;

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
    const auto prefix_length = strlen(MINIOS_FS_TEST_PATH_PREFIX);
    memcpy(path, MINIOS_FS_TEST_PATH_PREFIX, prefix_length);
    memset(path + MINIOS_FS_TEST_NAME_START, 'x', MINIOS_FS_TEST_NAME_LENGTH);
    auto* file = open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK);
    KASSERT(file, "无法创建长名称文件");
    const auto located = path_lookup(path);
    KASSERT(located, "无法创建 255 字节文件名或 4095 字节路径");
    path[MINIOS_FS_TEST_PATH_BYTES - 1] = '/';
    KASSERT(!path_lookup(path), "不应截断超长路径");
    path[MINIOS_FS_TEST_PATH_BYTES - 1] = '\0';
    KASSERT(unlink(path), "无法删除长名称文件");
    memset(path + prefix_length, 'x', MINIOS_FS_TEST_NAME_LENGTH + 1);
    path[prefix_length + MINIOS_FS_TEST_NAME_LENGTH + 1] = '\0';
    KASSERT(!open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK), "超长文件名应被拒绝");
    delete[] path;

    auto* table = new FdTable();
    KASSERT(table, "首个描述符应为 0");
    KASSERT(table->alloc_fd(file) == 0, "首个描述符应为 0");
    for (i32 i = 1; i < MINIOS_FS_TEST_EXPECTED_FDS; ++i) {
        KASSERT(table->dup(0) == i, "描述符提前耗尽");
    }
    KASSERT(table->dup(0) < 0, "描述符越界");
    KASSERT(table->dup2(0, MINIOS_FS_TEST_EXPECTED_FDS) < 0, "描述符越界");
    KASSERT(table->set_limit(2048), "fd grow");
    KASSERT(table->dup(0) == 1024, "fd grow");
    KASSERT(table->dup2(0, 2047) == 2047, "fd grow");
    KASSERT(!table->set_limit(FdTable::MINIOS_FS_FD_HARD_LIMIT + 1), "fd rollback");
    KASSERT(table->limit() == 2048, "fd rollback");
    KASSERT(table->dup2(0, 2048) < 0, "fd rollback");
    KASSERT(table->set_limit(1024), "fd lower");
    KASSERT(table->get(2047) == file, "fd lower");
    KASSERT(table->dup(0) < 0, "fd lower");
    auto* const child = table->clone();
    KASSERT(child, "fd clone");
    KASSERT(child->limit() == 1024, "fd clone");
    KASSERT(child->get(2047) == file, "fd clone");
    delete child;
    KASSERT(table->close(1024), "fd close high");
    KASSERT(table->close(2047), "fd close high");
    lib::kprintf("[limits] fd grow 2048 + rollback: PASS\n");
    constexpr i32 MINIOS_FS_TEST_FD_HOLE = 63;
    KASSERT(table->close(MINIOS_FS_TEST_FD_HOLE), "低号描述符未复用");
    KASSERT(table->dup(0) == MINIOS_FS_TEST_FD_HOLE, "低号描述符未复用");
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
    const auto dropped = page_cache::invalidate_inode(file->inode);
    KASSERT(dropped, "expected cold cache");
    u8 got = 0;
    file->offset = MINIOS_FS_TEST_FILE_OFFSET;
    KASSERT(read(file, &got, 1) == 1, "末页写回失败");
    KASSERT(got == MINIOS_FS_TEST_TAG_BYTE, "末页写回失败");
    file->offset = (MINIOS_FS_TEST_PAGE_COUNT - 1) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(read(file, &got, 1) == 1, "第 65 页写回失败");
    KASSERT(got == MINIOS_FS_TEST_TAG_BYTE, "第 65 页写回失败");
    file->offset = MINIOS_FS_TEST_PAGE_COUNT * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(read(file, &got, 1) == 1, "文件空洞未填零");
    KASSERT(got == 0, "文件空洞未填零");
    const auto truncated = file->inode->iops->truncate(file->inode, 0);
    KASSERT(truncated, "tmpfs truncate failed");
    close(file);
    KASSERT(unlink(MINIOS_FS_TEST_FILE_PATH), "删除临时文件失败");
    lib::kprintf("[limits] tmpfs sparse 1 GiB + sync: PASS\n");
}

static void test_shm_mapping_lifetime() {
    constexpr usize MINIOS_FS_TEST_SHM_MAPPING_PAGES = 3;
    constexpr usize MINIOS_FS_TEST_SHM_MAPPING_BYTES = MINIOS_FS_TEST_SHM_MAPPING_PAGES * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    constexpr u32 MINIOS_FS_TEST_SHM_MAPPING_RW = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_WRITE_MASK;
    lib::ScopedOwner<proc::IpcNamespace, proc::ipc::put> ns(proc::ipc::clone(nullptr, nullptr));
    lib::ScopedOwner<mm::MmStruct, mm::mm_put> space(mm::mm_create());
    KASSERT(ns && space, "shared memory lifetime setup");
    auto& slot = ns->shm_segments[0];
    slot.file = open_temporary();
    KASSERT(slot.file, "missing shared memory file");
    slot.used = true;
    slot.owner = ns.get();
    slot.file->inode->size = MINIOS_FS_TEST_SHM_MAPPING_BYTES;
    slot.file->inode->shm_segment = true;
    slot.file->inode->shm_owner = &slot;
    slot.pending_attaches = 1;
    slot.removed = true;
    KASSERT(!slot.retire_locked(), "retired a pending attachment");
    const auto base = mm::mm_mmap_file(space.get(), slot.file, 0, MINIOS_FS_TEST_SHM_MAPPING_BYTES,
                                       MINIOS_FS_TEST_SHM_MAPPING_RW, true);
    slot.pending_attaches = 0;
    KASSERT(base && slot.attachments == 1, "missing initial attachment");
    const auto middle = base + mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(mm::mm_mprotect(space.get(), middle, mm::MINIOS_MM_PAGE_SIZE_BYTES, mm::MINIOS_MM_VMA_READ_MASK),
            "split shared memory");
    KASSERT(slot.attachments == MINIOS_FS_TEST_SHM_MAPPING_PAGES, "missing split attachments");
    KASSERT(mm::mm_mprotect(space.get(), middle, mm::MINIOS_MM_PAGE_SIZE_BYTES, MINIOS_FS_TEST_SHM_MAPPING_RW),
            "merge shared memory");
    KASSERT(slot.attachments == 1, "unbalanced merge");
    space->live_processes.fetch_add(1);
    mm::mm_leave_process(*space);
    KASSERT(slot.used && slot.attachments == 1, "shared mm detached too early");
    mm::mm_leave_process(*space);
    KASSERT(!slot.used && ns->refs.load() == 1, "final detach retained the slot or namespace");
}

static void test_shm_resident_pages() {
    constexpr usize MINIOS_FS_TEST_SHM_LAST_INDEX = 63;
    constexpr usize MINIOS_FS_TEST_SHM_RESIDENT_COUNT = 2;
    lib::ScopedOwner<File, close> file(open_temporary());
    KASSERT(file, "shared memory backing file");
    auto& inode = *file->inode;
    inode.shm_segment = true;
    inode.size = (MINIOS_FS_TEST_SHM_LAST_INDEX + 1) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(!shm_resident_pages(inode), "sparse shared memory counted as resident");
    auto* const tail = page_cache::get_page(&inode, MINIOS_FS_TEST_SHM_LAST_INDEX);
    KASSERT(tail, "last shared offset");
    page_cache::mark_dirty(tail);
    page_cache::release_page(tail);
    KASSERT(shm_resident_pages(inode) == 1, "missing last cached offset");
    KASSERT(page_cache::sync_inode(&inode), "persist shared offset");
    KASSERT(shm_resident_pages(inode) == 1, "cache and backing counted twice");
    auto* const head = page_cache::get_page(&inode, 0);
    KASSERT(head, "first shared offset");
    page_cache::release_page(head);
    KASSERT(shm_resident_pages(inode) == MINIOS_FS_TEST_SHM_RESIDENT_COUNT, "missing disjoint offset");
    KASSERT(page_cache::invalidate_inode(&inode), "discard shared cache");
    KASSERT(shm_resident_pages(inode) == 1, "lost backing-only page");
}

static void test_shm_reclaim_lock() {
    constexpr u64 MINIOS_FS_TEST_SHM_CACHE_PAIR = 3;
    lib::ScopedOwner<File, close> file(open_temporary());
    KASSERT(file, "locked shared memory backing file");
    auto& inode = *file->inode;
    inode.shm_segment = true;
    inode.size = mm::MINIOS_MM_PAGE_SIZE_BYTES + mm::MINIOS_MM_PAGE_SIZE_BYTES;
    auto* const dirty = page_cache::get_page(&inode, 0);
    KASSERT(dirty, "missing shared page before lock");
    page_cache::mark_dirty(dirty);
    page_cache::set_shm_locked(inode, true);
    page_cache::release_page(dirty);
    auto* const clean = page_cache::get_page(&inode, 1);
    KASSERT(clean, "missing shared page after lock");
    page_cache::release_page(clean);
    page_cache::shrink_lru(0);
    KASSERT(page_cache::cached_offset_mask(inode) == MINIOS_FS_TEST_SHM_CACHE_PAIR, "locked shared page reclaimed");
    KASSERT(page_cache::sync_inode(&inode), "locked shared memory writeback");
    KASSERT(!page_cache::invalidate_inode(&inode), "locked shared memory invalidated");
    auto& flusher = sched::current()->io_flusher;
    const auto saved = flusher;
    flusher = true;
    page_cache::shrink_lru(0);
    flusher = saved;
    KASSERT(page_cache::cached_offset_mask(inode) == MINIOS_FS_TEST_SHM_CACHE_PAIR, "flusher reclaimed locked pages");
    page_cache::set_shm_locked(inode, false);
    page_cache::shrink_lru(0);
    KASSERT(!page_cache::cached_offset_mask(inode), "unlocked shared pages still pinned");
}

static void test_shm_lock_during_writeback() {
    Inode node{};
    node.init_lists();
    node.shm_segment = true;
    node.size = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    InodeOps ops{};
    ops.write_page = [](Inode* inode, u64, const void*) {
        page_cache::set_shm_locked(*inode, true);
        return true;
    };
    node.iops = &ops;
    auto* const page = page_cache::get_page(&node, 0);
    KASSERT(page, "missing shared page for writeback");
    page_cache::mark_dirty(page);
    page_cache::release_page(page);
    page_cache::shrink_lru(0);
    KASSERT(node.shm_locked && page_cache::cached_offset_mask(node) == 1, "eviction raced shared memory lock");
    page_cache::set_shm_locked(node, false);
    KASSERT(page_cache::invalidate_inode(&node), "completed writeback did not leave a clean page");
}

static void test_page_cache_sparse_index() {
    page_cache::shrink_lru(0);
    Inode node{};
    node.init_lists();
    node.max_bytes = ~0ULL;
    node.size = 1ULL << 40;
    InodeOps ops{};
    ops.read_page = [](Inode*, u64 index, void* dst) {
        memset(dst, static_cast<u8>(index & 0xFFU), mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    };
    node.iops = &ops;
    constexpr u64 MINIOS_FS_TEST_SPARSE_KEYS[] = {0, 1, 63, 64, 4095, 4096, 1ULL << 32};
    constexpr usize MINIOS_FS_TEST_SPARSE_COUNT =
        sizeof(MINIOS_FS_TEST_SPARSE_KEYS) / sizeof(MINIOS_FS_TEST_SPARSE_KEYS[0]);
    CachedPage* cached[MINIOS_FS_TEST_SPARSE_COUNT]{};
    for (usize i = 0; i < MINIOS_FS_TEST_SPARSE_COUNT; ++i) {
        FileError failure = FileError::MINIOS_FS_ERROR_NONE_CODE;
        auto* const page = page_cache::get_page(&node, MINIOS_FS_TEST_SPARSE_KEYS[i], &failure);
        KASSERT(page != nullptr, "sparse page cache miss failed");
        KASSERT(page->page_index == MINIOS_FS_TEST_SPARSE_KEYS[i], "page cache index mismatch");
        cached[i] = page;
    }
    for (usize i = 0; i < MINIOS_FS_TEST_SPARSE_COUNT; ++i) {
        auto* const page = page_cache::get_page(&node, MINIOS_FS_TEST_SPARSE_KEYS[i]);
        KASSERT(page == cached[i], "sparse page cache lookup mismatch");
        page_cache::release_page(page);
        page_cache::release_page(cached[i]);
    }
#ifdef MINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
    const auto live_before = mm::slub::stats().live_objects;
    const auto free_before = mm::buddy::stats().free_pages;
    auto& fault = sched::current()->heap_fault;
    fault.remaining = 2;
    FileError failure = FileError::MINIOS_FS_ERROR_NONE_CODE;
    auto* const failed = page_cache::get_page(&node, 1ULL << 34, &failure);
    fault.remaining = 0;
    KASSERT(failed == nullptr, "radix tree allocation failure published a page");
    KASSERT(failure == FileError::MINIOS_FS_ERROR_MEMORY_CODE, "radix tree allocation failure error");
    KASSERT(mm::slub::stats().live_objects == live_before, "radix tree failure leaked heap objects");
    KASSERT(mm::buddy::stats().free_pages == free_before, "radix tree failure leaked pages");
#endif
#endif
    KASSERT(page_cache::invalidate_inode(&node), "sparse cache invalidation failed");
    KASSERT(node.cached_pages.empty(), "sparse cache retained pages after invalidation");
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
    auto* page = page_cache::get_page(&node, 0);
    KASSERT(page, "dirty retry allocation");
    *arch::direct_ptr<u8>(page->data_pa) = 0x5a;
    page_cache::mark_dirty(page);
    page_cache::release_page(page);
    const auto dirty = page_cache::stats().dirty_pages;
    page_cache::shrink_lru(0);
    KASSERT(!node.cached_pages.empty() && page_cache::stats().dirty_pages == dirty,
            "dirty data lost after failed eviction");
    File file{};
    file.inode = &node;
    file.fops = &MINIOS_FS_CACHE_FILE_OPS;
    const auto failed = fsync(&file);
    KASSERT(!failed, "persistent writeback failure reported success");
    const auto invalidated = page_cache::invalidate_inode(&node);
    KASSERT(!invalidated && !node.cached_pages.empty(), "ordinary invalidation discarded failed writeback");
    node.size = 1;
    const auto retried = fsync(&file);
    KASSERT(retried, "synchronous writeback failure reported twice");
    const auto evicted = page_cache::shrink_lru(0);
    KASSERT(evicted && node.cached_pages.empty(), "dirty retry failed");
    lib::kprintf("[storage] dirty retry: PASS\n");
}

static void test_read_failure_not_cached() {
    page_cache::shrink_lru(0);
    Inode node{};
    node.init_lists();
    node.size = 1;
    InodeOps ops{};
    node.iops = &ops;
    ops.read_page = [](Inode*, u64, void*) { return false; };
    File file{};
    file.inode = &node;
    file.fops = &MINIOS_FS_CACHE_FILE_OPS;
    constexpr u8 MINIOS_FS_TEST_SENTINEL_BYTE = 0xcc;
    u8 value = MINIOS_FS_TEST_SENTINEL_BYTE;
    const auto failed = read(&file, &value, 1);
    KASSERT(failed < 0, "read failure must return error");
    KASSERT(file.offset == 0, "read failure must not advance offset");
    KASSERT(value == MINIOS_FS_TEST_SENTINEL_BYTE, "read failure must not modify buffer");
    KASSERT(node.cached_pages.empty(), "read failure must not populate page cache");

    constexpr u8 MINIOS_FS_TEST_RECOVERED_BYTE = 0x5a;
    ops.read_page = [](Inode*, u64, void* dst) {
        memset(dst, MINIOS_FS_TEST_RECOVERED_BYTE, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    };
    value = MINIOS_FS_TEST_SENTINEL_BYTE;
    const auto retried = read(&file, &value, 1);
    KASSERT(retried == 1, "retry after read failure must succeed");
    KASSERT(value == MINIOS_FS_TEST_RECOVERED_BYTE, "retry must read backing data");
    auto* const pinned = page_cache::get_page(&node, 0);
    KASSERT(pinned, "pin retry page");
    const auto busy = page_cache::invalidate_inode(&node);
    KASSERT(!busy && !pinned->invalidated, "borrowed page invalidated");
    page_cache::release_page(pinned);
    const auto dropped = page_cache::invalidate_inode(&node);
    KASSERT(dropped, "expected cold cache");
    lib::kprintf("[storage] read failure propagation: PASS\n");
}

static void test_unlink_directory_rules() {
    constexpr char MINIOS_FS_TEST_DIR_PATH[] = "/tmp/review_dir_rule";
    constexpr char MINIOS_FS_TEST_CHILD_PATH[] = "/tmp/review_dir_rule/child";
    constexpr char MINIOS_FS_TEST_CHILD_TEXT[] = "kept";
    const auto created = mkdir(MINIOS_FS_TEST_DIR_PATH);
    KASSERT(created, "create directory rule fixture");
    File* child = open(MINIOS_FS_TEST_CHILD_PATH,
                       MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(child != nullptr, "create directory child");
    const auto written = write(child, MINIOS_FS_TEST_CHILD_TEXT, strlen(MINIOS_FS_TEST_CHILD_TEXT));
    KASSERT(written == static_cast<isize>(strlen(MINIOS_FS_TEST_CHILD_TEXT)), "write directory child");
    close(child);
    const auto removed_nonempty = unlink(MINIOS_FS_TEST_DIR_PATH);
    KASSERT(!removed_nonempty, "non-empty directory must not unlink");
    const auto kept_parent = path_lookup(MINIOS_FS_TEST_DIR_PATH);
    KASSERT(kept_parent != nullptr, "directory kept after rejected unlink");
    const auto kept_child = path_lookup(MINIOS_FS_TEST_CHILD_PATH);
    KASSERT(kept_child != nullptr, "child kept after rejected unlink");
    const auto removed_child = unlink(MINIOS_FS_TEST_CHILD_PATH);
    KASSERT(removed_child, "remove directory child");
    const auto removed_parent = unlink(MINIOS_FS_TEST_DIR_PATH);
    KASSERT(removed_parent, "remove empty directory");
    const auto remaining = path_lookup(MINIOS_FS_TEST_DIR_PATH);
    KASSERT(remaining == nullptr, "directory removed after unlink");
    lib::kprintf("[storage] unlink directory rules: PASS\n");
}

static void test_tmpfs_reclaim() {
    constexpr char MINIOS_FS_TEST_RECYCLE_PATH[] = "/tmp/review_recycle";
    constexpr usize MINIOS_FS_TEST_RECYCLE_ROUNDS = 8;
    constexpr u8 MINIOS_FS_TEST_RECYCLE_BYTE = 0x5a;
    auto round = [&]() {
        File* file = open(MINIOS_FS_TEST_RECYCLE_PATH,
                          MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
        KASSERT(file != nullptr, "create recycle file");
        const u8 value = MINIOS_FS_TEST_RECYCLE_BYTE;
        const auto written = write(file, &value, 1);
        KASSERT(written == 1, "write recycle file");
        const auto synced = fsync(file);
        KASSERT(synced, "sync recycle file");
        close(file);
        const auto removed = unlink(MINIOS_FS_TEST_RECYCLE_PATH);
        KASSERT(removed, "unlink recycle file");
    };
    round();
    page_cache::shrink_lru(0);
    const auto free_before = mm::buddy::stats().free_pages;
    const auto live_before = mm::slub::stats().live_objects;
    for (usize i = 0; i < MINIOS_FS_TEST_RECYCLE_ROUNDS; ++i) {
        round();
    }
    page_cache::shrink_lru(0);
    KASSERT(mm::buddy::stats().free_pages == free_before, "tmpfs unlink leaked pages");
    KASSERT(mm::slub::stats().live_objects == live_before, "tmpfs unlink leaked inodes");
    lib::kprintf("[storage] tmpfs unlink reclaim: PASS\n");
}

static void test_minifs_lifecycle() {
    constexpr char MINIOS_FS_TEST_OLD_PATH[] = "/mnt/review_reuse_old";
    constexpr char MINIOS_FS_TEST_NEW_PATH[] = "/mnt/review_reuse_new";
    constexpr char MINIOS_FS_TEST_OLD_TEXT[] = "old-content";
    constexpr char MINIOS_FS_TEST_NEW_TEXT[] = "fresh";
    constexpr char MINIOS_FS_TEST_FAILED_PATH[] = "/mnt/review_failed_create";
    File* old_file = open(MINIOS_FS_TEST_OLD_PATH,
                          MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(old_file != nullptr, "create minifs reuse old");
    const auto old_written = write(old_file, MINIOS_FS_TEST_OLD_TEXT, strlen(MINIOS_FS_TEST_OLD_TEXT));
    KASSERT(old_written == static_cast<isize>(strlen(MINIOS_FS_TEST_OLD_TEXT)), "write minifs reuse old");
    const auto old_synced = fsync(old_file);
    KASSERT(old_synced, "sync minifs reuse old");
    close(old_file);
    const auto old_removed = unlink(MINIOS_FS_TEST_OLD_PATH);
    KASSERT(old_removed, "unlink minifs reuse old");

    File* new_file = open(MINIOS_FS_TEST_NEW_PATH,
                          MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(new_file != nullptr, "create minifs reuse new");
    const auto new_written = write(new_file, MINIOS_FS_TEST_NEW_TEXT, strlen(MINIOS_FS_TEST_NEW_TEXT));
    KASSERT(new_written == static_cast<isize>(strlen(MINIOS_FS_TEST_NEW_TEXT)), "write minifs reuse new");
    const auto new_synced = fsync(new_file);
    KASSERT(new_synced, "sync minifs reuse new");
    close(new_file);
    File* read_back = open(MINIOS_FS_TEST_NEW_PATH, MINIOS_FS_OPEN_RDONLY_MODE);
    KASSERT(read_back != nullptr, "reopen minifs reuse new");
    // 保留已清零的末字节作字符串终止符，多读一字节以发现旧文件残留。
    constexpr usize MINIOS_FS_TEST_CONTENT_BYTES = sizeof(MINIOS_FS_TEST_NEW_TEXT) + 1;
    char content[MINIOS_FS_TEST_CONTENT_BYTES]{};
    const auto bytes = read(read_back, content, sizeof(content) - 1);
    KASSERT(bytes == static_cast<isize>(strlen(MINIOS_FS_TEST_NEW_TEXT)), "read minifs reuse new");
    close(read_back);
    KASSERT(strcmp(content, MINIOS_FS_TEST_NEW_TEXT) == 0, "reused inode must not expose old data");
    const auto new_removed = unlink(MINIOS_FS_TEST_NEW_PATH);
    KASSERT(new_removed, "cleanup minifs reuse new");

    MiniFsStats before{};
    MiniFsStats after{};
    const auto loaded_before = get_minifs_stats(before);
    KASSERT(loaded_before, "read stats before failed create");
    drivers::virtio_blk::set_crash_after_writes(1);
    File* failed = open(MINIOS_FS_TEST_FAILED_PATH,
                        MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    drivers::virtio_blk::clear_crash_injection();
    KASSERT(failed == nullptr, "create should fail under crash injection");
    const auto loaded_after = get_minifs_stats(after);
    KASSERT(loaded_after, "read stats after failed create");
    KASSERT(after.free_inodes == before.free_inodes, "failed create leaked inode");
    const auto unexpected = path_lookup(MINIOS_FS_TEST_FAILED_PATH);
    KASSERT(unexpected == nullptr, "failed create must not appear");
    lib::kprintf("[storage] minifs inode lifecycle: PASS\n");
}

namespace {
constexpr u32 MINIOS_FS_TEST_NEW_FLAGS = MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK;
constexpr u8 MINIOS_FS_TEST_DISK_BYTE = 0x6d;

void write_disk_byte(File* file, u64 offset) {
    file->offset = offset;
    const auto written = write(file, &MINIOS_FS_TEST_DISK_BYTE, 1);
    KASSERT(written == 1, "写入测试页失败");
    const auto synced = fsync(file);
    KASSERT(synced, "同步测试页失败");
}

void remove_fixture(const char* path) {
    const auto removed = unlink(path);
    KASSERT(removed, "测试目录项回收失败");
}

void test_directory_io() {
    constexpr char MINIOS_FS_TEST_PARENT_PATH[] = "/mnt/check_dir";
    constexpr char MINIOS_FS_TEST_NESTED_PATH[] = "/mnt/check_dir/entry";
    const auto created = mkdir(MINIOS_FS_TEST_PARENT_PATH);
    KASSERT(created, "创建目录失败");
    auto* const child = open(MINIOS_FS_TEST_NESTED_PATH, MINIOS_FS_TEST_NEW_FLAGS);
    KASSERT(child, "创建子项失败");
    close(child);
    DirEntryInfo entry{};
    drivers::virtio_blk::fail_read_once(1);
    const auto failed = readdir(MINIOS_FS_TEST_PARENT_PATH, &entry, 1);
    drivers::virtio_blk::fail_read_once(0);
    KASSERT(failed < 0, "directory read error mistaken for EOF");
    // 命中目录缓存后，依次读取待删目录的 inode 和目录块。
    constexpr u32 MINIOS_FS_TEST_DIRECTORY_READS = 2;
    for (u32 nth = 1; nth <= MINIOS_FS_TEST_DIRECTORY_READS; ++nth) {
        drivers::virtio_blk::fail_read_once(nth);
        const auto removed = unlink(MINIOS_FS_TEST_PARENT_PATH);
        drivers::virtio_blk::fail_read_once(0);
        KASSERT(!removed, "读失败被误判为空目录");
    }
    remove_fixture(MINIOS_FS_TEST_NESTED_PATH);
    remove_fixture(MINIOS_FS_TEST_PARENT_PATH);
}

void test_open_unlink() {
    constexpr char MINIOS_FS_TEST_LIVE_PATH[] = "/mnt/check_held";
    auto* const held = open(MINIOS_FS_TEST_LIVE_PATH, MINIOS_FS_TEST_NEW_FLAGS);
    KASSERT(held, "打开测试文件失败");
    auto* const second = open(MINIOS_FS_TEST_LIVE_PATH);
    KASSERT(second, "同一文件再次打开失败");
    write_disk_byte(held, 0);
    remove_fixture(MINIOS_FS_TEST_LIVE_PATH);
    auto* const fresh = open(MINIOS_FS_TEST_LIVE_PATH, MINIOS_FS_TEST_NEW_FLAGS);
    KASSERT(fresh, "同名重建失败");
    KASSERT(fresh->inode->ino != held->inode->ino, "提前复用了仍打开的 inode");
    KASSERT(held->inode->nlink == 0, "已删除的名字仍占链接数");
    close(second);
    const auto dropped = page_cache::invalidate_inode(held->inode);
    KASSERT(dropped, "expected cold cache");
    held->offset = 0;
    u8 value{};
    const auto bytes = read(held, &value, 1);
    KASSERT(bytes == 1 && value == MINIOS_FS_TEST_DISK_BYTE, "旧句柄无法读回磁盘内容");
    write_disk_byte(held, 1);
    const auto old_number = held->inode->ino;
    // 最后一次 close 没有返回值。第一次回收读盘失败后，下次创建应重试。
    drivers::virtio_blk::fail_read_once(1);
    close(held);
    drivers::virtio_blk::fail_read_once(0);
    constexpr char MINIOS_FS_TEST_RELEASE_PATH[] = "/mnt/check_released";
    auto* const reused = open(MINIOS_FS_TEST_RELEASE_PATH, MINIOS_FS_TEST_NEW_FLAGS);
    KASSERT(reused, "最后关闭后创建文件失败");
    // 这三版分配器都优先取所在组最低的空闲编号。
    KASSERT(reused->inode->ino == old_number, "最后关闭后仍未回收旧 inode");
    close(reused);
    remove_fixture(MINIOS_FS_TEST_RELEASE_PATH);
    KASSERT(fresh->inode->size == 0, "旧句柄写入污染新文件");
    close(fresh);
    remove_fixture(MINIOS_FS_TEST_LIVE_PATH);
}

void test_index_io() {
    constexpr char MINIOS_FS_TEST_INDEX_PATH[] = "/mnt/check_index";
    auto* const file = open(MINIOS_FS_TEST_INDEX_PATH, MINIOS_FS_TEST_NEW_FLAGS);
    KASSERT(file, "创建索引测试文件失败");
    constexpr u64 MINIOS_FS_TEST_SPARSE_STEP = 2 * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const u64 offset = 0;
    for (u64 i = 0; i <= minifs::MINIOS_FS_MINIFS_INLINE_EXTENTS; ++i) {
        write_disk_byte(file, i * MINIOS_FS_TEST_SPARSE_STEP);
    }
    const auto dropped = page_cache::invalidate_inode(file->inode);
    KASSERT(dropped, "expected cold cache");
    file->offset = offset;
    // 第一次读取 inode，第二次读取间接索引或 extent 叶块。
    constexpr u32 MINIOS_FS_TEST_INDEX_READ = 2;
    drivers::virtio_blk::fail_read_once(MINIOS_FS_TEST_INDEX_READ);
    u8 value{};
    const auto failed = read(file, &value, 1);
    drivers::virtio_blk::fail_read_once(0);
    KASSERT(failed < 0 && file->offset == offset, "索引读取错误被当成空洞");
    KASSERT(file->inode->cached_pages.empty(), "错误数据进入缓存");
    const auto bytes = read(file, &value, 1);
    KASSERT(bytes == 1 && value == MINIOS_FS_TEST_DISK_BYTE, "重试没有读到原数据");
    // 未映射的有效页仍须读出零，与读取索引失败区分。
    file->offset = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    value = MINIOS_FS_TEST_DISK_BYTE;
    const auto hole_bytes = read(file, &value, 1);
    KASSERT(hole_bytes == 1 && value == 0, "正常空洞未补零");
    close(file);
    remove_fixture(MINIOS_FS_TEST_INDEX_PATH);
}

// 每填满一个目录块就给其中的文件分配一页，使相邻目录块不能合并成连续区间。
void test_growth_rollback() {
    constexpr char MINIOS_FS_TEST_GROW_DIR[] = "/mnt/check_grow";
    constexpr char MINIOS_FS_TEST_GROW_NAME[] = "/mnt/check_grow/%lu";
    constexpr char MINIOS_FS_TEST_GROW_LAST[] = "/mnt/check_grow/last";
    constexpr usize MINIOS_FS_TEST_GROW_BYTES = 48;
    constexpr usize MINIOS_FS_TEST_GROW_COUNT =
        minifs::MINIOS_FS_MINIFS_INLINE_EXTENTS * minifs::MINIOS_FS_MINIFS_BLOCK_DIRENTS;
    MiniFsStats before{};
    const auto loaded = get_minifs_stats(before);
    KASSERT(loaded, "读取目录扩展前的统计失败");
    // 极小的内存盘可能连填满四个目录块的 inode 都不够。
    if (before.free_inodes < MINIOS_FS_TEST_GROW_COUNT + 2) {
        return;
    }
    const auto created = mkdir(MINIOS_FS_TEST_GROW_DIR);
    KASSERT(created, "目录扩展测试准备失败");
    char path[MINIOS_FS_TEST_GROW_BYTES]{};
    for (usize i = 0; i < MINIOS_FS_TEST_GROW_COUNT; ++i) {
        lib::ksnprintf(path, sizeof(path), MINIOS_FS_TEST_GROW_NAME, i);
        auto* const file = open(path, MINIOS_FS_TEST_NEW_FLAGS);
        KASSERT(file, "目录项插入失败");
        if (i % minifs::MINIOS_FS_MINIFS_BLOCK_DIRENTS == 0) {
            write_disk_byte(file, 0);
        }
        close(file);
    }
    const auto ready = get_minifs_stats(before);
    KASSERT(ready, "无法获取分裂前的统计");
    drivers::virtio_blk::set_crash_after_writes(1);
    auto* const failed = open(MINIOS_FS_TEST_GROW_LAST, MINIOS_FS_TEST_NEW_FLAGS);
    drivers::virtio_blk::clear_crash_injection();
    KASSERT(!failed, "提交失败仍发布了目录项");
    MiniFsStats after{};
    const auto updated = get_minifs_stats(after);
    KASSERT(updated, "无法获取分裂后的统计");
    KASSERT(before.free_blocks == after.free_blocks, "目录扩展回滚遗漏了叶块");
    KASSERT(before.free_inodes == after.free_inodes, "目录扩展回滚遗漏了 inode");
    KASSERT(before.ext_tree_splits == after.ext_tree_splits, "未提交的分裂不应计数");
    auto* const retried = open(MINIOS_FS_TEST_GROW_LAST, MINIOS_FS_TEST_NEW_FLAGS);
    KASSERT(retried, "分裂重试失败");
    close(retried);
    const auto retried_stats = get_minifs_stats(after);
    KASSERT(retried_stats, "读取分裂重试后的统计失败");
    KASSERT(after.ext_tree_splits == before.ext_tree_splits + 1, "测试未触发 extent 分裂");
    remove_fixture(MINIOS_FS_TEST_GROW_LAST);
    for (usize i = 0; i < MINIOS_FS_TEST_GROW_COUNT; ++i) {
        lib::ksnprintf(path, sizeof(path), MINIOS_FS_TEST_GROW_NAME, i);
        remove_fixture(path);
    }
    remove_fixture(MINIOS_FS_TEST_GROW_DIR);
}

}  // namespace

namespace {
constexpr u32 MINIOS_FS_RESIZE_CREATE_FLAGS = MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
constexpr u32 MINIOS_FS_RESIZE_TRUNCATE_FLAGS = MINIOS_FS_OPEN_TRUNCATE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
constexpr char MINIOS_FS_RESIZE_ORIGINAL_TEXT[] = "AAA";
constexpr char MINIOS_FS_RESIZE_OVERWRITE_TEXT[] = "B";
constexpr usize MINIOS_FS_RESIZE_RESULT_BYTES = 8;
constexpr i32 MINIOS_FS_RESIZE_FIRST_FD = 3;
using TestFile = lib::ScopedOwner<File, close>;

void expect_text(File* file, const char* expected, usize size) {
    file->offset = 0;
    char text[MINIOS_FS_RESIZE_RESULT_BYTES]{};
    const auto got = read(file, text, sizeof(text));
    KASSERT(got == static_cast<isize>(size), "unexpected length");
    KASSERT(memcmp(text, expected, size) == 0, "unexpected content");
}

void write_fixture_text(File* file, const char* text) {
    const auto count = write(file, text, strlen(text));
    KASSERT(count == static_cast<isize>(strlen(text)), "review fixture write");
}

constexpr char MINIOS_TEST_APPEND_TARGET_PATH[] = "/tmp/concurrent-append";
constexpr usize MINIOS_TEST_APPEND_WORKER_COUNT = 4;
constexpr usize MINIOS_TEST_APPEND_REPETITION_COUNT = 16;

void append_worker(void* arg) {
    TestFile source(open_temporary());
    KASSERT(source, "append source");
    const auto stored = write(source.get(), arg, 1);
    KASSERT(stored == 1, "append byte");
    for (usize i = 0; i < MINIOS_TEST_APPEND_REPETITION_COUNT; ++i) {
        const auto saved = copy_to_path(source.get(), MINIOS_TEST_APPEND_TARGET_PATH, true);
        KASSERT(saved == MINIOS_ABI_FILE_PUBLISH_COMPLETE, "concurrent append");
        sched::yield();
    }
}

struct ProcDirectoryGate {
    sched::WaitQueueHead waiters;
    lib::Atomic<bool> done{false};
};

void proc_directory_worker(void* context) {
    auto& gate = *static_cast<ProcDirectoryGate*>(context);
    sched::sleep_until(gate.waiters, [&] { return gate.done.load(); });
}

void test_proc_pid_directory() {
    constexpr usize MINIOS_TEST_PROC_DIRECTORY_WORKERS = 65;
    constexpr char MINIOS_TEST_PROC_DIRECTORY_PATH[] = "/proc";
    constexpr char MINIOS_TEST_PROC_DIRECTORY_THREAD[] = "proc-list";
    constexpr char MINIOS_TEST_PROC_DIRECTORY_WAIT[] = "proc-list-wait";
    constexpr char MINIOS_TEST_PROC_DIRECTORY_FORMAT[] = "%u";
    constexpr usize MINIOS_TEST_PROC_DIRECTORY_NAME_BYTES = 16;
    ProcDirectoryGate gate{};
    gate.waiters.init(MINIOS_TEST_PROC_DIRECTORY_WAIT);
    u32 pids[MINIOS_TEST_PROC_DIRECTORY_WORKERS]{};
    for (auto& pid : pids) {
        auto* const worker = sched::kthread_create(MINIOS_TEST_PROC_DIRECTORY_THREAD, proc_directory_worker, &gate);
        KASSERT(worker, "create proc directory worker");
        pid = worker->pid;
    }
    TestFile directory(open(MINIOS_TEST_PROC_DIRECTORY_PATH, MINIOS_FS_OPEN_DIRECTORY_MASK));
    KASSERT(directory, "open proc directory");
    const auto snapshot = snapshot_directory(*directory);
    KASSERT(snapshot == FileError::MINIOS_FS_ERROR_NONE_CODE, "snapshot proc directory");
    usize matched = 0;
    for (usize i = 0; i < directory->directory.count && matched < MINIOS_TEST_PROC_DIRECTORY_WORKERS; ++i) {
        char expected[MINIOS_TEST_PROC_DIRECTORY_NAME_BYTES]{};
        (void)lib::ksnprintf(expected, sizeof(expected), MINIOS_TEST_PROC_DIRECTORY_FORMAT, pids[matched]);
        if (!strcmp(directory->directory.entries[i].name, expected)) {
            ++matched;
        }
    }
    KASSERT(matched == MINIOS_TEST_PROC_DIRECTORY_WORKERS, "proc directory lost or reordered visible PIDs");
    gate.done.store(true);
    gate.waiters.wake_all();
    for (const auto pid : pids) {
        const auto status = sched::wait_pid(pid);
        KASSERT(!status, "reap proc directory worker");
    }
}

void test_concurrent_append() {
    u8 labels[MINIOS_TEST_APPEND_WORKER_COUNT]{};
    u32 workers[MINIOS_TEST_APPEND_WORKER_COUNT]{};
    for (usize i = 0; i < MINIOS_TEST_APPEND_WORKER_COUNT; ++i) {
        labels[i] = static_cast<u8>(i);
        auto* const worker = sched::kthread_create("append", append_worker, &labels[i]);
        KASSERT(worker, "append task");
        workers[i] = worker->pid;
    }
    for (const auto pid : workers) {
        const auto code = sched::wait_pid(pid);
        KASSERT(!code, "append task status");
    }
    TestFile file(open(MINIOS_TEST_APPEND_TARGET_PATH));
    u8 data[MINIOS_TEST_APPEND_WORKER_COUNT * MINIOS_TEST_APPEND_REPETITION_COUNT]{};
    KASSERT(file && file->inode->size == sizeof(data), "lost concurrent append");
    const auto got = read(file.get(), data, sizeof(data));
    KASSERT(got == sizeof(data), "append readback");
    usize counts[MINIOS_TEST_APPEND_WORKER_COUNT]{};
    for (const auto index : data) {
        KASSERT(index < MINIOS_TEST_APPEND_WORKER_COUNT, "corrupt append");
        ++counts[index];
    }
    for (const auto count : counts) {
        KASSERT(count == MINIOS_TEST_APPEND_REPETITION_COUNT, "duplicate append");
    }
    const auto removed = unlink(MINIOS_TEST_APPEND_TARGET_PATH);
    KASSERT(removed, "cleanup append test");
}

void test_append_positions(const char* path) {
    {
        TestFile initial(open(path, MINIOS_FS_RESIZE_CREATE_FLAGS | MINIOS_FS_OPEN_TRUNCATE_MASK));
        KASSERT(initial, "create append fixture");
        write_fixture_text(initial.get(), "abc");
    }
    {
        TestFile file(open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_APPEND_MASK));
        KASSERT(file, "open read-write append");
        char first{};
        const auto got = read(file.get(), &first, 1);
        KASSERT(got == 1 && first == 'a', "append changed initial read position");
        const auto empty = write(file.get(), "x", 0);
        KASSERT(empty == 0 && file->offset == 1, "empty append moved offset");
        write_fixture_text(file.get(), "d");
        KASSERT(file->offset == 4, "append offset did not follow written bytes");
        expect_text(file.get(), "abcd", strlen("abcd"));
    }
    const auto removed = unlink(path);
    KASSERT(removed, "remove append fixture");
}

void test_cow_identity() {
    constexpr char MINIOS_TEST_COW_ORIGINAL_PATH[] = "/cow/original";
    TestFile first(open(MINIOS_TEST_COW_ORIGINAL_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(first, "cow original");
    write_fixture_text(first.get(), "old");
    const auto linked = cowfs::reflink("original", "duplicate");
    KASSERT(linked, "cow reflink");
    TestFile second(open(MINIOS_TEST_COW_ORIGINAL_PATH));
    KASSERT(second && second->inode == first->inode, "reflink split the live inode");
    KASSERT(first->inode->nlink == 1, "reflink detached original");
    first->offset = 0;
    write_fixture_text(first.get(), "expanded");
    const auto end = seek(second.get(), 0, 2);
    KASSERT(end == static_cast<i64>(strlen("expanded")), "stale cow length");
    remove_fixture(MINIOS_TEST_COW_ORIGINAL_PATH);
    expect_text(first.get(), "expanded", strlen("expanded"));
    expect_text(second.get(), "expanded", strlen("expanded"));
    TestFile clone(open("/cow/duplicate"));
    KASSERT(clone, "cow duplicate");
    expect_text(clone.get(), "old", strlen("old"));
    remove_fixture("/cow/duplicate");
}

void test_cow_unlink() {
    constexpr char MINIOS_FS_TEST_DETACHED_PATH[] = "/cow/held";
    TestFile held(open(MINIOS_FS_TEST_DETACHED_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(held, "open detached fixture");
    write_fixture_text(held.get(), "old");
    const auto saved = cowfs::create_snapshot("before-unlink");
    KASSERT(saved, "snapshot before unlink");
    const auto removed = unlink(MINIOS_FS_TEST_DETACHED_PATH);
    KASSERT(removed, "unlink held cow file");
    const auto missing = path_lookup(MINIOS_FS_TEST_DETACHED_PATH);
    KASSERT(!missing, "cow name still visible");
    TestFile replacement(open(MINIOS_FS_TEST_DETACHED_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(replacement && replacement->inode->ino != held->inode->ino, "cow name reused open inode");
    write_fixture_text(replacement.get(), "new");
    write_fixture_text(held.get(), "!");
    expect_text(held.get(), "old!", strlen("old!"));
    const auto trimmed = held->inode->iops->truncate(held->inode, 1);
    KASSERT(trimmed, "truncate detached cow file");
    expect_text(held.get(), "o", 1);
    const auto replaced = replace_contents(replacement.get(), held.get());
    KASSERT(replaced == MINIOS_ABI_FILE_PUBLISH_COMPLETE, "replace detached cow file");
    expect_text(held.get(), "new", strlen("new"));
    write_fixture_text(held.get(), "!");
    expect_text(held.get(), "new!", strlen("new!"));
    expect_text(replacement.get(), "new", strlen("new"));
    char snapshot[4]{};
    const auto bytes = cowfs::read_snapshot_file("before-unlink", "held", snapshot, sizeof(snapshot), 0);
    KASSERT(bytes == 3 && strcmp(snapshot, "old") == 0, "unlink modified cow snapshot");
    const auto cleared = unlink(MINIOS_FS_TEST_DETACHED_PATH);
    KASSERT(cleared, "cleanup cow name");
}

// 单块事务依次写日志头、数据、提交、原位数据、下一序号、空头。
// 各写入点断电后，在同一挂载上重试同步，不能发布半笔事务。
void test_flush_failures(u64 block, u8* before, u8* after, u8* scratch) {
    constexpr u32 MINIOS_TEST_WAL_FLUSH_COUNT = 4;
    for (u32 nth = 1; nth <= MINIOS_TEST_WAL_FLUSH_COUNT; ++nth) {
        const auto seeded = drivers::virtio_blk::write_block(block, before);
        KASSERT(seeded, "flush fixture");
        journal::Transaction tx;
        KASSERT(tx, "flush transaction");
        const auto logged = journal::log_write(block, after);
        KASSERT(logged, "flush data");
        drivers::virtio_blk::fail_flush_once(nth);
        const auto complete = tx.commit();
        KASSERT(!complete, "missed flush failure");
        KASSERT(journal::pending() == (nth > 1), "ambiguous commit rollback");
        const auto replayed = journal::replay();
        KASSERT(replayed >= 0 && !journal::pending(), "flush retry");
        const auto loaded = drivers::virtio_blk::read_block(block, scratch);
        KASSERT(loaded, "flush recovery");
        const auto* expected = nth == 1 ? before : after;
        KASSERT(!memcmp(scratch, expected, drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES), "flush content");
    }
}

void check_disk_usage(const Inode& mount) {
    MiniFsStats disk{};
    KASSERT(get_minifs_stats(disk), "MiniFS usage source");
    FilesystemStats stats{};
    KASSERT(filesystem_stats(mount, stats) == FileError::MINIOS_FS_ERROR_NONE_CODE, "MiniFS filesystem statistics");
    KASSERT(stats.id && stats.magic == minifs::MINIOS_FS_MINIFS_SUPER_MAGIC, "MiniFS superblock identity");
    KASSERT(stats.usage.block_bytes == drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES, "MiniFS block size");
    KASSERT(stats.usage.blocks == disk.total_blocks && stats.usage.free_blocks == disk.free_blocks,
            "MiniFS disk space");
    KASSERT(stats.usage.files == disk.total_inodes && stats.usage.free_files == disk.free_inodes,
            "MiniFS inode totals");
}

void test_live_recovery(u64 block, u8* before, u8* after, u8* scratch) {
    constexpr u32 MINIOS_TEST_WAL_COMMIT_WRITE = 3;
    constexpr u32 MINIOS_TEST_WAL_TOTAL_WRITES = 6;
    TestFile mounted(open("/mnt"));
    KASSERT(mounted, "WAL mount handle");
    check_disk_usage(*mounted->inode);
    for (u32 failed_write = 1; failed_write <= MINIOS_TEST_WAL_TOTAL_WRITES; ++failed_write) {
        const auto seeded = drivers::virtio_blk::write_block(block, before);
        KASSERT(seeded, "WAL seed");
        journal::Transaction tx;
        KASSERT(tx, "WAL cut transaction");
        const auto logged = journal::log_write(block, after);
        KASSERT(logged, "WAL cut stage");
        drivers::virtio_blk::set_crash_after_writes(failed_write);
        const auto finished = tx.commit();
        KASSERT(!finished, "missed injected WAL failure");
        const auto durable = failed_write > MINIOS_TEST_WAL_COMMIT_WRITE;
        KASSERT(journal::pending() == durable, "wrong WAL commit boundary");
        if (durable) {
            const auto premature = fsync(mounted.get());
            KASSERT(!premature && journal::pending(), "lost pending WAL during persistent failure");
        }
        drivers::virtio_blk::clear_crash_injection();
        const auto recovered = fsync(mounted.get());
        KASSERT(recovered && !journal::pending(), "runtime checkpoint did not recover");
        const auto read_back = drivers::virtio_blk::read_block(block, scratch);
        KASSERT(read_back, "runtime recovery read");
        const auto* expected = durable ? after : before;
        KASSERT(memcmp(scratch, expected, mm::MINIOS_MM_PAGE_SIZE_BYTES) == 0, "wrong runtime WAL version");
    }
    lib::kprintf("[storage] WAL live recovery across six write boundaries: PASS\n");
}

void test_resize_overlay() {
    constexpr char MINIOS_FS_RESIZE_OVERLAY_PATH[] = "/overlay/review";
    TestFile file(open(MINIOS_FS_RESIZE_OVERLAY_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS | MINIOS_FS_OPEN_TRUNCATE_MASK));
    KASSERT(file, "overlay fixture");
    write_fixture_text(file.get(), MINIOS_FS_RESIZE_ORIGINAL_TEXT);
    file->offset = 0;
    write_fixture_text(file.get(), MINIOS_FS_RESIZE_OVERWRITE_TEXT);
    expect_text(file.get(), "BAA", strlen("BAA"));
}

void test_resize_cow() {
    constexpr char MINIOS_FS_RESIZE_COW_PATH[] = "/cow/review";
    {
        TestFile file(open(MINIOS_FS_RESIZE_COW_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(file, "cow fixture");
        write_fixture_text(file.get(), MINIOS_FS_RESIZE_ORIGINAL_TEXT);
    }
    TestFile file(open(MINIOS_FS_RESIZE_COW_PATH, MINIOS_FS_RESIZE_TRUNCATE_FLAGS));
    KASSERT(file, "cow reopen");
    KASSERT(file->inode->size == 0, "cow size");
    write_fixture_text(file.get(), MINIOS_FS_RESIZE_OVERWRITE_TEXT);
    expect_text(file.get(), MINIOS_FS_RESIZE_OVERWRITE_TEXT, strlen(MINIOS_FS_RESIZE_OVERWRITE_TEXT));
}

void test_partial_truncate(const char* path) {
    TestFile file(open(path, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(file, "size fixture");
    write_fixture_text(file.get(), MINIOS_FS_RESIZE_ORIGINAL_TEXT);
    const auto saved = fsync(file.get());
    KASSERT(saved, "sync fixture");
    auto* const inode = file->inode;
    const auto shrunk = inode->iops->truncate(inode, 1);
    KASSERT(shrunk && inode->size == 1, "shrink fixture");
    const auto grown = inode->iops->truncate(inode, strlen(MINIOS_FS_RESIZE_ORIGINAL_TEXT));
    KASSERT(grown, "extend truncated file");
    constexpr char MINIOS_FS_TEST_PREFIX_BYTES[] = {'A', '\0', '\0'};
    expect_text(file.get(), MINIOS_FS_TEST_PREFIX_BYTES, sizeof(MINIOS_FS_TEST_PREFIX_BYTES));
}

// 创建空文件只应提交一次。已有文件截断的提交点之前必须保持旧版本，之后返回可同步的句柄。
void test_rename(const char* old_path, const char* new_path) {
    using enum FileError;
    TestFile old(open(old_path, MINIOS_FS_RESIZE_CREATE_FLAGS));
    TestFile replaced(open(new_path, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(old && replaced, "rename fixtures");
    write_fixture_text(old.get(), "new");
    write_fixture_text(replaced.get(), "old");
    const auto conflict = rename(old_path, new_path, true);
    KASSERT(conflict == MINIOS_FS_ERROR_EXISTS_CODE, "rename no replace");
    const auto wrong = rename(old_path, new_path, false, replaced->inode);
    KASSERT(wrong == MINIOS_FS_ERROR_MISSING_CODE, "rename identity");
    const auto moved = rename(old_path, new_path);
    KASSERT(moved == MINIOS_FS_ERROR_NONE_CODE, "rename replacement");
    const auto gone = path_lookup(old_path);
    KASSERT(!gone, "old name survived");
    TestFile visible(open(new_path, MINIOS_FS_OPEN_RDONLY_MODE));
    KASSERT(visible && visible->inode == old->inode, "rename inode identity");
    expect_text(visible.get(), "new", strlen("new"));
    expect_text(replaced.get(), "old", strlen("old"));
    const auto returned = rename(new_path, old_path);
    KASSERT(returned == MINIOS_FS_ERROR_NONE_CODE, "rename back");
    remove_fixture(old_path);
}

void test_directory_rename(const char* before, const char* after, const char* child, const char* moved) {
    using enum FileError;
    const auto made = mkdir(before);
    const auto other = mkdir(after);
    KASSERT(made && other, "rename parents");
    const auto cycle = rename(before, child);
    KASSERT(cycle == MINIOS_FS_ERROR_INVALID_CODE, "moved directory below itself");
    TestFile file(open(child, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(file, "rename subtree");
    const auto occupied = rename(after, before);
    KASSERT(occupied == MINIOS_FS_ERROR_NOT_EMPTY_CODE, "remove populated directory");
    const auto mismatch = rename(before, child);
    KASSERT(mismatch == MINIOS_FS_ERROR_NOT_DIRECTORY_CODE, "replace file with directory");
    const auto shifted = rename(before, after);
    KASSERT(shifted == MINIOS_FS_ERROR_NONE_CODE, "directory replacement");
    TestFile nested(open(moved, MINIOS_FS_OPEN_RDONLY_MODE));
    KASSERT(nested && nested->inode == file->inode, "cached descendant");
    const auto restored = mkdir(before);
    KASSERT(restored, "old directory reuse");
    const auto absent = path_lookup(child);
    KASSERT(!absent, "stale descendant cache");
    remove_fixture(moved);
    remove_fixture(before);
    remove_fixture(after);
}

constexpr char MINIOS_TEST_RENAME_LIVE_PATH[] = "/tmp/live-name";
constexpr char MINIOS_TEST_RENAME_STAGING_PATH[] = "/tmp/ready-name";
constexpr usize MINIOS_TEST_RENAME_READER_COUNT = 3;
constexpr usize MINIOS_TEST_RENAME_ROUND_COUNT = 32;

struct RenameRound {
    lib::Atomic<usize> generation{0};
    lib::Atomic<usize> opened{0};
};

void read_across_rename(void* context) {
    auto& round = *static_cast<RenameRound*>(context);
    for (usize i = 0; i < MINIOS_TEST_RENAME_ROUND_COUNT; ++i) {
        TestFile held(open(MINIOS_TEST_RENAME_LIVE_PATH));
        KASSERT(held, "lost published name");
        round.opened.fetch_add(1);
        // 与写入者争用同一路径。每个新句柄必须完整指向某一代文件。
        do {
            TestFile current(open(MINIOS_TEST_RENAME_LIVE_PATH));
            KASSERT(current, "rename exposed a missing name");
            char content[3]{};
            const auto got = read(current.get(), content, sizeof(content));
            KASSERT(got == sizeof(content), "rename exposed a short file");
            const auto valid = !memcmp(content, "odd", sizeof(content)) || !memcmp(content, "eve", sizeof(content));
            KASSERT(valid, "rename mixed contents");
            sched::yield();
        } while (round.generation.load() == i);
        const auto* const expected = i % 2 ? "odd" : "eve";
        expect_text(held.get(), expected, strlen(expected));
    }
    sched::exit_current(0);
}

void test_concurrent_rename() {
    using enum FileError;
    {
        TestFile initial(open(MINIOS_TEST_RENAME_LIVE_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(initial, "rename initial");
        write_fixture_text(initial.get(), "eve");
    }
    const auto root = rename("/", MINIOS_TEST_RENAME_STAGING_PATH);
    KASSERT(root == MINIOS_FS_ERROR_BUSY_CODE, "renamed root");
    const auto dot = rename("/tmp/.", MINIOS_TEST_RENAME_STAGING_PATH);
    KASSERT(dot == MINIOS_FS_ERROR_BUSY_CODE, "renamed dot");
    const auto cross = rename(MINIOS_TEST_RENAME_LIVE_PATH, "/mnt/live-name");
    KASSERT(cross == MINIOS_FS_ERROR_CROSS_DEVICE_CODE, "cross-device rename");
    RenameRound round;
    u32 readers[MINIOS_TEST_RENAME_READER_COUNT]{};
    for (auto& pid : readers) {
        auto* const reader = sched::kthread_create("rename", read_across_rename, &round);
        KASSERT(reader, "rename reader");
        pid = reader->pid;
    }
    for (usize i = 0; i < MINIOS_TEST_RENAME_ROUND_COUNT; ++i) {
        TestFile next(open(MINIOS_TEST_RENAME_STAGING_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(next, "rename candidate");
        write_fixture_text(next.get(), i % 2 ? "eve" : "odd");
        while (round.opened.load() != (i + 1) * MINIOS_TEST_RENAME_READER_COUNT) {
            sched::yield();
        }
        const auto moved = rename(MINIOS_TEST_RENAME_STAGING_PATH, MINIOS_TEST_RENAME_LIVE_PATH);
        KASSERT(moved == MINIOS_FS_ERROR_NONE_CODE, "publish candidate");
        round.generation.store(i + 1);
    }
    for (const auto pid : readers) {
        const auto code = sched::wait_pid(pid);
        KASSERT(!code, "rename reader status");
    }
    remove_fixture(MINIOS_TEST_RENAME_LIVE_PATH);
}

void test_rename_cuts() {
    using enum FileError;
    constexpr char MINIOS_TEST_RENAME_SOURCE_PATH[] = "/mnt/rename-from";
    constexpr char MINIOS_TEST_RENAME_TARGET_PATH[] = "/mnt/rename-dir/to";
    constexpr u32 MINIOS_TEST_RENAME_CUT_LIMIT = 32;
    const auto created = mkdir("/mnt/rename-dir");
    KASSERT(created, "rename fixture parent");
    test_rename(MINIOS_TEST_RENAME_SOURCE_PATH, MINIOS_TEST_RENAME_TARGET_PATH);
    MiniFsStats before{};
    const auto sampled = get_minifs_stats(before);
    KASSERT(sampled, "rename stats");
    bool aborted = false;
    bool replayed = false;
    bool complete = false;
    for (u32 nth = 1; nth <= MINIOS_TEST_RENAME_CUT_LIMIT; ++nth) {
        {
            TestFile source(open(MINIOS_TEST_RENAME_SOURCE_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
            TestFile victim(open(MINIOS_TEST_RENAME_TARGET_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
            KASSERT(source && victim, "rename fixtures");
            write_fixture_text(source.get(), "new");
            write_fixture_text(victim.get(), "old");
            const auto synced = fsync(source.get());
            const auto persisted = fsync(victim.get());
            KASSERT(synced && persisted, "rename fixture sync");
        }
        drivers::virtio_blk::set_crash_after_writes(nth);
        const auto result = rename(MINIOS_TEST_RENAME_SOURCE_PATH, MINIOS_TEST_RENAME_TARGET_PATH);
        drivers::virtio_blk::clear_crash_injection();
        const auto pending = journal::pending();
        const auto recovered = journal::replay();
        KASSERT(recovered >= 0, "rename replay");
        const auto repeat = journal::replay();
        KASSERT(repeat == 0, "repeat rename replay");
        {
            TestFile src(open(MINIOS_TEST_RENAME_SOURCE_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
            TestFile dst(open(MINIOS_TEST_RENAME_TARGET_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
            KASSERT(dst, "rename lost target");
            if (result == MINIOS_FS_ERROR_NONE_CODE) {
                KASSERT(!src, "rename kept source");
                expect_text(dst.get(), "new", strlen("new"));
                if (pending) {
                    replayed = true;
                } else {
                    complete = true;
                }
            } else {
                KASSERT(src && !pending, "rename lost source");
                expect_text(src.get(), "new", strlen("new"));
                expect_text(dst.get(), "old", strlen("old"));
                aborted = true;
            }
        }
        if (result != MINIOS_FS_ERROR_NONE_CODE) {
            remove_fixture(MINIOS_TEST_RENAME_SOURCE_PATH);
        }
        remove_fixture(MINIOS_TEST_RENAME_TARGET_PATH);
        MiniFsStats after{};
        const auto measured = get_minifs_stats(after);
        KASSERT(measured && after.free_blocks == before.free_blocks, "rename block leak");
        KASSERT(after.free_inodes == before.free_inodes, "rename inode leak");
        if (complete) {
            break;
        }
    }
    KASSERT(aborted && replayed, "rename missing failure phases");
    KASSERT(complete, "rename never completed");
    remove_fixture("/mnt/rename-dir");
}

void test_truncate_cuts(bool creating) {
    constexpr char MINIOS_TEST_TRUNCATE_CUT_PATH[] = "/mnt/truncate-cuts";
    constexpr u32 MINIOS_TEST_TRUNCATE_WRITE_LIMIT = 40;
    const auto flags =
        creating ? MINIOS_FS_RESIZE_CREATE_FLAGS | MINIOS_FS_OPEN_TRUNCATE_MASK : MINIOS_FS_RESIZE_TRUNCATE_FLAGS;
    if (!creating) {
        TestFile original(open(MINIOS_TEST_TRUNCATE_CUT_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(original, "truncate seed");
        write_fixture_text(original.get(), "old");
        const auto synced = fsync(original.get());
        KASSERT(synced, "sync truncate seed");
    }
    bool saw_checkpoint = false;
    for (u32 nth = 1; nth <= MINIOS_TEST_TRUNCATE_WRITE_LIMIT; ++nth) {
        drivers::virtio_blk::set_crash_after_writes(nth);
        FileError error{};
        TestFile result(open_checked(MINIOS_TEST_TRUNCATE_CUT_PATH, flags, error));
        const auto pending = journal::pending();
        drivers::virtio_blk::clear_crash_injection();
        if (!result) {
            KASSERT(!pending && !saw_checkpoint, "committed truncate reported as a failed open");
            TestFile prior(open(MINIOS_TEST_TRUNCATE_CUT_PATH));
            if (creating) {
                KASSERT(!prior, "failed creation published a name");
            } else {
                KASSERT(prior, "truncate lost name");
                expect_text(prior.get(), "old", strlen("old"));
            }
            continue;
        }
        KASSERT(result->inode->size == 0, "truncate size");
        const auto synced = fsync(result.get());
        KASSERT(synced != pending, "truncate checkpoint error visibility");
        const auto retried = fsync(result.get());
        KASSERT(retried && !journal::pending(), "truncate recovery");
        remove_fixture(MINIOS_TEST_TRUNCATE_CUT_PATH);
        if (!pending) {
            KASSERT(saw_checkpoint, "missing truncate cuts");
            return;
        }
        saw_checkpoint = true;
        if (!creating) {
            TestFile reset(open(MINIOS_TEST_TRUNCATE_CUT_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
            KASSERT(reset, "reset truncate fixture");
            write_fixture_text(reset.get(), "old");
            const auto saved = fsync(reset.get());
            KASSERT(saved, "sync reset");
        }
    }
    KASSERT(false, "no successful truncate");
}

void test_failed_truncate() {
    constexpr char MINIOS_FS_RESIZE_DISK_PATH[] = "/mnt/review";
    // test_partial_truncate 已把长度为 3 的文件同步到内存盘，路径在缓存中。
    drivers::virtio_blk::fail_read_once(1);
    TestFile failed(open(MINIOS_FS_RESIZE_DISK_PATH, MINIOS_FS_RESIZE_TRUNCATE_FLAGS));
    drivers::virtio_blk::fail_read_once(0);
    KASSERT(!failed, "open ignored truncate error");
    TestFile preserved(open(MINIOS_FS_RESIZE_DISK_PATH));
    KASSERT(preserved, "reopen after failed truncate");
    constexpr char MINIOS_FS_TEST_RETAINED_BYTES[] = {'A', '\0', '\0'};
    expect_text(preserved.get(), MINIOS_FS_TEST_RETAINED_BYTES, sizeof(MINIOS_FS_TEST_RETAINED_BYTES));
    TestFile control(open(MINIOS_FS_RESIZE_DISK_PATH, MINIOS_FS_RESIZE_TRUNCATE_FLAGS));
    KASSERT(control, "reopen fixture");
    KASSERT(control->inode->size == 0, "successful truncate left old size");
}

void test_overlay_refresh() {
    constexpr char MINIOS_TEST_OVERLAY_VIEW_PATH[] = "/overlay/live";
    constexpr char MINIOS_TEST_OVERLAY_LOWER_PATH[] = "/lower/live";
    constexpr char MINIOS_TEST_OVERLAY_UPPER_PATH[] = "/upper/live";
    const auto missing = path_lookup(MINIOS_TEST_OVERLAY_VIEW_PATH);
    KASSERT(!missing, "negative overlay seed");
    TestFile lower(open(MINIOS_TEST_OVERLAY_LOWER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(lower, "lower file");
    write_fixture_text(lower.get(), "lower");
    TestFile original(open(MINIOS_TEST_OVERLAY_VIEW_PATH));
    KASSERT(original, "overlay cached a miss after lower creation");
    TestFile upper(open(MINIOS_TEST_OVERLAY_UPPER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(upper, "upper file");
    write_fixture_text(upper.get(), "upper");
    TestFile promoted(open(MINIOS_TEST_OVERLAY_VIEW_PATH));
    KASSERT(promoted, "upper not visible");
    expect_text(promoted.get(), "upper", strlen("upper"));
    expect_text(original.get(), "lower", strlen("lower"));
    remove_fixture(MINIOS_TEST_OVERLAY_UPPER_PATH);
    TestFile fresh(open(MINIOS_TEST_OVERLAY_UPPER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(fresh, "upper replacement");
    write_fixture_text(fresh.get(), "fresh");
    const auto stale = unlink_matching(MINIOS_TEST_OVERLAY_VIEW_PATH, *promoted->inode);
    KASSERT(!stale, "stale remove unlinked new upper");
    TestFile current(open(MINIOS_TEST_OVERLAY_VIEW_PATH));
    KASSERT(current && current->inode != promoted->inode, "stale upper identity");
    expect_text(current.get(), "fresh", strlen("fresh"));
    expect_text(promoted.get(), "upper", strlen("upper"));
    const auto forward = copy_to_path(current.get(), MINIOS_TEST_OVERLAY_UPPER_PATH);
    const auto reverse = copy_to_path(fresh.get(), MINIOS_TEST_OVERLAY_VIEW_PATH);
    KASSERT(forward == MINIOS_ABI_FILE_NOT_PUBLISHED, "overlay copied onto backing file");
    KASSERT(reverse == MINIOS_ABI_FILE_NOT_PUBLISHED, "backing copied onto overlay alias");
    remove_fixture(MINIOS_TEST_OVERLAY_VIEW_PATH);
    remove_fixture(MINIOS_TEST_OVERLAY_LOWER_PATH);
}

void test_overlay_live_size() {
    constexpr char MINIOS_TEST_LENGTH_LOWER_PATH[] = "/lower/live-size";
    constexpr char MINIOS_TEST_LENGTH_VIEW_PATH[] = "/overlay/live-size";
    constexpr char MINIOS_TEST_LENGTH_UPPER_PATH[] = "/upper/live-size";
    TestFile lower(open(MINIOS_TEST_LENGTH_LOWER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(lower, "live size fixture");
    write_fixture_text(lower.get(), "x");
    TestFile view(open(MINIOS_TEST_LENGTH_VIEW_PATH, MINIOS_FS_OPEN_RDWR_MODE));
    KASSERT(view, "open live size");
    write_fixture_text(lower.get(), "yz");
    const auto lower_end = seek(view.get(), 0, 2);
    KASSERT(lower_end == 3, "stale lower size");
    write_fixture_text(view.get(), "!");
    TestFile upper(open(MINIOS_TEST_LENGTH_UPPER_PATH, MINIOS_FS_OPEN_RDWR_MODE));
    KASSERT(upper, "live upper after copy-up");
    const auto upper_end = seek(upper.get(), 0, 2);
    KASSERT(upper_end == 4, "copy-up used stale size");
    write_fixture_text(upper.get(), "++");
    const auto view_end = seek(view.get(), 0, 2);
    KASSERT(view_end == 6, "stale upper size");
    TestFile copy(open_temporary());
    const auto result = replace_contents(view.get(), copy.get());
    KASSERT(result == MINIOS_ABI_FILE_PUBLISH_COMPLETE, "copy after direct upper write");
    expect_text(copy.get(), "xyz!++", strlen("xyz!++"));
    remove_fixture(MINIOS_TEST_LENGTH_VIEW_PATH);
    remove_fixture(MINIOS_TEST_LENGTH_LOWER_PATH);
}

void test_displaced_lower() {
    constexpr char MINIOS_TEST_DISPLACED_LOWER_PATH[] = "/lower/displaced";
    constexpr char MINIOS_TEST_DISPLACED_VIEW_PATH[] = "/overlay/displaced";
    TestFile original(open(MINIOS_TEST_DISPLACED_LOWER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(original, "displaced fixture");
    write_fixture_text(original.get(), "old");
    TestFile held(open(MINIOS_TEST_DISPLACED_VIEW_PATH, MINIOS_FS_OPEN_RDWR_MODE));
    KASSERT(held, "open displaced lower");
    remove_fixture(MINIOS_TEST_DISPLACED_LOWER_PATH);
    TestFile fresh(open(MINIOS_TEST_DISPLACED_LOWER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(fresh, "recreate lower");
    write_fixture_text(fresh.get(), "new");
    // 故意不先查联合视图。旧句柄写入时不能依赖另一个调用者主动刷新目录项。
    write_fixture_text(held.get(), "own");
    expect_text(held.get(), "own", strlen("own"));
    expect_text(original.get(), "old", strlen("old"));
    TestFile current(open(MINIOS_TEST_DISPLACED_VIEW_PATH));
    KASSERT(current, "missing fresh lower");
    expect_text(current.get(), "new", strlen("new"));
    remove_fixture(MINIOS_TEST_DISPLACED_LOWER_PATH);
}

void test_displaced_replace() {
    constexpr char MINIOS_TEST_REPLACE_LOWER_PATH[] = "/lower/late-upper";
    constexpr char MINIOS_TEST_REPLACE_VIEW_PATH[] = "/overlay/late-upper";
    constexpr char MINIOS_TEST_REPLACE_UPPER_PATH[] = "/upper/late-upper";
    TestFile lower(open(MINIOS_TEST_REPLACE_LOWER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(lower, "displaced replace fixture");
    write_fixture_text(lower.get(), "lower");
    TestFile held(open(MINIOS_TEST_REPLACE_VIEW_PATH, MINIOS_FS_OPEN_RDWR_MODE));
    TestFile peer(open(MINIOS_TEST_REPLACE_VIEW_PATH));
    TestFile source(open_temporary());
    KASSERT(held && peer, "held replace handles");
    KASSERT(source, "replace source");
    write_fixture_text(source.get(), "own");
    TestFile upper(open(MINIOS_TEST_REPLACE_UPPER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(upper, "direct upper");
    write_fixture_text(upper.get(), "upper");
    const auto result = replace_contents(source.get(), held.get());
    KASSERT(result == MINIOS_ABI_FILE_PUBLISH_COMPLETE, "replace stale lower handle");
    expect_text(peer.get(), "own", strlen("own"));
    expect_text(lower.get(), "lower", strlen("lower"));
    TestFile current(open(MINIOS_TEST_REPLACE_VIEW_PATH));
    KASSERT(current, "open late upper");
    expect_text(current.get(), "upper", strlen("upper"));
    remove_fixture(MINIOS_TEST_REPLACE_VIEW_PATH);
    remove_fixture(MINIOS_TEST_REPLACE_LOWER_PATH);
}

void test_overlay_detached() {
    constexpr char MINIOS_TEST_DETACHED_LOWER_PATH[] = "/lower/detached";
    constexpr char MINIOS_TEST_DETACHED_VIEW_PATH[] = "/overlay/detached";
    TestFile lower(open(MINIOS_TEST_DETACHED_LOWER_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(lower, "lower fixture");
    write_fixture_text(lower.get(), "old");
    TestFile first(open(MINIOS_TEST_DETACHED_VIEW_PATH, MINIOS_FS_OPEN_RDWR_MODE));
    TestFile second(open(MINIOS_TEST_DETACHED_VIEW_PATH));
    KASSERT(first && second, "open lower through view");
    remove_fixture(MINIOS_TEST_DETACHED_VIEW_PATH);
    TestFile replacement(open(MINIOS_TEST_DETACHED_VIEW_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(replacement, "recreate overlay name");
    write_fixture_text(replacement.get(), "new");
    first->offset = 1;
    write_fixture_text(first.get(), "!");
    expect_text(second.get(), "o!d", strlen("o!d"));
    expect_text(lower.get(), "old", strlen("old"));
    expect_text(replacement.get(), "new", strlen("new"));
    const auto saved = replace_contents(replacement.get(), first.get());
    KASSERT(saved == MINIOS_ABI_FILE_PUBLISH_COMPLETE, "replace detached file");
    expect_text(second.get(), "new", strlen("new"));
    remove_fixture(MINIOS_TEST_DETACHED_VIEW_PATH);
    remove_fixture(MINIOS_TEST_DETACHED_LOWER_PATH);
}

void test_resize_overlay_directory() {
    constexpr char MINIOS_FS_RESIZE_LOWER_DIR[] = "/lower/reviewdir";
    constexpr char MINIOS_FS_RESIZE_LOWER_FILE[] = "/lower/reviewdir/file";
    constexpr char MINIOS_FS_RESIZE_OVERLAY_FILE[] = "/overlay/reviewdir/file";
    const auto made = mkdir(MINIOS_FS_RESIZE_LOWER_DIR);
    KASSERT(made, "create lower directory");
    TestFile lower(open(MINIOS_FS_RESIZE_LOWER_FILE, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(lower, "create lower file");
    TestFile overlay(open(MINIOS_FS_RESIZE_OVERLAY_FILE));
    KASSERT(overlay, "resolve lower subdirectory");
    TestFile upper(open("/overlay/reviewdir/new", MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(upper, "create in overlay subdirectory");
    write_fixture_text(upper.get(), MINIOS_FS_RESIZE_ORIGINAL_TEXT);
    TestFile stored(open("/upper/reviewdir/new"));
    KASSERT(stored, "new subdirectory file missing from upper layer");
    expect_text(stored.get(), MINIOS_FS_RESIZE_ORIGINAL_TEXT, strlen(MINIOS_FS_RESIZE_ORIGINAL_TEXT));
    const auto lower_copy = path_lookup("/lower/reviewdir/new");
    KASSERT(!lower_copy, "overlay creation changed the lower layer");
}

constexpr char MINIOS_FS_WHITEOUT_LOWER_DIR[] = "/lower/wide";
constexpr char MINIOS_FS_WHITEOUT_MERGED_DIR[] = "/overlay/wide";
constexpr usize MINIOS_FS_WHITEOUT_PATH_BYTES = sizeof(MINIOS_FS_WHITEOUT_MERGED_DIR) + abi::MINIOS_ABI_FILE_NAME_BYTES;

// 每个分量只在长度或末字节上有区别。路径缓冲区包含斜杠和终止符。
struct WhiteoutFixture {
    char lower[MINIOS_FS_WHITEOUT_PATH_BYTES]{};
    char merged[MINIOS_FS_WHITEOUT_PATH_BYTES]{};

    WhiteoutFixture(usize length, char suffix) {
        char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
        KASSERT(length && length <= abi::MINIOS_ABI_FILE_NAME_LIMIT, "whiteout name length");
        memset(name, 'x', length);
        name[length - 1] = suffix;
        lib::ksnprintf(this->lower, sizeof(this->lower), "%s/%s", MINIOS_FS_WHITEOUT_LOWER_DIR, name);
        lib::ksnprintf(this->merged, sizeof(this->merged), "%s/%s", MINIOS_FS_WHITEOUT_MERGED_DIR, name);
        TestFile file(open(this->lower, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(file, "long lower name");
        write_fixture_text(file.get(), "lower");
    }
};

void expect_whiteout_text(const char* path, const char* expected) {
    TestFile file(open(path));
    KASSERT(file, "whiteout changed a visible name");
    expect_text(file.get(), expected, strlen(expected));
}

struct WhiteoutFixtures {
    static constexpr usize MINIOS_FS_WHITEOUT_LAST_SHORT = 251;
    WhiteoutFixture first_long{MINIOS_FS_WHITEOUT_LAST_SHORT + 1, 'x'};
    WhiteoutFixture last_short{MINIOS_FS_WHITEOUT_LAST_SHORT, 'x'};
    WhiteoutFixture longest{abi::MINIOS_ABI_FILE_NAME_LIMIT, 'a'};
    WhiteoutFixture sibling{abi::MINIOS_ABI_FILE_NAME_LIMIT, 'b'};
    DirEntryInfo entries[2]{};
};

// 用硬链接保留同一个上层 inode，暂时移走原名，使安装遮挡标记后的 unlink 确定失败。
void test_whiteout_rollback(const WhiteoutFixture& file, DirEntryInfo* entries) {
    constexpr char MINIOS_FS_WHITEOUT_BACKUP_PATH[] = "/upper/rollback-backup";
    char upper[MINIOS_FS_WHITEOUT_PATH_BYTES]{};
    const auto* const suffix = file.merged + strlen(MINIOS_FS_WHITEOUT_MERGED_DIR);
    lib::ksnprintf(upper, sizeof(upper), "/upper/wide%s", suffix);
    // 固定 VFS 完成查找时的两个对象，再模拟在后端删除前上层名字被换掉。
    TestFile directory(open(MINIOS_FS_WHITEOUT_MERGED_DIR));
    TestFile observed(open(file.merged));
    KASSERT(directory && observed, "pin whiteout lookup");
    const auto backed_up = link(upper, MINIOS_FS_WHITEOUT_BACKUP_PATH);
    KASSERT(backed_up, "whiteout rollback hard link");
    remove_fixture(upper);
    const auto removed = directory->inode->iops->unlink(directory->inode, suffix + 1, observed->inode);
    KASSERT(!removed, "missing upper should abort unlink");
    const auto count = readdir(MINIOS_FS_WHITEOUT_MERGED_DIR, entries, 2);
    KASSERT(count == 2, "failed unlink left a whiteout");
    const auto restored = link(MINIOS_FS_WHITEOUT_BACKUP_PATH, upper);
    KASSERT(restored, "whiteout rollback restore");
    remove_fixture(MINIOS_FS_WHITEOUT_BACKUP_PATH);
    expect_whiteout_text(upper, "upper");
}

void test_overlay_rename_rollback() {
    constexpr char MINIOS_FS_TEST_MOVE_LOWER[] = "/lower/move-source";
    constexpr char MINIOS_FS_TEST_MOVE_SOURCE[] = "/overlay/move-source";
    constexpr char MINIOS_FS_TEST_MOVE_TARGET[] = "/overlay/move-target";
    constexpr char MINIOS_FS_TEST_MOVE_DIRECTORY[] = "/upper/move-target";
    constexpr char MINIOS_FS_TEST_MOVE_MASK[] = "/upper/.wh.move-target";
    constexpr char MINIOS_FS_TEST_MOVE_ROLLBACK[] = "/upper/.wh.move-source";
    constexpr char MINIOS_FS_TEST_MOVE_TEXT[] = "unchanged";
    TestFile lower(open(MINIOS_FS_TEST_MOVE_LOWER, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(lower, "lower rename fixture");
    write_fixture_text(lower.get(), MINIOS_FS_TEST_MOVE_TEXT);
    // A hidden directory rejects the nested non-directory replacement
    // after the source's whiteout has been prepared.
    KASSERT(mkdir(MINIOS_FS_TEST_MOVE_DIRECTORY), "rename backing directory");
    TestFile marker(open(MINIOS_FS_TEST_MOVE_MASK, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(marker, "rename destination whiteout");
    const auto result = rename(MINIOS_FS_TEST_MOVE_SOURCE, MINIOS_FS_TEST_MOVE_TARGET);
    KASSERT(result == FileError::MINIOS_FS_ERROR_DIRECTORY_CODE, "rename replaced a hidden directory");
    KASSERT(!path_lookup(MINIOS_FS_TEST_MOVE_ROLLBACK), "failed rename leaked source whiteout");
    KASSERT(!path_lookup(MINIOS_FS_TEST_MOVE_TARGET), "failed rename unmasked the target");
    expect_whiteout_text(MINIOS_FS_TEST_MOVE_SOURCE, MINIOS_FS_TEST_MOVE_TEXT);
    remove_fixture(MINIOS_FS_TEST_MOVE_DIRECTORY);
    const auto retried = rename(MINIOS_FS_TEST_MOVE_SOURCE, MINIOS_FS_TEST_MOVE_TARGET);
    KASSERT(retried == FileError::MINIOS_FS_ERROR_NONE_CODE, "overlay rename retry");
    KASSERT(!path_lookup(MINIOS_FS_TEST_MOVE_SOURCE), "rename retry exposed the lower source");
    KASSERT(!path_lookup(MINIOS_FS_TEST_MOVE_MASK), "rename retry left destination whiteout");
    expect_whiteout_text(MINIOS_FS_TEST_MOVE_TARGET, MINIOS_FS_TEST_MOVE_TEXT);
    remove_fixture(MINIOS_FS_TEST_MOVE_TARGET);
    remove_fixture(MINIOS_FS_TEST_MOVE_ROLLBACK);
    remove_fixture(MINIOS_FS_TEST_MOVE_LOWER);
}

void test_overlay_whiteouts() {
    const auto made = mkdir(MINIOS_FS_WHITEOUT_LOWER_DIR);
    KASSERT(made, "whiteout lower directory");
    lib::ScopedOwner<WhiteoutFixtures> fixtures(new WhiteoutFixtures());
    KASSERT(fixtures, "whiteout fixtures");
    auto& [first_long, last_short, longest, sibling, entries] = *fixtures;

    // 上层父目录还不存在。删除必须补齐父目录并隐藏下层原件。
    const auto hidden = unlink(first_long.merged);
    KASSERT(hidden, "252-byte lower name cannot be hidden");
    remove_fixture(last_short.merged);
    {
        TestFile promoted(open(longest.merged, MINIOS_FS_RESIZE_TRUNCATE_FLAGS));
        KASSERT(promoted, "long copy-up");
        write_fixture_text(promoted.get(), "upper");
    }
    auto& fault = sched::current()->heap_fault;
    fault.remaining = 1;
    const auto failed = unlink(longest.merged);
    KASSERT(!failed && !fault.remaining, "whiteout allocation failure did not abort unlink");
    expect_whiteout_text(longest.merged, "upper");
    test_whiteout_rollback(longest, entries);
    remove_fixture(longest.merged);
    const auto count = readdir(MINIOS_FS_WHITEOUT_MERGED_DIR, entries, 2);
    KASSERT(count == 1, "whiteout did not filter merged directory");
    const auto* const expected = sibling.merged + strlen(MINIOS_FS_WHITEOUT_MERGED_DIR) + 1;
    KASSERT(strcmp(entries[0].name, expected) == 0, "whiteout collided with sibling");
    expect_whiteout_text(sibling.merged, "lower");
    expect_whiteout_text(longest.lower, "lower");
    expect_whiteout_text(first_long.lower, "lower");
    const auto moved = rename(sibling.merged, longest.merged, true);
    KASSERT(moved == FileError::MINIOS_FS_ERROR_NONE_CODE, "rename to masked long name");
    KASSERT(!path_lookup(sibling.merged), "rename exposed old lower sibling");
    expect_whiteout_text(longest.merged, "lower");
    const auto returned = rename(longest.merged, sibling.merged, true);
    KASSERT(returned == FileError::MINIOS_FS_ERROR_NONE_CODE, "rename from masked long name");
    KASSERT(!path_lookup(longest.merged), "rename exposed replaced lower name");

    // 淘汰负项，确认重新查询读取上层保存的完整名字。
    for (usize i = 0; i < 2 * MINIOS_FS_DCACHE_NEGATIVE_LIMIT; ++i) {
        char path[64]{};
        lib::ksnprintf(path, sizeof(path), "/tmp/whiteout-miss-%lu", i);
        const auto absent = path_lookup(path);
        KASSERT(!absent, "negative cache fixture");
    }
    FileError error{};
    const auto absent = path_lookup(longest.merged, false, &error);
    KASSERT(!absent && error == FileError::MINIOS_FS_ERROR_MISSING_CODE, "long lower name resurfaced");
    {
        TestFile fresh(open(longest.merged, MINIOS_FS_RESIZE_CREATE_FLAGS | MINIOS_FS_OPEN_EXCLUSIVE_MASK));
        KASSERT(fresh, "cannot recreate masked name");
        write_fixture_text(fresh.get(), "new");
    }
    expect_whiteout_text(longest.merged, "new");
    remove_fixture(longest.merged);
    expect_whiteout_text(longest.lower, "lower");
    remove_fixture(sibling.merged);
    const auto empty = readdir(MINIOS_FS_WHITEOUT_MERGED_DIR, entries, 2);
    KASSERT(!empty, "removed overlay entries leaked");
    lib::kprintf("[storage] overlay whiteouts 251/252/255 + OOM + recreate: PASS\n");
}

void test_directory_batches() {
    constexpr usize MINIOS_FS_TEST_DIRECTORY_BATCH = 64;
    constexpr char MINIOS_FS_TEST_LAYER_PATH[] = "/lower/batch";
    const auto created = mkdir(MINIOS_FS_TEST_LAYER_PATH);
    KASSERT(created, "create lower layer directory");
    char path[64]{};
    for (usize i = 0; i <= MINIOS_FS_TEST_DIRECTORY_BATCH; ++i) {
        lib::ksnprintf(path, sizeof(path), "%s/f%lu", MINIOS_FS_TEST_LAYER_PATH, i);
        TestFile file(open(path, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(file, "create batched directory entry");
    }
    auto* const entries = new DirEntryInfo[MINIOS_FS_TEST_DIRECTORY_BATCH];
    KASSERT(entries, "directory fixture");
    const auto first = readdir("/overlay/batch", entries, MINIOS_FS_TEST_DIRECTORY_BATCH);
    KASSERT(first == MINIOS_FS_TEST_DIRECTORY_BATCH, "first directory batch incomplete");
    const auto tail = readdir("/overlay/batch", entries, MINIOS_FS_TEST_DIRECTORY_BATCH, first);
    KASSERT(tail == 1 && strcmp(entries[0].name, "f64") == 0, "missing entry after first directory batch");
    const auto end = readdir("/overlay/batch", entries, MINIOS_FS_TEST_DIRECTORY_BATCH, first + tail);
    KASSERT(end == 0, "directory end not stable");
    delete[] entries;
    TestFile cursor(open("/overlay/batch"));
    KASSERT(cursor, "open directory cursor");
    const auto snapshot = snapshot_directory(*cursor.get());
    KASSERT(snapshot == FileError::MINIOS_FS_ERROR_NONE_CODE, "snapshot directory");
    cursor->offset = MINIOS_FS_TEST_DIRECTORY_BATCH;
    remove_fixture("/lower/batch/f0");
    const auto resumed = snapshot_directory(*cursor.get());
    KASSERT(resumed == FileError::MINIOS_FS_ERROR_NONE_CODE, "resume directory");
    KASSERT(cursor->directory.count == MINIOS_FS_TEST_DIRECTORY_BATCH + 1, "unstable directory count");
    KASSERT(!strcmp(cursor->directory.entries[cursor->offset].name, "f64"), "mutation skipped final entry");
    const auto rewound = seek(cursor.get(), 0, 0);
    const auto fresh = snapshot_directory(*cursor.get());
    KASSERT(!rewound && fresh == FileError::MINIOS_FS_ERROR_NONE_CODE, "rewind directory");
    KASSERT(cursor->directory.count == MINIOS_FS_TEST_DIRECTORY_BATCH, "stale directory after rewind");
    for (usize i = 1; i <= MINIOS_FS_TEST_DIRECTORY_BATCH; ++i) {
        lib::ksnprintf(path, sizeof(path), "%s/f%lu", MINIOS_FS_TEST_LAYER_PATH, i);
        remove_fixture(path);
    }
}

void fail_tmpfs_eviction() {
    // tmpfs 首次写回必须为页索引分配内存。
    auto& fault = sched::current()->heap_fault;
    fault.remaining = 1;
    page_cache::shrink_lru(0);
    KASSERT(!fault.remaining, "writeback failure was not exercised");
}

void fail_minifs_eviction() {
    drivers::virtio_blk::set_crash_after_writes(1);
    page_cache::shrink_lru(0);
    drivers::virtio_blk::clear_crash_injection();
}

void test_writeback_group() {
    using namespace proc::container;
    constexpr char MINIOS_FS_TEST_WRITEBACK_PATH[] = "/mnt/wb-group";
    constexpr char MINIOS_FS_TEST_WRITEBACK_PARENT[] = "wb-parent";
    constexpr char MINIOS_FS_TEST_WRITEBACK_LEAF[] = "wb-leaf";
    constexpr char MINIOS_FS_TEST_WRITEBACK_TEXT[] = "x";
    constexpr u64 MINIOS_FS_TEST_WRITEBACK_TARGET_US = 1000;
    const auto before = group_count();
    auto* const parent = create_cgroup(MINIOS_FS_TEST_WRITEBACK_PARENT, 0, 0);
    auto* const leaf = cgroup_create_child(parent, MINIOS_FS_TEST_WRITEBACK_LEAF);
    KASSERT(parent && leaf, "writeback groups");
    parent->io_share.latency.configure(MINIOS_FS_TEST_WRITEBACK_TARGET_US);
    auto& task = *sched::current();
    KASSERT(!task.cgroup, "writeback fixture requires root");
    TestFile file(open(MINIOS_FS_TEST_WRITEBACK_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(file, "writeback file");
    KASSERT(write(file.get(), MINIOS_FS_TEST_WRITEBACK_TEXT, 1) == 1, "writeback seed");
    KASSERT(fsync(file.get()), "writeback seed sync");
    page_cache::shrink_lru(0);
    auto* const inode = file->inode;
    auto* const page = page_cache::get_page(inode, 0);
    KASSERT(page, "writeback seed reload");
    const auto initial_io = task.io_snapshot();
    assign_task_cgroup(task, leaf);
    page_cache::mark_dirty(page);
    assign_task_cgroup(task, root_cgroup());
    page_cache::mark_dirty(page);
    const auto first_charge = initial_io.write_bytes + mm::MINIOS_MM_PAGE_SIZE_BYTES;
    KASSERT(task.io_snapshot().write_bytes == first_charge, "duplicate write charge for a dirty page");
    page_cache::release_page(page);
    constexpr u64 MINIOS_FS_TEST_WRITEBACK_RATE = 2;
    constexpr proc::IoUsage MINIOS_FS_TEST_WRITEBACK_SAMPLE{.writes = 1};
    parent->io_limiter.configure({.wiops = MINIOS_FS_TEST_WRITEBACK_RATE});
    const auto blocked = parent->io_limiter.reserve(MINIOS_FS_TEST_WRITEBACK_SAMPLE, UINT64_MAX);
    u64 retry_us = 0;
    (void)page_cache::shrink_lru(0, &retry_us);
    KASSERT(blocked == UINT64_MAX && retry_us == blocked, "reclaim ignored the owner's ancestor delay");
    KASSERT(!inode->cached_pages.empty(), "rate-limited page disappeared");
    parent->io_limiter.configure({});
    KASSERT(cgroup_remove_child(parent, MINIOS_FS_TEST_WRITEBACK_LEAF), "unlink dirty owner");
    destroy_cgroup(leaf);
    KASSERT(cgroup_descendants(*parent).dying == 1, "dirty page lost its owner");
    const auto users = inode->sb->active_users.load();
    fail_minifs_eviction();
    KASSERT(cgroup_descendants(*parent).dying == 1, "failed writeback dropped its owner");
    KASSERT(inode->sb->active_users.load() == users, "failed eviction changed mount references");
    KASSERT(!parent->io_usage.writes, "failed transfer counted as a write");
    parent->io_limiter.configure({.wiops = MINIOS_FS_TEST_WRITEBACK_RATE});
    KASSERT(page_cache::shrink_lru(0), "writeback retry");
    KASSERT(task.io_snapshot().write_bytes == first_charge, "writeback retry charged the writer again");
    KASSERT(!cgroup_descendants(*parent).dying, "successful writeback retained deleted group");
    KASSERT(inode->sb->active_users.load() == users, "eviction changed mount references");
    if (drivers::virtio_blk::is_real_virtio()) {
        KASSERT(parent->io_usage.writes == 1, "writeback charged the reclaiming thread");
        KASSERT(parent->io_usage.write_bytes == mm::MINIOS_MM_PAGE_SIZE_BYTES, "writeback byte count");
        KASSERT(parent->io_share.latency.average_us(), "missing writeback latency");
        KASSERT(parent->io_limiter.writeback_ready_us(), "missing writeback rate reservation");
    }
    parent->io_limiter.configure({});
    const auto written = parent->io_usage.writes;
    auto* const next = page_cache::get_page(inode, 0);
    KASSERT(next, "second dirty interval");
    page_cache::mark_dirty(next);
    page_cache::release_page(next);
    KASSERT(page_cache::sync_inode(inode), "second writeback");
    KASSERT(parent->io_usage.writes == written, "next dirty interval inherited the old owner");
    auto* const discarded = page_cache::get_page(inode, 0);
    KASSERT(discarded, "discard fixture");
    assign_task_cgroup(task, parent);
    page_cache::mark_dirty(discarded);
    assign_task_cgroup(task, root_cgroup());
    const auto before_discard = task.io_snapshot().cancelled_bytes;
    page_cache::discard_inode(inode);
    KASSERT(task.io_snapshot().cancelled_bytes == before_discard + mm::MINIOS_MM_PAGE_SIZE_BYTES,
            "discarded dirty page missing from task I/O");
    page_cache::release_page(discarded);
    destroy_cgroup(parent);
    KASSERT(group_count() == before, "discard retained writeback owner");
    KASSERT(unlink(MINIOS_FS_TEST_WRITEBACK_PATH), "writeback cleanup");
}

void test_writeback_history(const char* path, void (*fail_eviction)()) {
    page_cache::shrink_lru(0);
    TestFile writer(open(path, MINIOS_FS_RESIZE_CREATE_FLAGS));
    TestFile observer(open(path));
    KASSERT(writer && observer, "open writeback observers");
    const auto bytes = write(writer.get(), "B", 1);
    KASSERT(bytes == 1, "seed dirty page");
    fail_eviction();
    TestFile later(open(path));
    KASSERT(later, "open after writeback failure");
    const auto retried = page_cache::shrink_lru(0);
    KASSERT(retried, "failed dirty page not retained");
    const auto fresh = fsync(later.get());
    KASSERT(fresh, "later open inherited a past error");
    FdTable table;
    file_get(writer.get());
    const auto fd = table.alloc_fd(writer.get());
    KASSERT(fd >= 0, "writeback descriptor");
    const auto alias = table.dup(fd);
    KASSERT(alias >= 0, "duplicate writeback descriptor");
    const auto first = fsync(table.get(alias));
    KASSERT(!first, "successful retry hid an asynchronous writeback error");
    const auto again = fsync(writer.get());
    KASSERT(again, "dup reported one writeback error twice");
    const auto second = fsync(observer.get());
    KASSERT(!second, "independent open lost its writeback error");
    const auto clean = fsync(observer.get());
    KASSERT(clean, "writeback error never cleared");
    char value{};
    const auto read_back = read(later.get(), &value, 1);
    KASSERT(read_back == 1 && value == 'B', "writeback retry changed data");
    const auto removed = unlink(path);
    KASSERT(removed, "cleanup writeback fixture");
}

void test_sync_filesystem() {
    using enum FileError;
    constexpr char MINIOS_FS_TEST_SYNCFS_DIR[] = "/mnt";
    constexpr char MINIOS_FS_TEST_SYNCFS_FILE[] = "/mnt/syncfs-data";
    constexpr char MINIOS_FS_TEST_SYNCFS_OTHER[] = "/tmp/syncfs-other";
    constexpr char MINIOS_FS_TEST_SYNCFS_MARKER[] = "z";
    TestFile file(open(MINIOS_FS_TEST_SYNCFS_FILE, MINIOS_FS_RESIZE_CREATE_FLAGS));
    TestFile other(open(MINIOS_FS_TEST_SYNCFS_OTHER, MINIOS_FS_RESIZE_CREATE_FLAGS));
    TestFile directory(open(MINIOS_FS_TEST_SYNCFS_DIR, MINIOS_FS_OPEN_DIRECTORY_MASK));
    KASSERT(file && other, "syncfs files");
    KASSERT(directory, "syncfs directory");
    // Earlier failure-injection cases may have left an unobserved error.
    (void)syncfs(*directory);
    KASSERT(syncfs(*directory) == MINIOS_FS_ERROR_NONE_CODE, "syncfs baseline");
    KASSERT(write(file.get(), MINIOS_FS_TEST_SYNCFS_MARKER, 1) == 1, "syncfs dirty data");
    KASSERT(write(other.get(), MINIOS_FS_TEST_SYNCFS_MARKER, 1) == 1, "syncfs other data");
    auto& fault = sched::current()->heap_fault;
    fault.remaining = 1;
    const auto failed = syncfs(*directory);
    fault.remaining = 0;
    KASSERT(failed == MINIOS_FS_ERROR_MEMORY_CODE, "syncfs snapshot failure");
    KASSERT(!page_cache::invalidate_inode(file->inode), "syncfs lost dirty page on allocation failure");
    KASSERT(syncfs(*directory) == MINIOS_FS_ERROR_NONE_CODE, "directory syncfs");
    KASSERT(page_cache::invalidate_inode(file->inode), "directory syncfs skipped sibling data");
    KASSERT(!page_cache::invalidate_inode(other->inode), "syncfs crossed filesystems");
    char byte{};
    file->offset = 0;
    KASSERT(read(file.get(), &byte, 1) == 1 && byte == MINIOS_FS_TEST_SYNCFS_MARKER[0], "syncfs readback");
    KASSERT(syncfs(*directory) == MINIOS_FS_ERROR_NONE_CODE, "syncfs access time");
    KASSERT(!file->inode->pending_atime_ns.load(), "syncfs left delayed metadata");
    drivers::virtio_blk::fail_flush_once(1);
    const auto barrier = syncfs(*directory);
    drivers::virtio_blk::fail_flush_once(0);
    KASSERT(barrier == MINIOS_FS_ERROR_IO_CODE, "syncfs ignored device barrier failure");
    KASSERT(syncfs(*directory) == MINIOS_FS_ERROR_NONE_CODE, "syncfs barrier retry");
    page_cache::record_writeback_error(*file->inode);
    KASSERT(syncfs(*file) == MINIOS_FS_ERROR_IO_CODE, "syncfs missed a writeback failure");
    KASSERT(!fsync(file.get()), "syncfs consumed an inode error");
    KASSERT(fsync(file.get()), "fsync repeated an inode error");
    KASSERT(syncfs(*directory) == MINIOS_FS_ERROR_IO_CODE, "syncfs error lost on another description");
    TestFile late(open(MINIOS_FS_TEST_SYNCFS_DIR, MINIOS_FS_OPEN_DIRECTORY_MASK));
    KASSERT(late && syncfs(*late) == MINIOS_FS_ERROR_NONE_CODE, "late syncfs observer inherited acknowledged error");
    KASSERT(unlink(MINIOS_FS_TEST_SYNCFS_FILE), "syncfs data cleanup");
    KASSERT(unlink(MINIOS_FS_TEST_SYNCFS_OTHER), "syncfs other cleanup");
}

void test_overlay_volatile_writeback() {
    using enum FileError;
    constexpr char MINIOS_FS_TEST_VOL_LOWER[] = "/tmp/ovl-vol-lower";
    constexpr char MINIOS_FS_TEST_VOL_UPPER[] = "/tmp/ovl-vol-upper";
    constexpr char MINIOS_FS_TEST_VOL_WORK[] = "/tmp/ovl-vol-work";
    constexpr char MINIOS_FS_TEST_VOL_WORK_TREE[] = "/tmp/ovl-vol-work/work";
    constexpr char MINIOS_FS_TEST_VOL_MERGED[] = "/tmp/ovl-vol-merged";
    constexpr char MINIOS_FS_TEST_VOL_MERGED_FILE[] = "/tmp/ovl-vol-merged/errfile";
    constexpr char MINIOS_FS_TEST_VOL_UPPER_FILE[] = "/tmp/ovl-vol-upper/errfile";
    constexpr char MINIOS_FS_TEST_VOL_SYNC[] = "/tmp/ovl-vol-sync";
    constexpr char MINIOS_FS_TEST_VOL_WORK2[] = "/tmp/ovl-vol-work2";
    constexpr char MINIOS_FS_TEST_VOL_MERGED2[] = "/tmp/ovl-vol-merged2";
    KASSERT(mkdir(MINIOS_FS_TEST_VOL_LOWER), "overlay volatile lower fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_VOL_UPPER), "overlay volatile upper fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_VOL_WORK), "overlay volatile work fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_VOL_MERGED), "overlay volatile mount fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_VOL_WORK2), "overlay volatile retry work fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_VOL_MERGED2), "overlay volatile retry mount fixture");
    page_cache::shrink_lru(0);
    {
        TestFile clear(open(MINIOS_FS_TEST_VOL_SYNC, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(clear, "overlay volatile sync fixture");
        (void)syncfs(*clear);
        KASSERT(syncfs(*clear) == MINIOS_FS_ERROR_NONE_CODE, "overlay volatile sync fixture syncfs");
    }
    const char* const lower_paths[] = {MINIOS_FS_TEST_VOL_LOWER};
    OverlayCreateOptions options{};
    options.mount_volatile = true;
    auto* const sb = create_overlayfs(lower_paths, 1, MINIOS_FS_TEST_VOL_UPPER, nullptr, nullptr, options,
                                      MINIOS_FS_TEST_VOL_WORK, MINIOS_FS_TEST_VOL_MERGED);
    KASSERT(sb != nullptr, "volatile overlay create failed");
    KASSERT(mount(MINIOS_FS_TEST_VOL_MERGED, sb), "volatile overlay mount failed");
    const auto work_tree = path_lookup(MINIOS_FS_TEST_VOL_WORK_TREE);
    KASSERT(work_tree, "volatile overlay work directory missing");
    TestFile overlay(open(MINIOS_FS_TEST_VOL_MERGED_FILE, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(overlay, "volatile overlay write fixture");
    TestFile observer(open(MINIOS_FS_TEST_VOL_UPPER, MINIOS_FS_OPEN_DIRECTORY_MASK));
    KASSERT(observer, "upper observer");
    write_fixture_text(overlay.get(), "A");
    KASSERT(syncfs(*overlay) == MINIOS_FS_ERROR_NONE_CODE, "volatile syncfs before error");
    fail_tmpfs_eviction();
    KASSERT(!fsync(overlay.get()), "volatile fsync ignored upper writeback error");
    KASSERT(syncfs(*overlay) == MINIOS_FS_ERROR_IO_CODE, "volatile syncfs ignored upper writeback error");
    KASSERT(page_cache::shrink_lru(0) == 1, "volatile retry did not flush dirty page");
    KASSERT(!fsync(overlay.get()), "volatile writeback error did not stick");
    TestFile upper(open(MINIOS_FS_TEST_VOL_UPPER_FILE));
    KASSERT(upper, "volatile direct upper sync fixture");
    KASSERT(fsync(upper.get()), "new upper file inherited an old inode error");
    auto* const refused = create_overlayfs(lower_paths, 1, MINIOS_FS_TEST_VOL_UPPER, nullptr, nullptr, options,
                                           MINIOS_FS_TEST_VOL_WORK2, MINIOS_FS_TEST_VOL_MERGED2);
    KASSERT(refused == nullptr, "volatile create ignored unseen upper writeback error");
    FdTable aliases;
    file_get(upper.get());
    const auto original = aliases.alloc_fd(upper.get());
    KASSERT(original >= 0, "upper syncfs descriptor");
    const auto duplicate = aliases.dup(original);
    KASSERT(duplicate >= 0, "duplicate syncfs descriptor");
    KASSERT(syncfs(*aliases.get(duplicate)) == MINIOS_FS_ERROR_IO_CODE, "unseen superblock error was not reported");
    KASSERT(syncfs(*upper) == MINIOS_FS_ERROR_NONE_CODE, "syncfs repeated consumed error");
    KASSERT(syncfs(*observer) == MINIOS_FS_ERROR_IO_CODE, "independent upper observer lost error");
    KASSERT(syncfs(*overlay) == MINIOS_FS_ERROR_IO_CODE, "old volatile mount forgot upper error");
    overlay.reset();
    auto* const retry = create_overlayfs(lower_paths, 1, MINIOS_FS_TEST_VOL_UPPER, nullptr, nullptr, options,
                                         MINIOS_FS_TEST_VOL_WORK2, MINIOS_FS_TEST_VOL_MERGED2);
    KASSERT(retry != nullptr, "volatile create after upper sync failed");
    KASSERT(mount(MINIOS_FS_TEST_VOL_MERGED2, retry), "volatile retry mount failed");
    upper.reset();
    lib::kprintf("[storage] overlay volatile writeback errseq: PASS\n");
}

void test_verity_page_validation() {
    constexpr char MINIOS_FS_TEST_VERITY_PATH[] = "/tmp/verity-page-test";
    constexpr u32 MINIOS_FS_TEST_VERITY_SHA256_ALGORITHM = 1;
    constexpr u32 MINIOS_FS_TEST_VERITY_BLOCK_SIZE = 1024;
    constexpr usize MINIOS_FS_TEST_VERITY_LENGTH = 34000;
    constexpr usize MINIOS_FS_TEST_VERITY_CHUNK = 256;
    constexpr usize MINIOS_FS_TEST_VERITY_PAGE = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    constexpr usize MINIOS_FS_TEST_VERITY_CHECK_OFFSET = 33000;
    constexpr u8 MINIOS_FS_TEST_VERITY_SALT_BASE = 0x20;
    constexpr usize MINIOS_FS_TEST_VERITY_SALT_SIZE = 16;
    constexpr u32 MINIOS_FS_TEST_VERITY_PATTERN_MULTIPLIER = 13;
    constexpr u8 MINIOS_FS_TEST_VERITY_PATTERN_ADDEND = 7;
    constexpr i64 MINIOS_FS_TEST_VERITY_EEXIST = -17;
    constexpr u8 MINIOS_FS_TEST_VERITY_SHA256_DIGEST[32] = {
        0xc3, 0xa0, 0xa8, 0x4d, 0x24, 0xaf, 0x35, 0xd4, 0x6a, 0xb1, 0x19, 0xf8, 0xc6, 0xca, 0x87, 0x9b,
        0x9c, 0x1d, 0x4a, 0x87, 0xd4, 0x0a, 0xcd, 0xee, 0xe1, 0x06, 0x53, 0x2b, 0xb7, 0x73, 0x14, 0x38,
    };
    auto pattern_byte = [](usize index) -> u8 {
        return static_cast<u8>(index * MINIOS_FS_TEST_VERITY_PATTERN_MULTIPLIER + MINIOS_FS_TEST_VERITY_PATTERN_ADDEND);
    };
    TestFile writer(open(MINIOS_FS_TEST_VERITY_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(writer, "fs-verity page validation write fixture");
    for (usize offset = 0; offset < MINIOS_FS_TEST_VERITY_LENGTH; offset += MINIOS_FS_TEST_VERITY_CHUNK) {
        u8 chunk[MINIOS_FS_TEST_VERITY_CHUNK]{};
        const auto remaining = MINIOS_FS_TEST_VERITY_LENGTH - offset;
        const auto count = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        for (usize i = 0; i < count; ++i) {
            chunk[i] = pattern_byte(offset + i);
        }
        KASSERT(write(writer.get(), chunk, count) == static_cast<isize>(count), "fs-verity page validation seed");
    }
    KASSERT(fsync(writer.get()), "fs-verity page validation seed sync");
    u8 salt[MINIOS_FS_TEST_VERITY_SALT_SIZE]{};
    for (usize i = 0; i < sizeof(salt); ++i) {
        salt[i] = static_cast<u8>(MINIOS_FS_TEST_VERITY_SALT_BASE + i);
    }
    const auto enabled = enable_inode_verity(*writer->inode, MINIOS_FS_TEST_VERITY_SHA256_ALGORITHM,
                                             MINIOS_FS_TEST_VERITY_BLOCK_SIZE, salt, sizeof(salt));
    KASSERT(enabled == 0, "enable fs-verity page validation fixture");
    InodeVerityDigest measured{};
    KASSERT(get_inode_verity_digest(*writer->inode, measured), "fs-verity digest fixture");
    KASSERT(measured.algorithm == MINIOS_FS_TEST_VERITY_SHA256_ALGORITHM, "fs-verity digest algorithm");
    KASSERT(measured.size == sizeof(MINIOS_FS_TEST_VERITY_SHA256_DIGEST), "fs-verity digest size");
    KASSERT(memcmp(measured.bytes, MINIOS_FS_TEST_VERITY_SHA256_DIGEST, measured.size) == 0,
            "fs-verity multi-level digest mismatch");
    const auto repeated = enable_inode_verity(*writer->inode, MINIOS_FS_TEST_VERITY_SHA256_ALGORITHM,
                                              MINIOS_FS_TEST_VERITY_BLOCK_SIZE, salt, sizeof(salt));
    KASSERT(repeated == MINIOS_FS_TEST_VERITY_EEXIST, "fs-verity enable should reject duplicate");
    writer.reset();
    TestFile reader(open(MINIOS_FS_TEST_VERITY_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    KASSERT(reader, "fs-verity page validation read fixture");
    u8 byte = 0;
    KASSERT(read(reader.get(), &byte, 1) == 1 && byte == pattern_byte(0), "fs-verity page 0 read");
    reader->offset = MINIOS_FS_TEST_VERITY_CHECK_OFFSET;
    KASSERT(read(reader.get(), &byte, 1) == 1 && byte == pattern_byte(MINIOS_FS_TEST_VERITY_CHECK_OFFSET),
            "fs-verity tail page read");
    TestFile direct(open(MINIOS_FS_TEST_VERITY_PATH, MINIOS_FS_OPEN_RDONLY_MODE | MINIOS_FS_OPEN_DIRECT_MASK));
    KASSERT(direct, "fs-verity direct fallback fixture");
    byte = 0;
    KASSERT(read(direct.get(), &byte, 1) == 1 && byte == pattern_byte(0), "fs-verity direct read fallback");
    direct.reset();
    auto* const valid_mm = mm::mm_create();
    KASSERT(valid_mm, "fs-verity valid mm fixture");
    const auto valid_va =
        mm::mm_mmap_file(valid_mm, reader.get(), 0, MINIOS_FS_TEST_VERITY_PAGE, mm::MINIOS_MM_VMA_READ_MASK, false);
    KASSERT(valid_va != 0, "fs-verity valid mapping");
    KASSERT(mm::do_page_fault(valid_mm, valid_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE),
            "fs-verity valid mmap fault");
    KASSERT(mm::mm_munmap(valid_mm, valid_va, MINIOS_FS_TEST_VERITY_PAGE), "fs-verity valid unmap");
    mm::mm_destroy(valid_mm);
    KASSERT(page_cache::invalidate_inode(reader->inode), "fs-verity page cache drop");
    auto* const scratch = new u8[MINIOS_FS_TEST_VERITY_PAGE];
    KASSERT(scratch, "fs-verity tamper buffer");
    const auto raw = reader->inode->iops->read_page(reader->inode, 0, scratch);
    KASSERT(raw, "fs-verity raw page read");
    scratch[0] ^= 0xff;
    const auto tampered = reader->inode->iops->write_page(reader->inode, 0, scratch);
    delete[] scratch;
    KASSERT(tampered, "fs-verity raw page tamper");
    reader->offset = 0;
    byte = 0x5a;
    const auto failed = read(reader.get(), &byte, 1);
    KASSERT(failed == static_cast<isize>(FileError::MINIOS_FS_ERROR_IO_CODE),
            "corrupted verity read should return EIO");
    KASSERT(byte == 0x5a, "corrupted verity read modified caller buffer");
    auto* const bad_mm = mm::mm_create();
    KASSERT(bad_mm, "fs-verity bad mm fixture");
    const auto bad_va =
        mm::mm_mmap_file(bad_mm, reader.get(), 0, MINIOS_FS_TEST_VERITY_PAGE, mm::MINIOS_MM_VMA_READ_MASK, false);
    KASSERT(bad_va != 0, "fs-verity corrupted mapping");
    u32 fault_signal = 0;
    const auto resolved = mm::do_page_fault(bad_mm, bad_va, arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE, &fault_signal);
    KASSERT(!resolved, "corrupted verity page installed into mapping");
    KASSERT(fault_signal == mm::MINIOS_MM_PAGE_FAULT_SIGBUS, "corrupted verity mapping should signal SIGBUS");
    KASSERT(mm::mm_munmap(bad_mm, bad_va, MINIOS_FS_TEST_VERITY_PAGE), "fs-verity corrupted unmap");
    mm::mm_destroy(bad_mm);
    reader.reset();
    KASSERT(unlink(MINIOS_FS_TEST_VERITY_PATH), "fs-verity validation fixture cleanup");
    lib::kprintf("[storage] fs-verity page/mmap validation: PASS\n");
}

void test_overlay_xino_overflow() {
    constexpr char MINIOS_FS_TEST_XINO_LOWER[] = "/tmp/xino-ovl-lower";
    constexpr char MINIOS_FS_TEST_XINO_OTHER[] = "/tmp/xino-ovl-other";
    constexpr char MINIOS_FS_TEST_XINO_UPPER[] = "/tmp/xino-ovl-upper";
    constexpr char MINIOS_FS_TEST_XINO_WORK_ON[] = "/tmp/xino-ovl-work-on";
    constexpr char MINIOS_FS_TEST_XINO_WORK_OFF[] = "/tmp/xino-ovl-work-off";
    constexpr char MINIOS_FS_TEST_XINO_DIR_ONE[] = "/tmp/xino-ovl-other/overflow-dir";
    constexpr char MINIOS_FS_TEST_XINO_DIR_TWO[] = "/tmp/xino-ovl-other/overflow-dir-two";
    constexpr char MINIOS_FS_TEST_XINO_FILE[] = "/tmp/xino-ovl-other/overflow-file";
    constexpr char MINIOS_FS_TEST_XINO_DIR_ONE_NAME[] = "overflow-dir";
    constexpr char MINIOS_FS_TEST_XINO_DIR_TWO_NAME[] = "overflow-dir-two";
    constexpr char MINIOS_FS_TEST_XINO_FILE_NAME[] = "overflow-file";
    constexpr u64 MINIOS_FS_TEST_XINO_HIGH_SHIFT = 62;
    constexpr u64 MINIOS_FS_TEST_XINO_OVERFLOW_PREFIX = 1ULL << 63;
    constexpr u64 MINIOS_FS_TEST_XINO_DIR_ONE_INO = MINIOS_FS_TEST_XINO_OVERFLOW_PREFIX | 0x1111ULL;
    constexpr u64 MINIOS_FS_TEST_XINO_DIR_TWO_INO = MINIOS_FS_TEST_XINO_OVERFLOW_PREFIX | 0x3333ULL;
    constexpr u64 MINIOS_FS_TEST_XINO_FILE_INO = MINIOS_FS_TEST_XINO_OVERFLOW_PREFIX | 0x2222ULL;
    constexpr u64 MINIOS_FS_TEST_XINO_RESERVED_PREFIX = 1;
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_LOWER), "xino overflow lower fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_OTHER), "xino overflow other fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_UPPER), "xino overflow upper fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_WORK_ON), "xino overflow work fixture");
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_WORK_OFF), "xino overflow off work fixture");
    auto* const other_sb = create_tmpfs();
    KASSERT(other_sb != nullptr, "xino overflow second tmpfs");
    KASSERT(mount(MINIOS_FS_TEST_XINO_OTHER, other_sb), "xino overflow second tmpfs mount");
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_DIR_ONE), "xino overflow directory one");
    KASSERT(mkdir(MINIOS_FS_TEST_XINO_DIR_TWO), "xino overflow directory two");
    {
        TestFile file(open(MINIOS_FS_TEST_XINO_FILE, MINIOS_FS_RESIZE_CREATE_FLAGS));
        KASSERT(file, "xino overflow file fixture");
    }
    auto* raw_dir_one = lookup_inode(MINIOS_FS_TEST_XINO_DIR_ONE);
    KASSERT(raw_dir_one != nullptr, "xino overflow raw directory one");
    raw_dir_one->ino = MINIOS_FS_TEST_XINO_DIR_ONE_INO;
    inode_put_ref(raw_dir_one);
    auto* raw_dir_two = lookup_inode(MINIOS_FS_TEST_XINO_DIR_TWO);
    KASSERT(raw_dir_two != nullptr, "xino overflow raw directory two");
    raw_dir_two->ino = MINIOS_FS_TEST_XINO_DIR_TWO_INO;
    inode_put_ref(raw_dir_two);
    auto* raw_file = lookup_inode(MINIOS_FS_TEST_XINO_FILE);
    KASSERT(raw_file != nullptr, "xino overflow raw file");
    raw_file->ino = MINIOS_FS_TEST_XINO_FILE_INO;
    inode_put_ref(raw_file);
    const char* const lower_paths[] = {MINIOS_FS_TEST_XINO_LOWER, MINIOS_FS_TEST_XINO_OTHER};
    OverlayCreateOptions on_options{};
    on_options.xino = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_ON;
    auto* const sb_on = create_overlayfs(lower_paths, 2, MINIOS_FS_TEST_XINO_UPPER, nullptr, nullptr, on_options,
                                         MINIOS_FS_TEST_XINO_WORK_ON, nullptr);
    KASSERT(sb_on != nullptr, "xino overflow on overlay create");
    KASSERT(sb_on->root != nullptr, "xino overflow on overlay root");
    auto* const on_root = sb_on->root->inode.load();
    KASSERT(on_root != nullptr, "xino overflow on overlay root inode");
    const auto dir_one = on_root->iops->lookup(on_root, MINIOS_FS_TEST_XINO_DIR_ONE_NAME, nullptr);
    const auto dir_two = on_root->iops->lookup(on_root, MINIOS_FS_TEST_XINO_DIR_TWO_NAME, nullptr);
    const auto dir_file = on_root->iops->lookup(on_root, MINIOS_FS_TEST_XINO_FILE_NAME, nullptr);
    KASSERT(!dir_one.failed && dir_one.inode != nullptr, "xino overflow first directory lookup");
    KASSERT(!dir_two.failed && dir_two.inode != nullptr, "xino overflow second directory lookup");
    KASSERT(!dir_file.failed && dir_file.inode != nullptr, "xino overflow file lookup");
    KASSERT((dir_one.inode->ino >> MINIOS_FS_TEST_XINO_HIGH_SHIFT) == MINIOS_FS_TEST_XINO_RESERVED_PREFIX,
            "xino overflow directory did not use reserved range");
    KASSERT((dir_two.inode->ino >> MINIOS_FS_TEST_XINO_HIGH_SHIFT) == MINIOS_FS_TEST_XINO_RESERVED_PREFIX,
            "xino second overflow directory did not use reserved range");
    KASSERT(dir_one.inode->ino != dir_two.inode->ino, "xino overflow directories shared inode number");
    KASSERT(dir_file.inode->ino == MINIOS_FS_TEST_XINO_FILE_INO, "xino overflow file changed inode number");
    OverlayCreateOptions off_options{};
    off_options.xino = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_OFF;
    auto* const sb_off = create_overlayfs(lower_paths, 2, MINIOS_FS_TEST_XINO_UPPER, nullptr, nullptr, off_options,
                                          MINIOS_FS_TEST_XINO_WORK_OFF, nullptr);
    KASSERT(sb_off != nullptr, "xino overflow off overlay create");
    KASSERT(sb_off->root != nullptr, "xino overflow off overlay root");
    auto* const off_root = sb_off->root->inode.load();
    KASSERT(off_root != nullptr, "xino overflow off overlay root inode");
    const auto off_dir = off_root->iops->lookup(off_root, MINIOS_FS_TEST_XINO_DIR_ONE_NAME, nullptr);
    const auto off_file = off_root->iops->lookup(off_root, MINIOS_FS_TEST_XINO_FILE_NAME, nullptr);
    KASSERT(!off_dir.failed && off_dir.inode != nullptr, "xino overflow off directory lookup");
    KASSERT(!off_file.failed && off_file.inode != nullptr, "xino overflow off file lookup");
    KASSERT((off_dir.inode->ino >> MINIOS_FS_TEST_XINO_HIGH_SHIFT) == 0, "xino off directory entered xino range");
    KASSERT(off_dir.inode->ino != MINIOS_FS_TEST_XINO_DIR_ONE_INO, "xino off directory kept backing inode");
    KASSERT(off_file.inode->ino == MINIOS_FS_TEST_XINO_FILE_INO, "xino off file changed inode number");
    lib::kprintf("[storage] overlay xino overflow directory inode range: PASS\n");
}

void test_minifs_verity_persistence() {
    constexpr char MINIOS_FS_TEST_MINIFS_VERITY_PATH[] = "/mnt/verity-reboot";
    constexpr u32 MINIOS_FS_TEST_MINIFS_VERITY_ALGORITHM = 1;
    constexpr u32 MINIOS_FS_TEST_MINIFS_VERITY_BLOCK_BYTES = 1024;
    constexpr usize MINIOS_FS_TEST_MINIFS_VERITY_LENGTH = 5000;
    constexpr usize MINIOS_FS_TEST_MINIFS_VERITY_CHUNK = 256;
    constexpr usize MINIOS_FS_TEST_MINIFS_VERITY_SALT_SIZE = 16;
    constexpr u32 MINIOS_FS_TEST_MINIFS_VERITY_MULTIPLIER = 13;
    constexpr u8 MINIOS_FS_TEST_MINIFS_VERITY_ADDEND = 7;
    constexpr usize MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE = 1217;
    constexpr usize MINIOS_FS_TEST_MINIFS_VERITY_CERT_SIZE = 803;
    constexpr u8 MINIOS_FS_TEST_MINIFS_VERITY_CERT[MINIOS_FS_TEST_MINIFS_VERITY_CERT_SIZE] = {
        0x30, 0x82, 0x03, 0x1F, 0x30, 0x82, 0x02, 0x07, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x46, 0x34, 0x31,
        0x6A, 0x8B, 0xDD, 0xD9, 0xFA, 0x81, 0xE6, 0x5F, 0x5E, 0xBA, 0x63, 0x7F, 0xF3, 0x3F, 0x01, 0x19, 0xB0, 0x30,
        0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x30, 0x1F, 0x31, 0x1D,
        0x30, 0x1B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x14, 0x4D, 0x69, 0x6E, 0x69, 0x4F, 0x53, 0x20, 0x66, 0x73,
        0x76, 0x65, 0x72, 0x69, 0x74, 0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1E, 0x17, 0x0D, 0x32, 0x36, 0x31,
        0x32, 0x33, 0x31, 0x31, 0x32, 0x34, 0x38, 0x35, 0x34, 0x5A, 0x17, 0x0D, 0x33, 0x36, 0x31, 0x32, 0x32, 0x38,
        0x31, 0x32, 0x34, 0x38, 0x35, 0x34, 0x5A, 0x30, 0x1F, 0x31, 0x1D, 0x30, 0x1B, 0x06, 0x03, 0x55, 0x04, 0x03,
        0x0C, 0x14, 0x4D, 0x69, 0x6E, 0x69, 0x4F, 0x53, 0x20, 0x66, 0x73, 0x76, 0x65, 0x72, 0x69, 0x74, 0x79, 0x20,
        0x74, 0x65, 0x73, 0x74, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D,
        0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A, 0x02, 0x82, 0x01, 0x01,
        0x00, 0x98, 0x86, 0xD2, 0xDC, 0xDB, 0x12, 0x93, 0x82, 0xA8, 0xC7, 0x3A, 0x54, 0x88, 0x57, 0xEC, 0x64, 0xE5,
        0x59, 0x32, 0x15, 0xDD, 0xDF, 0x48, 0x4A, 0x6A, 0xAF, 0x1F, 0x39, 0xAA, 0xFD, 0xFE, 0x08, 0x78, 0x29, 0x47,
        0x32, 0xAB, 0x10, 0xC0, 0xA3, 0x23, 0x80, 0xCB, 0x17, 0xAD, 0x20, 0x19, 0x39, 0x27, 0x22, 0xD1, 0xF5, 0x7C,
        0x05, 0x3D, 0x2F, 0x23, 0x96, 0x56, 0xB9, 0x59, 0xCD, 0x17, 0x80, 0xC2, 0x8E, 0xEF, 0x0F, 0x42, 0x21, 0xF6,
        0x7D, 0x88, 0x11, 0x8D, 0xE5, 0x19, 0x2E, 0x35, 0xA5, 0x3A, 0x7B, 0xAC, 0xBE, 0xB6, 0x7F, 0x72, 0x61, 0x77,
        0x38, 0xEF, 0xAC, 0x72, 0xE9, 0xD0, 0x85, 0xAA, 0x01, 0x4D, 0x43, 0x40, 0x44, 0x47, 0x35, 0xB5, 0xA5, 0xDA,
        0x38, 0x79, 0xF6, 0xB7, 0x33, 0x56, 0x73, 0xCD, 0xD4, 0x7B, 0x3B, 0xE3, 0xEC, 0xAA, 0x67, 0x02, 0x3E, 0xAF,
        0x5E, 0x57, 0x7E, 0x8F, 0x78, 0x1E, 0x55, 0x46, 0xB4, 0xD3, 0xBA, 0x62, 0x0F, 0xB1, 0xD0, 0x66, 0x35, 0x96,
        0xA7, 0x8B, 0xE2, 0x69, 0x64, 0xBD, 0x84, 0xCB, 0xD6, 0xE6, 0x05, 0x34, 0xB3, 0x40, 0xDA, 0x23, 0x9D, 0xB1,
        0x71, 0xE4, 0x2D, 0x91, 0xB4, 0x20, 0x77, 0x8D, 0xEE, 0x94, 0x7E, 0xCF, 0xE8, 0xFC, 0x36, 0x32, 0xE4, 0xBF,
        0x41, 0x18, 0x2A, 0x60, 0xEF, 0xD0, 0xC5, 0xB6, 0x63, 0xCE, 0x8E, 0x69, 0xB7, 0xBF, 0xC9, 0xF8, 0x5D, 0xBA,
        0x61, 0x8B, 0x31, 0xB2, 0xFE, 0x90, 0xFC, 0x00, 0x56, 0x48, 0x6D, 0x25, 0x31, 0xD2, 0x3E, 0x04, 0x37, 0xE1,
        0xA8, 0xF2, 0x99, 0x1B, 0x66, 0x7C, 0x8C, 0x45, 0x14, 0x0A, 0x4F, 0x0B, 0x95, 0x7A, 0x06, 0x14, 0x45, 0x9D,
        0xEC, 0xD2, 0x88, 0x5A, 0x75, 0xA1, 0x3C, 0x54, 0xE3, 0x5D, 0x42, 0xA7, 0x55, 0x87, 0x67, 0xA6, 0x49, 0x0B,
        0x7F, 0x1B, 0xF4, 0xB8, 0x9D, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x53, 0x30, 0x51, 0x30, 0x1D, 0x06, 0x03,
        0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x5B, 0x3A, 0x71, 0x68, 0xD7, 0x2F, 0x53, 0x3C, 0xE5, 0x06, 0x3F,
        0x46, 0x5A, 0xEA, 0xDE, 0xF0, 0xDE, 0xE1, 0x8D, 0xDE, 0x30, 0x1F, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x18,
        0x30, 0x16, 0x80, 0x14, 0x5B, 0x3A, 0x71, 0x68, 0xD7, 0x2F, 0x53, 0x3C, 0xE5, 0x06, 0x3F, 0x46, 0x5A, 0xEA,
        0xDE, 0xF0, 0xDE, 0xE1, 0x8D, 0xDE, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01, 0x01, 0xFF, 0x04, 0x05,
        0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
        0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x19, 0x72, 0x6D, 0xD1, 0xA3, 0xEE, 0x3D, 0x62, 0xF9, 0x0B, 0xC9,
        0x0B, 0x83, 0xCC, 0x4B, 0xCB, 0xEB, 0xFE, 0x79, 0xF2, 0x5C, 0x97, 0x5E, 0xC8, 0xF6, 0xCE, 0x55, 0x1E, 0x45,
        0x2E, 0x38, 0x45, 0x11, 0xB1, 0x13, 0xA1, 0x7B, 0x26, 0x98, 0xFB, 0x41, 0x13, 0xF5, 0x73, 0xE3, 0x17, 0x5A,
        0xAE, 0x10, 0x0E, 0x99, 0x4C, 0x59, 0xA7, 0xA7, 0x39, 0xF3, 0x05, 0x7E, 0x9D, 0xD5, 0x0D, 0x7B, 0xB7, 0xA2,
        0x87, 0x0F, 0x8A, 0x2F, 0x2F, 0xC7, 0x87, 0xB6, 0x50, 0xB2, 0xA0, 0x5E, 0xED, 0x7A, 0x52, 0x3C, 0x35, 0xF6,
        0xCC, 0xC7, 0xC1, 0x41, 0xA1, 0xA5, 0x8D, 0xA2, 0x01, 0x5F, 0xA8, 0x00, 0xD5, 0x7B, 0xBC, 0x71, 0x61, 0xA3,
        0xC9, 0x35, 0x9F, 0x86, 0xA6, 0x42, 0x00, 0x1C, 0x49, 0x4E, 0x1C, 0x0E, 0xA4, 0x18, 0x51, 0x01, 0xBB, 0xD0,
        0xCA, 0x34, 0x55, 0xC2, 0x46, 0xDF, 0x97, 0x04, 0x36, 0x57, 0x8F, 0xAE, 0x65, 0xDA, 0x74, 0xDB, 0x9D, 0x61,
        0x1C, 0x81, 0xA8, 0x54, 0x23, 0xC1, 0x0D, 0xB8, 0x1F, 0xDD, 0x4D, 0xB1, 0x76, 0xC6, 0x2C, 0xDC, 0xE7, 0x36,
        0x97, 0x5B, 0xF3, 0xED, 0xD7, 0x38, 0x9E, 0x8E, 0x9B, 0x7A, 0xC5, 0x4B, 0xCF, 0x1A, 0xD9, 0x59, 0x71, 0x99,
        0xFE, 0x28, 0xB1, 0x65, 0x5F, 0x98, 0xFB, 0x26, 0x48, 0xFB, 0xE7, 0xEE, 0xDB, 0xC8, 0x64, 0x43, 0x3B, 0xE5,
        0x33, 0x54, 0x35, 0xD3, 0x05, 0x8D, 0x3F, 0xAC, 0x17, 0x9E, 0xFB, 0x35, 0xD8, 0x71, 0x6C, 0xD2, 0x33, 0xB3,
        0x3A, 0xE2, 0x96, 0x18, 0x5D, 0x70, 0xE8, 0x52, 0x64, 0x13, 0xD0, 0xD8, 0x31, 0xA4, 0x08, 0xA5, 0x90, 0x39,
        0xD3, 0x3B, 0xB3, 0x40, 0xF9, 0xD7, 0xF0, 0x35, 0x91, 0xAF, 0x6C, 0xB4, 0x27, 0xA5, 0x40, 0x13, 0x1F, 0x1E,
        0x86, 0xE6, 0xC8, 0x02, 0xAF, 0x77, 0x8D, 0x3C, 0xDD, 0x93, 0x64,
    };
    constexpr u8 MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE[MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE] = {
        0x30, 0x82, 0x04, 0xBD, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02, 0xA0, 0x82, 0x04,
        0xAE, 0x30, 0x82, 0x04, 0xAA, 0x02, 0x01, 0x01, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
        0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
        0xA0, 0x82, 0x03, 0x23, 0x30, 0x82, 0x03, 0x1F, 0x30, 0x82, 0x02, 0x07, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02,
        0x14, 0x46, 0x34, 0x31, 0x6A, 0x8B, 0xDD, 0xD9, 0xFA, 0x81, 0xE6, 0x5F, 0x5E, 0xBA, 0x63, 0x7F, 0xF3, 0x3F,
        0x01, 0x19, 0xB0, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
        0x30, 0x1F, 0x31, 0x1D, 0x30, 0x1B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x14, 0x4D, 0x69, 0x6E, 0x69, 0x4F,
        0x53, 0x20, 0x66, 0x73, 0x76, 0x65, 0x72, 0x69, 0x74, 0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x30, 0x1E, 0x17,
        0x0D, 0x32, 0x36, 0x31, 0x32, 0x33, 0x31, 0x31, 0x32, 0x34, 0x38, 0x35, 0x34, 0x5A, 0x17, 0x0D, 0x33, 0x36,
        0x31, 0x32, 0x32, 0x38, 0x31, 0x32, 0x34, 0x38, 0x35, 0x34, 0x5A, 0x30, 0x1F, 0x31, 0x1D, 0x30, 0x1B, 0x06,
        0x03, 0x55, 0x04, 0x03, 0x0C, 0x14, 0x4D, 0x69, 0x6E, 0x69, 0x4F, 0x53, 0x20, 0x66, 0x73, 0x76, 0x65, 0x72,
        0x69, 0x74, 0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86,
        0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0F, 0x00, 0x30, 0x82, 0x01, 0x0A,
        0x02, 0x82, 0x01, 0x01, 0x00, 0x98, 0x86, 0xD2, 0xDC, 0xDB, 0x12, 0x93, 0x82, 0xA8, 0xC7, 0x3A, 0x54, 0x88,
        0x57, 0xEC, 0x64, 0xE5, 0x59, 0x32, 0x15, 0xDD, 0xDF, 0x48, 0x4A, 0x6A, 0xAF, 0x1F, 0x39, 0xAA, 0xFD, 0xFE,
        0x08, 0x78, 0x29, 0x47, 0x32, 0xAB, 0x10, 0xC0, 0xA3, 0x23, 0x80, 0xCB, 0x17, 0xAD, 0x20, 0x19, 0x39, 0x27,
        0x22, 0xD1, 0xF5, 0x7C, 0x05, 0x3D, 0x2F, 0x23, 0x96, 0x56, 0xB9, 0x59, 0xCD, 0x17, 0x80, 0xC2, 0x8E, 0xEF,
        0x0F, 0x42, 0x21, 0xF6, 0x7D, 0x88, 0x11, 0x8D, 0xE5, 0x19, 0x2E, 0x35, 0xA5, 0x3A, 0x7B, 0xAC, 0xBE, 0xB6,
        0x7F, 0x72, 0x61, 0x77, 0x38, 0xEF, 0xAC, 0x72, 0xE9, 0xD0, 0x85, 0xAA, 0x01, 0x4D, 0x43, 0x40, 0x44, 0x47,
        0x35, 0xB5, 0xA5, 0xDA, 0x38, 0x79, 0xF6, 0xB7, 0x33, 0x56, 0x73, 0xCD, 0xD4, 0x7B, 0x3B, 0xE3, 0xEC, 0xAA,
        0x67, 0x02, 0x3E, 0xAF, 0x5E, 0x57, 0x7E, 0x8F, 0x78, 0x1E, 0x55, 0x46, 0xB4, 0xD3, 0xBA, 0x62, 0x0F, 0xB1,
        0xD0, 0x66, 0x35, 0x96, 0xA7, 0x8B, 0xE2, 0x69, 0x64, 0xBD, 0x84, 0xCB, 0xD6, 0xE6, 0x05, 0x34, 0xB3, 0x40,
        0xDA, 0x23, 0x9D, 0xB1, 0x71, 0xE4, 0x2D, 0x91, 0xB4, 0x20, 0x77, 0x8D, 0xEE, 0x94, 0x7E, 0xCF, 0xE8, 0xFC,
        0x36, 0x32, 0xE4, 0xBF, 0x41, 0x18, 0x2A, 0x60, 0xEF, 0xD0, 0xC5, 0xB6, 0x63, 0xCE, 0x8E, 0x69, 0xB7, 0xBF,
        0xC9, 0xF8, 0x5D, 0xBA, 0x61, 0x8B, 0x31, 0xB2, 0xFE, 0x90, 0xFC, 0x00, 0x56, 0x48, 0x6D, 0x25, 0x31, 0xD2,
        0x3E, 0x04, 0x37, 0xE1, 0xA8, 0xF2, 0x99, 0x1B, 0x66, 0x7C, 0x8C, 0x45, 0x14, 0x0A, 0x4F, 0x0B, 0x95, 0x7A,
        0x06, 0x14, 0x45, 0x9D, 0xEC, 0xD2, 0x88, 0x5A, 0x75, 0xA1, 0x3C, 0x54, 0xE3, 0x5D, 0x42, 0xA7, 0x55, 0x87,
        0x67, 0xA6, 0x49, 0x0B, 0x7F, 0x1B, 0xF4, 0xB8, 0x9D, 0x02, 0x03, 0x01, 0x00, 0x01, 0xA3, 0x53, 0x30, 0x51,
        0x30, 0x1D, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x16, 0x04, 0x14, 0x5B, 0x3A, 0x71, 0x68, 0xD7, 0x2F, 0x53,
        0x3C, 0xE5, 0x06, 0x3F, 0x46, 0x5A, 0xEA, 0xDE, 0xF0, 0xDE, 0xE1, 0x8D, 0xDE, 0x30, 0x1F, 0x06, 0x03, 0x55,
        0x1D, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x5B, 0x3A, 0x71, 0x68, 0xD7, 0x2F, 0x53, 0x3C, 0xE5, 0x06,
        0x3F, 0x46, 0x5A, 0xEA, 0xDE, 0xF0, 0xDE, 0xE1, 0x8D, 0xDE, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x1D, 0x13, 0x01,
        0x01, 0xFF, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xFF, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7,
        0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x19, 0x72, 0x6D, 0xD1, 0xA3, 0xEE, 0x3D,
        0x62, 0xF9, 0x0B, 0xC9, 0x0B, 0x83, 0xCC, 0x4B, 0xCB, 0xEB, 0xFE, 0x79, 0xF2, 0x5C, 0x97, 0x5E, 0xC8, 0xF6,
        0xCE, 0x55, 0x1E, 0x45, 0x2E, 0x38, 0x45, 0x11, 0xB1, 0x13, 0xA1, 0x7B, 0x26, 0x98, 0xFB, 0x41, 0x13, 0xF5,
        0x73, 0xE3, 0x17, 0x5A, 0xAE, 0x10, 0x0E, 0x99, 0x4C, 0x59, 0xA7, 0xA7, 0x39, 0xF3, 0x05, 0x7E, 0x9D, 0xD5,
        0x0D, 0x7B, 0xB7, 0xA2, 0x87, 0x0F, 0x8A, 0x2F, 0x2F, 0xC7, 0x87, 0xB6, 0x50, 0xB2, 0xA0, 0x5E, 0xED, 0x7A,
        0x52, 0x3C, 0x35, 0xF6, 0xCC, 0xC7, 0xC1, 0x41, 0xA1, 0xA5, 0x8D, 0xA2, 0x01, 0x5F, 0xA8, 0x00, 0xD5, 0x7B,
        0xBC, 0x71, 0x61, 0xA3, 0xC9, 0x35, 0x9F, 0x86, 0xA6, 0x42, 0x00, 0x1C, 0x49, 0x4E, 0x1C, 0x0E, 0xA4, 0x18,
        0x51, 0x01, 0xBB, 0xD0, 0xCA, 0x34, 0x55, 0xC2, 0x46, 0xDF, 0x97, 0x04, 0x36, 0x57, 0x8F, 0xAE, 0x65, 0xDA,
        0x74, 0xDB, 0x9D, 0x61, 0x1C, 0x81, 0xA8, 0x54, 0x23, 0xC1, 0x0D, 0xB8, 0x1F, 0xDD, 0x4D, 0xB1, 0x76, 0xC6,
        0x2C, 0xDC, 0xE7, 0x36, 0x97, 0x5B, 0xF3, 0xED, 0xD7, 0x38, 0x9E, 0x8E, 0x9B, 0x7A, 0xC5, 0x4B, 0xCF, 0x1A,
        0xD9, 0x59, 0x71, 0x99, 0xFE, 0x28, 0xB1, 0x65, 0x5F, 0x98, 0xFB, 0x26, 0x48, 0xFB, 0xE7, 0xEE, 0xDB, 0xC8,
        0x64, 0x43, 0x3B, 0xE5, 0x33, 0x54, 0x35, 0xD3, 0x05, 0x8D, 0x3F, 0xAC, 0x17, 0x9E, 0xFB, 0x35, 0xD8, 0x71,
        0x6C, 0xD2, 0x33, 0xB3, 0x3A, 0xE2, 0x96, 0x18, 0x5D, 0x70, 0xE8, 0x52, 0x64, 0x13, 0xD0, 0xD8, 0x31, 0xA4,
        0x08, 0xA5, 0x90, 0x39, 0xD3, 0x3B, 0xB3, 0x40, 0xF9, 0xD7, 0xF0, 0x35, 0x91, 0xAF, 0x6C, 0xB4, 0x27, 0xA5,
        0x40, 0x13, 0x1F, 0x1E, 0x86, 0xE6, 0xC8, 0x02, 0xAF, 0x77, 0x8D, 0x3C, 0xDD, 0x93, 0x64, 0x31, 0x82, 0x01,
        0x60, 0x30, 0x82, 0x01, 0x5C, 0x02, 0x01, 0x01, 0x30, 0x37, 0x30, 0x1F, 0x31, 0x1D, 0x30, 0x1B, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0C, 0x14, 0x4D, 0x69, 0x6E, 0x69, 0x4F, 0x53, 0x20, 0x66, 0x73, 0x76, 0x65, 0x72, 0x69,
        0x74, 0x79, 0x20, 0x74, 0x65, 0x73, 0x74, 0x02, 0x14, 0x46, 0x34, 0x31, 0x6A, 0x8B, 0xDD, 0xD9, 0xFA, 0x81,
        0xE6, 0x5F, 0x5E, 0xBA, 0x63, 0x7F, 0xF3, 0x3F, 0x01, 0x19, 0xB0, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48,
        0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
        0x01, 0x05, 0x00, 0x04, 0x82, 0x01, 0x00, 0x8C, 0x5F, 0x6E, 0x53, 0x25, 0x75, 0x1E, 0x9D, 0x92, 0x1B, 0x88,
        0xFE, 0xB0, 0x63, 0xDB, 0xAF, 0x3B, 0x63, 0xF8, 0x47, 0xC8, 0x1B, 0x84, 0x63, 0x19, 0x1B, 0x2E, 0xA6, 0x3E,
        0x4F, 0x1C, 0xAB, 0x60, 0x72, 0xFD, 0xC6, 0x8C, 0x70, 0x06, 0x9C, 0x5C, 0x32, 0x6F, 0x0E, 0x35, 0xCC, 0x8A,
        0xE1, 0xB8, 0x0B, 0x27, 0x75, 0xBC, 0xEB, 0xBA, 0x86, 0xB6, 0x28, 0xA3, 0x31, 0x9D, 0xB9, 0xB7, 0x4E, 0xC6,
        0x46, 0xBF, 0xB0, 0x98, 0x72, 0xBB, 0x31, 0x5C, 0x0D, 0x31, 0xE1, 0xBF, 0xC2, 0x82, 0xF8, 0x62, 0x30, 0xC8,
        0x1B, 0xC1, 0x5F, 0x58, 0x1B, 0xAB, 0x95, 0xEE, 0x55, 0x5A, 0xF7, 0x0C, 0x74, 0x89, 0xFB, 0x70, 0xD3, 0xF1,
        0x79, 0x0C, 0x9F, 0xE1, 0x93, 0x8F, 0xFA, 0x96, 0x5E, 0xB0, 0x5D, 0xB5, 0xEC, 0xC9, 0x19, 0xF9, 0x49, 0xE8,
        0x35, 0xF0, 0x4C, 0xFC, 0xF0, 0x3F, 0x0F, 0x12, 0xBF, 0x16, 0x54, 0x0C, 0x14, 0x22, 0xB5, 0x40, 0x66, 0x42,
        0x1A, 0xDC, 0x3C, 0x98, 0x2E, 0xF4, 0x9A, 0xA0, 0x6B, 0x06, 0xE9, 0xED, 0x61, 0x1B, 0x2B, 0x9A, 0x83, 0x88,
        0xAC, 0x64, 0xD5, 0x7C, 0x32, 0xC4, 0x1B, 0xB5, 0xBD, 0x32, 0x96, 0xC5, 0x3D, 0x34, 0x87, 0x4C, 0x91, 0x61,
        0x80, 0x85, 0xB6, 0x44, 0x68, 0xBF, 0x7F, 0x06, 0xF3, 0x8D, 0x32, 0x3E, 0xBE, 0x32, 0xD1, 0x5D, 0x8D, 0xF9,
        0x68, 0x63, 0xE0, 0xF3, 0x01, 0x1C, 0xB6, 0x57, 0xE6, 0xA1, 0xC5, 0x99, 0xE6, 0xAE, 0x74, 0x29, 0xBA, 0x5B,
        0x79, 0xBB, 0x3D, 0xA9, 0x62, 0x79, 0xCE, 0x68, 0x25, 0xB9, 0xBA, 0xA4, 0x2F, 0x96, 0x63, 0x77, 0xF1, 0x92,
        0x30, 0xFA, 0x50, 0x44, 0xC6, 0x45, 0xAA, 0x0E, 0x41, 0x3A, 0xBA, 0x0F, 0xD9, 0x22, 0x18, 0xD5, 0xD3, 0xBB,
        0x0B, 0x5D, 0xDC, 0x1A, 0x26, 0x60, 0x6D, 0xB6, 0x76, 0x70, 0x02,
    };

    constexpr i64 MINIOS_FS_TEST_MINIFS_VERITY_EINVAL = -22;
    constexpr i64 MINIOS_FS_TEST_MINIFS_VERITY_EMSGSIZE = -90;
    constexpr u8 MINIOS_FS_TEST_MINIFS_VERITY_DIGEST[32] = {
        0x66, 0x40, 0xff, 0x73, 0x0d, 0x00, 0x7d, 0x67, 0x1c, 0x67, 0x2f, 0xcc, 0xce, 0x29, 0xce, 0x3b,
        0x67, 0x00, 0xb7, 0xb9, 0xef, 0x44, 0xc9, 0x57, 0xff, 0x41, 0x49, 0x35, 0x3e, 0x2b, 0x90, 0xb8,
    };
    auto pattern_byte = [](usize index) -> u8 {
        return static_cast<u8>(index * MINIOS_FS_TEST_MINIFS_VERITY_MULTIPLIER + MINIOS_FS_TEST_MINIFS_VERITY_ADDEND);
    };
    const auto keyring_added = keyring_verity_add_cert("minios-minifs-test", MINIOS_FS_TEST_MINIFS_VERITY_CERT,
                                                       MINIOS_FS_TEST_MINIFS_VERITY_CERT_SIZE);
    KASSERT(keyring_added > 0, "minifs fsverity keyring certificate add");
    TestFile existing(open(MINIOS_FS_TEST_MINIFS_VERITY_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    if (existing) {
        KASSERT(existing->inode->verity_capable, "minifs verity capable lost across reboot");
        KASSERT(existing->inode->verity_active, "minifs verity state lost across reboot");
        InodeVerityDigest measured{};
        KASSERT(get_inode_verity_digest(*existing->inode, measured), "minifs verity digest unavailable after reboot");
        KASSERT(measured.algorithm == MINIOS_FS_TEST_MINIFS_VERITY_ALGORITHM, "minifs verity algorithm changed");
        KASSERT(measured.size == sizeof(MINIOS_FS_TEST_MINIFS_VERITY_DIGEST), "minifs verity digest size changed");
        KASSERT(memcmp(measured.bytes, MINIOS_FS_TEST_MINIFS_VERITY_DIGEST, measured.size) == 0,
                "minifs verity digest changed across reboot");
        auto* const content = new u8[MINIOS_FS_TEST_MINIFS_VERITY_LENGTH];
        KASSERT(content, "minifs verity read buffer");
        const auto got = read(existing.get(), content, MINIOS_FS_TEST_MINIFS_VERITY_LENGTH);
        if (got != static_cast<isize>(MINIOS_FS_TEST_MINIFS_VERITY_LENGTH)) {
            delete[] content;
            KPANIC("minifs verity read length changed across reboot");
        }
        for (usize i = 0; i < MINIOS_FS_TEST_MINIFS_VERITY_LENGTH; ++i) {
            if (content[i] != pattern_byte(i)) {
                delete[] content;
                KPANIC("minifs verity content changed across reboot");
            }
        }
        delete[] content;
        KASSERT(!existing->inode->verity_tree_invalid, "minifs verity tree failed to rebuild after reboot");
        KASSERT(existing->inode->verity_signature_size == MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE,
                "minifs verity signature size lost across reboot");
        KASSERT(existing->inode->verity_signature != nullptr, "minifs verity signature missing across reboot");
        KASSERT(memcmp(existing->inode->verity_signature, MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE,
                       MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE) == 0,
                "minifs verity signature changed across reboot");
        KASSERT(list_xattrs(*existing->inode, nullptr, 0) == 0, "minifs internal verity xattr exposed to users");
        KASSERT(keyring_verity_clear() == 0, "minifs fsverity keyring clear after reboot");
        lib::kprintf("[phase6] minifs fsverity persistence across reboot: PASS\n");
        return;
    }
    TestFile writer(open(MINIOS_FS_TEST_MINIFS_VERITY_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS));
    KASSERT(writer, "minifs verity write fixture");
    for (usize offset = 0; offset < MINIOS_FS_TEST_MINIFS_VERITY_LENGTH; offset += MINIOS_FS_TEST_MINIFS_VERITY_CHUNK) {
        u8 chunk[MINIOS_FS_TEST_MINIFS_VERITY_CHUNK]{};
        const auto remaining = MINIOS_FS_TEST_MINIFS_VERITY_LENGTH - offset;
        const auto count = remaining < sizeof(chunk) ? remaining : sizeof(chunk);
        for (usize i = 0; i < count; ++i) {
            chunk[i] = pattern_byte(offset + i);
        }
        KASSERT(write(writer.get(), chunk, count) == static_cast<isize>(count), "minifs verity seed write");
    }
    KASSERT(fsync(writer.get()), "minifs verity seed sync");
    writer.reset();
    TestFile reader(open(MINIOS_FS_TEST_MINIFS_VERITY_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    KASSERT(reader, "minifs verity enable fixture");
    u8 salt[MINIOS_FS_TEST_MINIFS_VERITY_SALT_SIZE]{};
    for (usize i = 0; i < sizeof(salt); ++i) {
        salt[i] = static_cast<u8>(i);
    }
    const auto missing_signature =
        enable_inode_verity(*reader->inode, MINIOS_FS_TEST_MINIFS_VERITY_ALGORITHM,
                            MINIOS_FS_TEST_MINIFS_VERITY_BLOCK_BYTES, salt, sizeof(salt), nullptr, 1);
    KASSERT(missing_signature == MINIOS_FS_TEST_MINIFS_VERITY_EINVAL, "minifs verity null signature pointer accepted");
    constexpr usize MINIOS_FS_TEST_MINIFS_VERITY_TOO_LONG = 16129;
    const auto oversized_signature =
        enable_inode_verity(*reader->inode, MINIOS_FS_TEST_MINIFS_VERITY_ALGORITHM,
                            MINIOS_FS_TEST_MINIFS_VERITY_BLOCK_BYTES, salt, sizeof(salt),
                            MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE, MINIOS_FS_TEST_MINIFS_VERITY_TOO_LONG);
    KASSERT(oversized_signature == MINIOS_FS_TEST_MINIFS_VERITY_EMSGSIZE, "minifs verity oversized signature accepted");
    const auto enabled =
        enable_inode_verity(*reader->inode, MINIOS_FS_TEST_MINIFS_VERITY_ALGORITHM,
                            MINIOS_FS_TEST_MINIFS_VERITY_BLOCK_BYTES, salt, sizeof(salt),
                            MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE, MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE);
    KASSERT(enabled == 0, "enable minifs fs-verity failed");
    KASSERT(reader->inode->verity_signature_size == MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE,
            "minifs verity signature size mismatch");
    KASSERT(reader->inode->verity_signature != nullptr, "minifs verity signature missing");
    KASSERT(memcmp(reader->inode->verity_signature, MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE,
                   MINIOS_FS_TEST_MINIFS_VERITY_SIGNATURE_SIZE) == 0,
            "minifs verity signature bytes mismatch");
    InodeVerityDigest measured{};
    KASSERT(get_inode_verity_digest(*reader->inode, measured), "minifs verity digest unavailable after enable");
    KASSERT(measured.size == sizeof(MINIOS_FS_TEST_MINIFS_VERITY_DIGEST), "minifs verity digest size mismatch");
    KASSERT(memcmp(measured.bytes, MINIOS_FS_TEST_MINIFS_VERITY_DIGEST, measured.size) == 0,
            "minifs verity digest mismatch");
    KASSERT(list_xattrs(*reader->inode, nullptr, 0) == 0, "minifs internal verity xattr exposed after enable");
    KASSERT(fsync(reader.get()), "minifs verity metadata sync");
    KASSERT(keyring_verity_clear() == 0, "minifs fsverity keyring clear after enable");
    lib::kprintf("[phase6] minifs fsverity enabled: PASS\n");
}

void test_direct_consistency(const char* path, bool disk) {
    TestFile buffered(open(path, MINIOS_FS_RESIZE_CREATE_FLAGS));
    TestFile direct(open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_DIRECT_MASK));
    KASSERT(buffered && direct, "mixed I/O fixture");
    write_fixture_text(buffered.get(), "old");
    const auto saved = fsync(buffered.get());
    KASSERT(saved, "mixed I/O seed");
    write_fixture_text(direct.get(), "new");
    expect_text(direct.get(), "new", strlen("new"));
    expect_text(buffered.get(), "new", strlen("new"));
    buffered->offset = 1;
    write_fixture_text(buffered.get(), "x");
    if (disk) {
        direct->offset = 0;
        drivers::virtio_blk::set_crash_after_writes(1);
        char byte{};
        const auto failed = read(direct.get(), &byte, 1);
        drivers::virtio_blk::clear_crash_injection();
        KASSERT(failed < 0 && !direct->offset, "read ignored dirty conflict");
        const auto reported = fsync(direct.get());
        KASSERT(!reported, "missing failed flush");
    }
    expect_text(direct.get(), "nxw", strlen("nxw"));
    direct->offset = 2;
    write_fixture_text(direct.get(), "yz");
    expect_text(buffered.get(), "nxyz", strlen("nxyz"));
    const auto evicted = page_cache::invalidate_inode(buffered->inode);
    KASSERT(evicted, "direct write left dirty cache");
    direct->offset = 1;
    if (disk) {
        drivers::virtio_blk::set_crash_after_writes(1);
        const auto failed = write(direct.get(), "?", 1);
        drivers::virtio_blk::clear_crash_injection();
        KASSERT(failed < 0 && direct->offset == 1, "failed direct write advanced offset");
    }
    write_fixture_text(direct.get(), "A");
    KASSERT(buffered->inode->cached_pages.empty(), "cold direct write populated cache");
    expect_text(buffered.get(), "nAyz", strlen("nAyz"));
    remove_fixture(path);
}

// 在原块内部改写并越过旧 EOF。中断后只能观察到原内容或完整的新前缀和长度。
void test_direct_extension_cuts() {
    constexpr char MINIOS_TEST_DIRECT_GROW_PATH[] = "/mnt/direct-grow";
    constexpr u32 MINIOS_TEST_DIRECT_GROW_LIMIT = 40;
    bool saw_abort = false;
    bool saw_pending = false;
    for (u32 nth = 1; nth <= MINIOS_TEST_DIRECT_GROW_LIMIT; ++nth) {
        TestFile file(open(MINIOS_TEST_DIRECT_GROW_PATH, MINIOS_FS_RESIZE_CREATE_FLAGS | MINIOS_FS_OPEN_DIRECT_MASK));
        KASSERT(file, "direct grow fixture");
        write_fixture_text(file.get(), "old");
        file->offset = 1;
        drivers::virtio_blk::set_crash_after_writes(nth);
        const auto count = write(file.get(), "XYZ", strlen("XYZ"));
        const auto pending = journal::pending();
        drivers::virtio_blk::clear_crash_injection();
        if (count < 0) {
            KASSERT(!pending && file->offset == 1, "aborted direct write advanced offset");
            saw_abort = true;
        } else {
            KASSERT(count == 3 && file->offset == 4, "short direct extension");
        }
        const auto synced = fsync(file.get());
        KASSERT(synced != pending, "lost direct write checkpoint error");
        const auto retried = fsync(file.get());
        KASSERT(retried && !journal::pending(), "direct extension replay");
        const auto* const expected = count < 0 ? "old" : "oXYZ";
        expect_text(file.get(), expected, strlen(expected));
        remove_fixture(MINIOS_TEST_DIRECT_GROW_PATH);
        if (pending) {
            saw_pending = true;
        } else if (count >= 0) {
            KASSERT(saw_abort && saw_pending, "direct extension cuts incomplete");
            return;
        }
    }
    KPANIC("direct extension did not complete");
}

void test_file_modes() {
    auto* const dir = open("/tmp", MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(!dir, "writable directory");
    const auto reserved = mkdir("/tmp/.");
    KASSERT(!reserved, "reserved name accepted");
    const auto cross = link("/mnt/review", "/tmp/foreign");
    KASSERT(!cross, "cross-device hard link");
    TestFile readonly(open("/tmp/review"));
    KASSERT(readonly, "test open");
    const auto denied = write(readonly.get(), "x", 1);
    KASSERT(denied < 0 && readonly->offset == 0, "write through read-only descriptor");

    const auto trailing = link("/tmp/review", "/tmp/alias-with-slash/");
    KASSERT(!trailing, "regular file hard link with trailing slash");
    TestFile unsupported(open("/proc/stat", MINIOS_FS_RESIZE_TRUNCATE_FLAGS));
    KASSERT(!unsupported, "truncate succeeded without backend support");
    TestFile writer(open("/tmp/review", MINIOS_FS_OPEN_WRONLY_MODE));
    KASSERT(writer, "open write-only descriptor");
    u8 byte{};
    const auto unreadable = read(writer.get(), &byte, 1);
    KASSERT(unreadable < 0 && !writer->offset, "read through write-only descriptor");
}

void test_staging_allocations() {
    TestFile source(open_temporary());
    TestFile destination(open_temporary());
    KASSERT(source && destination, "staging fixture");
    const auto from = write(source.get(), "N", 1);
    const auto to = write(destination.get(), "O", 1);
    KASSERT(from == 1 && to == 1, "warm staging file pages");
    auto& task = *sched::current();
    proc::Cgroup owner{};
    // 暂存 inode、私有数据和两级表分别经过堆。临时缓冲区、两级表和数据页分别经过整页分配。
    constexpr u32 MINIOS_TEST_COPY_ALLOCATION_COUNT = 4;
    sched::Task::AllocationFault* faults[] = {&task.heap_fault, &task.page_fault};
    for (auto* const fault : faults) {
        for (u32 n = 1; n <= MINIOS_TEST_COPY_ALLOCATION_COUNT; ++n) {
            proc::container::AllocationScope scope(&owner);
            fault->remaining = n;
            const auto copied = replace_contents(source.get(), destination.get());
            KASSERT(copied == MINIOS_ABI_FILE_NOT_PUBLISHED && !fault->remaining, "staging failure skipped");
            KASSERT(!owner.kernel_bytes && owner.refs.load() == 1, "staging rollback leaked charges");
            KASSERT(source->offset == 1 && destination->offset == 1, "failed copy moved offset");
            destination->offset = 0;
            char data{};
            const auto count = read(destination.get(), &data, 1);
            KASSERT(count == 1 && data == 'O', "copy failure changed old data");
        }
    }
    const auto retried = replace_contents(source.get(), destination.get());
    KASSERT(retried == MINIOS_ABI_FILE_PUBLISH_COMPLETE, "copy retry failed");
    destination->offset = 0;
    char data{};
    const auto got = read(destination.get(), &data, 1);
    KASSERT(got == 1 && data == 'N', "copy retry did not publish new data");
}

void test_file_errors() {
    constexpr char MINIOS_TEST_TMP_CREATE_PATH[] = "/tmp/create-failure";
    constexpr u32 MINIOS_TEST_TMP_CREATE_FLAGS = MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK;
    const auto missing = path_lookup(MINIOS_TEST_TMP_CREATE_PATH, true);
    KASSERT(missing, "negative lookup");
    FileError error{};
    // File、目录项、inode 和私有索引分别失败，不允许发布半成品。
    for (u32 n = 1; n <= 4; ++n) {
        sched::current()->heap_fault.remaining = n;
        const auto* const created = open_checked(MINIOS_TEST_TMP_CREATE_PATH, MINIOS_TEST_TMP_CREATE_FLAGS, error);
        KASSERT(!created && error == FileError::MINIOS_FS_ERROR_MEMORY_CODE, "tmpfs creation lost ENOMEM");
        KASSERT(!missing->inode.load(), "partial creation");
    }
    TestFile file(open_temporary());
    KASSERT(file, "temporary fixture");
    file->inode->size = 1;
    char byte{};
    sched::current()->page_fault.remaining = 1;
    const auto cache = read(file.get(), &byte, 1);
    KASSERT(cache == static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE), "cache lost ENOMEM");
    sched::current()->heap_fault.remaining = 1;
    const auto metadata = read(file.get(), &byte, 1);
    KASSERT(metadata == cache, "page descriptor lost ENOMEM");
    file->flags |= MINIOS_FS_OPEN_DIRECT_MASK;
    sched::current()->page_fault.remaining = 1;
    const auto direct = read(file.get(), &byte, 1);
    KASSERT(direct == cache && !file->offset, "direct read lost ENOMEM");
    file->offset = file->inode->max_bytes;
    const auto written = write(file.get(), "!", 1);
    KASSERT(written == static_cast<isize>(FileError::MINIOS_FS_ERROR_TOO_LARGE_CODE), "write lost EFBIG");
    KASSERT(file->offset == file->inode->max_bytes && file->inode->size == 1, "failure mutated file");
    lib::kprintf("[storage] file errno + allocation rollback: PASS\n");
}

void test_syscall_read_error() {
    InodeOps ops{};
    ops.read_page = [](Inode*, u64, void*) { return false; };
    FdTable table;
    sched::Task task{};
    task.fd_table = &table;
    TestFile file(create_anon_file(InodeType::MINIOS_FS_INODE_REGULAR_TYPE, &MINIOS_FS_CACHE_FILE_OPS, nullptr));
    KASSERT(file, "error fixture");
    file->inode->iops = &ops;
    file->inode->size = 1;
    u8 value{};
    const auto raw = read(file.get(), &value, 1);
    const auto fd = table.alloc_fd_from(file.get(), MINIOS_FS_RESIZE_FIRST_FD);
    KASSERT(fd >= MINIOS_FS_RESIZE_FIRST_FD, "install read-error descriptor");
    auto* const opened = file.release();
    // 与 test_read_failure_not_cached 同样使首次读失败，数据复制阶段不会执行。
    const auto result = proc::syscall::detail::read_file(task, fd, abi::MINIOS_ABI_USER_STACK_TOP - 1, 1);
    KASSERT(raw == static_cast<isize>(FileError::MINIOS_FS_ERROR_IO_CODE) && result == -1, "read_page");
    KASSERT(opened->offset == 0, "read failure changed offset");
    const auto bad = proc::syscall::detail::seek_file(task, fd, 0, 3);
    KASSERT(bad < 0 && opened->offset == 0, "invalid seek accepted");
    ops.read_page = [](Inode*, u64, void*) { return true; };
    const auto invalid_output = proc::syscall::detail::read_file(task, fd, 0, 1);
    KASSERT(invalid_output < 0 && opened->offset == 0, "failed user copy consumed a file byte");
    const auto rejected = proc::syscall::detail::read_file(task, 0, 0, 1);
    KASSERT(rejected == -1, "console consumed input before validating the output page");
    const auto dropped = page_cache::invalidate_inode(opened->inode);
    KASSERT(dropped, "expected cold cache");
}
}  // namespace

static void check_queue_deadline() {
    u16 index = 7;
    u64 time = UINT64_MAX - 1;
    const auto now = [&] { return time; };
    const auto stalled = drivers::virtio::wait_used(index, 7, 3, now, [&] { ++time; });
    KASSERT(!stalled && time == 1, "virtio timeout across counter rollover");
    const auto ready = drivers::virtio::wait_used(index, 7, 3, now, [&] {
        ++time;
        ++index;
    });
    KASSERT(ready && time == 2, "virtio completion not observed");
}

#ifdef MINIOS_FS_PAGE_CACHE_BENCH_ENABLED
namespace {
void bench_page_cache_index() {
    page_cache::shrink_lru(0);
    Inode node{};
    node.init_lists();
    node.max_bytes = ~0ULL;
    InodeOps ops{};
    ops.read_page = [](Inode*, u64, void* dst) {
        memset(dst, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        return true;
    };
    node.iops = &ops;
    constexpr usize MINIOS_FS_TEST_BENCH_PAGES = 1024;
    constexpr usize MINIOS_FS_TEST_BENCH_LOOKUPS = 4096;
    constexpr u64 MINIOS_FS_TEST_BENCH_MULTIPLIER = 4051;
    constexpr u64 MINIOS_FS_TEST_BENCH_OFFSET = 17;
    node.size = static_cast<u64>(MINIOS_FS_TEST_BENCH_PAGES) * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    for (usize i = 0; i < MINIOS_FS_TEST_BENCH_PAGES; ++i) {
        auto* const page = page_cache::get_page(&node, static_cast<u64>(i));
        KASSERT(page != nullptr, "page cache benchmark fill failed");
        page_cache::release_page(page);
    }
    const auto begin = arch::read_time();
    u64 checksum = 0;
    for (usize i = 0; i < MINIOS_FS_TEST_BENCH_LOOKUPS; ++i) {
        const auto index =
            (i * MINIOS_FS_TEST_BENCH_MULTIPLIER + MINIOS_FS_TEST_BENCH_OFFSET) % MINIOS_FS_TEST_BENCH_PAGES;
        auto* const page = page_cache::get_page(&node, static_cast<u64>(index));
        KASSERT(page != nullptr && page->page_index == static_cast<u64>(index), "page cache benchmark lookup failed");
        checksum += page->page_index;
        page_cache::release_page(page);
    }
    const auto end = arch::read_time();
    KASSERT(page_cache::invalidate_inode(&node), "page cache benchmark cleanup failed");
    lib::kprintf("[page-cache-bench] pages=%lu lookups=%lu ticks=%lu checksum=%lu\n",
                 static_cast<u64>(MINIOS_FS_TEST_BENCH_PAGES), static_cast<u64>(MINIOS_FS_TEST_BENCH_LOOKUPS),
                 end - begin, checksum);
}
}  // namespace
#endif

void check_filesystems() {
#ifdef MINIOS_FS_PAGE_CACHE_BENCH_ENABLED
    bench_page_cache_index();
#endif
    check_queue_deadline();
    test_directory_io();
    test_open_unlink();
    test_index_io();
    test_growth_rollback();
    lib::kprintf("[storage] directory I/O, last close and index retry: PASS\n");
    test_page_cache_sparse_index();
    test_dirty_retry();
    test_writeback_history("/tmp/wb-history", fail_tmpfs_eviction);
    test_writeback_history("/overlay/wb-history", fail_tmpfs_eviction);
    test_writeback_history("/mnt/wb-history", fail_minifs_eviction);
    test_writeback_group();
    test_sync_filesystem();
    lib::kprintf("[storage] writeback error per open and shared dup: PASS\n");
    test_overlay_volatile_writeback();
    test_overlay_xino_overflow();
    test_verity_page_validation();
    test_minifs_verity_persistence();
    test_tmpfs_limits();
    test_shm_resident_pages();
    test_shm_mapping_lifetime();
    test_shm_reclaim_lock();
    test_shm_lock_during_writeback();
    test_vfs_limits();
    test_read_failure_not_cached();
    test_unlink_directory_rules();
    test_tmpfs_reclaim();
    test_minifs_lifecycle();
    test_proc_pid_directory();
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
    // 只比较读取的字节数，整块缓冲区都能用于接收数据。
    const auto pn = read(pm, pbuf, sizeof(pbuf));
    KASSERT(pm->priv, "procfs did not keep a snapshot");
    const auto end = read(pm, pbuf, 1);
    KASSERT(end == 0, "procfs snapshot should have stable EOF");
    pm->offset = 0;
    const auto prefix = read(pm, pbuf, 1);
    KASSERT(prefix == 1, "procfs first byte");
    const auto* const snapshot = pm->priv;
    const auto used = static_cast<usize>(prefix);
    const auto tail = read(pm, pbuf + used, sizeof(pbuf) - used);
    KASSERT(tail == pn - prefix, "procfs short reads");
    KASSERT(pm->priv == snapshot, "procfs snapshot switched between chunks");
    close(pm);
    KASSERT(pn > 20, "/proc/meminfo empty");
    lib::kprintf("[phase6] /proc/meminfo dynamic read (%ld bytes): PASS\n", pn);

    {
        const auto pinned = path_lookup("/tmp/keep-negative", true);
        KASSERT(pinned, "pin negative entry");
        const auto before = dcache_stats();
        for (usize i = 0; i < 3 * MINIOS_FS_DCACHE_NEGATIVE_LIMIT; ++i) {
            char path[64];
            lib::ksnprintf(path, sizeof(path), "/tmp/missing-%lu", static_cast<u64>(i));
            const auto absent = path_lookup(path);
            KASSERT(!absent, "missing name returned an inode");
        }
        const auto after = dcache_stats();
        KASSERT(after.evictions > before.evictions, "negative cache never reclaimed");
        KASSERT(after.negative_entries <= MINIOS_FS_DCACHE_NEGATIVE_LIMIT, "negative cache exceeded limit");
        const auto again = path_lookup("/tmp/keep-negative", true);
        KASSERT(again.get() == pinned.get(), "active name reclaimed");
    }
    // --- Test 3: Dcache RCU-walk multi-lookup verification ---
    for (i32 i = 0; i < 100; ++i) {
        const auto d = path_lookup("/tmp/alias.txt");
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
    // 这个名字尚未进缓存。一次目录读取失败不能掩盖上次启动留下的文件。
    constexpr char MINIOS_FS_TEST_MARKER_PATH[] = "/mnt/boot_marker.txt";
    drivers::virtio_blk::fail_read_once(1);
    auto* const interrupted = open(MINIOS_FS_TEST_MARKER_PATH);
    drivers::virtio_blk::fail_read_once(0);
    KASSERT(!interrupted, "注入目录读取错误未生效");
    constexpr char MINIOS_FS_TEST_MARKER_XATTR_NAME[] = "user.reboot";
    constexpr char MINIOS_FS_TEST_MARKER_XATTR_VALUE[] = "kept";
    constexpr u64 MINIOS_FS_TEST_MARKER_XATTR_BYTES = 4;
    constexpr char MINIOS_FS_TEST_MARKER_LARGE_XATTR_NAME[] = "user.reboot.large";
    constexpr u64 MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES = 8192;
    constexpr u32 MINIOS_FS_TEST_MARKER_DYNAMIC_XATTR_COUNT = 16;
    constexpr u64 MINIOS_FS_TEST_MARKER_ATIME_NS = 500ULL * MINIOS_FS_TIME_NS_PER_SECOND;
    constexpr u64 MINIOS_FS_TEST_MARKER_MTIME_NS = 600ULL * MINIOS_FS_TIME_NS_PER_SECOND;
    File* persist_check = open(MINIOS_FS_TEST_MARKER_PATH, MINIOS_FS_OPEN_RDONLY_MODE);
    if (persist_check != nullptr) {
        char xbuf[8]{};
        const auto xlen = get_xattr(*persist_check->inode, MINIOS_FS_TEST_MARKER_XATTR_NAME, xbuf, sizeof(xbuf));
        KASSERT(xlen == static_cast<i64>(MINIOS_FS_TEST_MARKER_XATTR_BYTES) &&
                    memcmp(xbuf, MINIOS_FS_TEST_MARKER_XATTR_VALUE, MINIOS_FS_TEST_MARKER_XATTR_BYTES) == 0,
                "minifs xattr lost across reboot");
        auto* const large_read = new u8[MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES];
        KASSERT(large_read, "minifs large xattr read buffer");
        const auto large_length = get_xattr(*persist_check->inode, MINIOS_FS_TEST_MARKER_LARGE_XATTR_NAME, large_read,
                                            MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES);
        KASSERT(large_length == static_cast<i64>(MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES),
                "minifs large xattr lost across reboot");
        for (u64 i = 0; i < MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES; ++i) {
            KASSERT(large_read[i] == static_cast<u8>((i * 13U + 5U) & 0xFFU),
                    "minifs large xattr content changed across reboot");
        }
        delete[] large_read;
        for (u32 i = 0; i < MINIOS_FS_TEST_MARKER_DYNAMIC_XATTR_COUNT; ++i) {
            char dynamic_name[32]{};
            lib::ksnprintf(dynamic_name, sizeof(dynamic_name), "user.reboot%lu", static_cast<u64>(i));
            u32 dynamic_value = 0;
            const auto dynamic_length =
                get_xattr(*persist_check->inode, dynamic_name, &dynamic_value, sizeof(dynamic_value));
            const auto expected = static_cast<u32>(0x100U + i);
            KASSERT(dynamic_length == static_cast<i64>(sizeof(dynamic_value)) && dynamic_value == expected,
                    "minifs dynamic xattr lost across reboot");
        }
        KASSERT(persist_check->inode->atime_ns == MINIOS_FS_TEST_MARKER_ATIME_NS, "minifs atime lost across reboot");
        KASSERT(persist_check->inode->mtime_ns == MINIOS_FS_TEST_MARKER_MTIME_NS, "minifs mtime lost across reboot");
        char mbuf[64]{};
        isize mn = read(persist_check, mbuf, sizeof(mbuf) - 1);
        close(persist_check);
        lib::kprintf(
            "[phase6] minifs persistence across reboot: PASS (read '%s', "
            "%ld B)\n",
            mbuf, mn);
        lib::kprintf("[phase6] minifs xattr and times across reboot: PASS\n");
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
        // 最后写入扩展属性和时间，避免数据回写或跨重启读回刷新覆盖测试值。
        File* meta = open(MINIOS_FS_TEST_MARKER_PATH, MINIOS_FS_OPEN_RDONLY_MODE);
        KASSERT(meta != nullptr, "reopen /mnt/boot_marker.txt for metadata failed");
        KASSERT(set_xattr(meta->inode, MINIOS_FS_TEST_MARKER_XATTR_NAME, MINIOS_FS_TEST_MARKER_XATTR_VALUE,
                          MINIOS_FS_TEST_MARKER_XATTR_BYTES, 0) == 0,
                "set /mnt/boot_marker.txt xattr failed");
        auto* const large_value = new u8[MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES];
        KASSERT(large_value, "minifs large xattr write buffer");
        for (u64 i = 0; i < MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES; ++i) {
            large_value[i] = static_cast<u8>((i * 13U + 5U) & 0xFFU);
        }
        KASSERT(set_xattr(meta->inode, MINIOS_FS_TEST_MARKER_LARGE_XATTR_NAME, large_value,
                          MINIOS_FS_TEST_MARKER_LARGE_XATTR_BYTES, 0) == 0,
                "set /mnt/boot_marker.txt large xattr failed");
        delete[] large_value;
        for (u32 i = 0; i < MINIOS_FS_TEST_MARKER_DYNAMIC_XATTR_COUNT; ++i) {
            char dynamic_name[32]{};
            lib::ksnprintf(dynamic_name, sizeof(dynamic_name), "user.reboot%lu", static_cast<u64>(i));
            const auto dynamic_value = static_cast<u32>(0x100U + i);
            KASSERT(set_xattr(meta->inode, dynamic_name, &dynamic_value, sizeof(dynamic_value), 0) == 0,
                    "set /mnt/boot_marker.txt dynamic xattr failed");
        }
        KASSERT(change_times(meta->inode, MINIOS_FS_TEST_MARKER_ATIME_NS, MINIOS_FS_TEST_MARKER_MTIME_NS),
                "set /mnt/boot_marker.txt times failed");
        KASSERT(fsync(meta), "fsync /mnt/boot_marker.txt metadata failed");
        close(meta);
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
        KASSERT(write(subf, "ok", 2) == 2, "write /mnt/ext4_sub/hello.txt failed");
        KASSERT(fsync(subf), "write /mnt/ext4_sub/hello.txt failed");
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
        KASSERT(old_blk && new_blk, "WAL fixtures");
        KASSERT(verify_blk, "WAL verification buffer");
        memset(old_blk, 0x11, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        memset(new_blk, 0x99, mm::MINIOS_MM_PAGE_SIZE_BYTES);
        KASSERT(drivers::virtio_blk::write_block(MINIOS_FS_TEST_JOURNAL_BLOCK, old_blk), "seed block failed");

        if (drivers::virtio_blk::is_real_virtio()) {
            drivers::virtio_blk::drop_next_completion();
            const auto lost = drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk);
            KASSERT(!lost, "lost disk completion reported success");
            const auto retried = drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk);
            KASSERT(retried, "stalled disk did not recover");
            KASSERT(!memcmp(old_blk, verify_blk, mm::MINIOS_MM_PAGE_SIZE_BYTES), "disk changed across reset");
            lib::kprintf("[phase6] VirtIO block reset and readback: PASS\n");
        }

        // 同一块二次修改必须基于本事务的上次结果。作用域提前结束时不可发布任何版本。
        {
            journal::Transaction tx;
            KASSERT(tx, "WAL staging begin");
            KASSERT(journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK, old_blk), "first update");
            KASSERT(journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK, new_blk), "second update");
            KASSERT(journal::read_staged(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk), "missing staged block");
            KASSERT(memcmp(verify_blk, new_blk, mm::MINIOS_MM_PAGE_SIZE_BYTES) == 0, "stale staged block");
        }
        KASSERT(drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk), "read after abort");
        KASSERT(memcmp(verify_blk, old_blk, mm::MINIOS_MM_PAGE_SIZE_BYTES) == 0, "aborted block published");

        // 未能暂存最后一块时，禁止把前面的块作为完整事务提交。
        KASSERT(journal::begin_tx(), "WAL overflow begin");
        for (usize index = 0; index < journal::MINIOS_FS_JOURNAL_BLOCK_LIMIT; ++index) {
            KASSERT(journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK - index, new_blk), "WAL fill");
        }
        KASSERT(!journal::log_write(MINIOS_FS_TEST_JOURNAL_BLOCK - journal::MINIOS_FS_JOURNAL_BLOCK_LIMIT, new_blk),
                "WAL capacity");
        KASSERT(!journal::commit_tx(), "partial WAL committed");
        const auto verified = drivers::virtio_blk::read_block(MINIOS_FS_TEST_JOURNAL_BLOCK, verify_blk);
        KASSERT(verified && verify_blk[0] == 0x11, "WAL overflow changed home block");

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
        const auto retried = journal::replay();
        KASSERT(retried == 0 && journal::stats().tx_replayed == before_replay + 1, "WAL retried twice");
        lib::kprintf("[storage] WAL I/O failure + retry: PASS\n");
        KASSERT(verify_blk[0] == 0x99 && verify_blk[4095] == 0x99, "WAL replay did not restore committed block!");
        test_flush_failures(MINIOS_FS_TEST_JOURNAL_BLOCK, old_blk, new_blk, verify_blk);
        test_live_recovery(MINIOS_FS_TEST_JOURNAL_BLOCK, old_blk, new_blk, verify_blk);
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
    check_snapshots();
    test_resize_overlay();
    test_resize_cow();
    test_partial_truncate("/tmp/review");
    test_partial_truncate("/mnt/review");
    test_failed_truncate();
    test_rename("/tmp/rename-first", "/tmp/rename-target");
    test_rename("/mnt/rename-first", "/mnt/rename-target");
    constexpr char MINIOS_FS_TEST_OVERLAY_RENAME_OLD[] = "/overlay/rename-first";
    constexpr char MINIOS_FS_TEST_OVERLAY_RENAME_NEW[] = "/overlay/rename-target";
    test_rename(MINIOS_FS_TEST_OVERLAY_RENAME_OLD, MINIOS_FS_TEST_OVERLAY_RENAME_NEW);
    test_directory_rename("/tmp/r-dir", "/tmp/r-new", "/tmp/r-dir/file", "/tmp/r-new/file");
    test_directory_rename("/mnt/r-dir", "/mnt/r-new", "/mnt/r-dir/file", "/mnt/r-new/file");
    test_concurrent_rename();
    test_rename_cuts();
    test_truncate_cuts(false);
    test_truncate_cuts(true);
    lib::kprintf("[storage] truncate commit and checkpoint fault sweep: PASS\n");
    test_resize_overlay_directory();
    test_overlay_refresh();
    test_overlay_live_size();
    test_displaced_lower();
    test_displaced_replace();
    test_overlay_detached();
    lib::kprintf("[storage] backing refresh, alias and detached I/O: PASS\n");
    test_overlay_whiteouts();
    test_overlay_rename_rollback();
    test_directory_batches();
    test_staging_allocations();
    test_file_errors();
    test_syscall_read_error();
    test_partial_truncate("/cow/partial");
    test_append_positions("/tmp/append_position");
    test_append_positions("/mnt/append_position");
    test_append_positions("/overlay/append_position");
    test_cow_identity();
    lib::kprintf("[storage] reflink live inode identity: PASS\n");
    test_cow_unlink();
    test_concurrent_append();
    test_append_positions("/cow/append_position");
    test_file_modes();
    test_direct_consistency("/tmp/direct-mixed", false);
    test_direct_consistency("/mnt/direct-mixed", true);
    test_direct_extension_cuts();
    lib::kprintf("[storage] direct and buffered I/O coherence: PASS\n");
    lib::kprintf("[storage] directory snapshot and concurrent append: PASS\n");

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
        const auto dropped = page_cache::invalidate_inode(ino);
        KASSERT(dropped, "expected cold cache");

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
}  // namespace tests
