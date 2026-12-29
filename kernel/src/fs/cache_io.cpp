#include <arch/address.hpp>
#include <fs/page_cache.hpp>
#include <fs/vfs.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>

namespace fs {
namespace {
// ---------------------------------------------------------------------------
// Generic Page-Cache-backed FileOps
// ---------------------------------------------------------------------------

isize pc_file_read(File* file, void* buf, usize len) {
    if (!file || !file->inode) {
        return -1;
    }
    auto* const ino = file->inode;
    sync::IrqLockGuard io(ino->io_lock);
    if (file->offset >= ino->size) {
        return 0;
    }

    usize avail = static_cast<usize>(ino->size - file->offset);
    usize to_read = len < avail ? len : avail;
    usize done = 0;
    auto* dst = static_cast<u8*>(buf);

    // Topic A4: O_DIRECT bypasses Page Cache and reads directly from backing
    // store!
    const auto direct = (file->flags & MINIOS_FS_OPEN_DIRECT_MASK) != 0;
    const auto can_read_page = ino->iops && ino->iops->read_page;
    if (direct && can_read_page) {
        paddr_t tmp_pa = mm::buddy::alloc_kernel_pages();
        if (tmp_pa == 0) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        while (done < to_read) {
            u64 page_idx = file->offset >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
            usize page_off = static_cast<usize>(file->offset & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
            usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
            if (chunk > to_read - done) {
                chunk = to_read - done;
            }
            const auto loaded = ino->iops->read_page(ino, page_idx, arch::direct_ptr<void>(tmp_pa));
            if (!loaded) {
                mm::buddy::free_page(tmp_pa);
                if (done == 0) {
                    return static_cast<isize>(FileError::MINIOS_FS_ERROR_IO_CODE);
                }
                return static_cast<isize>(done);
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

        FileError failure = FileError::MINIOS_FS_ERROR_IO_CODE;
        auto* const cp = page_cache::get_page(ino, page_idx, &failure);
        if (!cp) {
            return done ? static_cast<isize>(done) : static_cast<isize>(failure);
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
    auto* const ino = file->inode;
    sync::IrqLockGuard io(ino->io_lock);
    auto position = (file->flags & MINIOS_FS_OPEN_APPEND_MASK) ? ino->size : file->offset;
    if (position > ino->max_bytes || len > ino->max_bytes - position) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_TOO_LARGE_CODE);
    }

    usize done = 0;
    const auto* src = static_cast<const u8*>(buf);

    while (done < len) {
        u64 page_idx = position >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize page_off = static_cast<usize>(position & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
        if (chunk > len - done) {
            chunk = len - done;
        }

        FileError failure = FileError::MINIOS_FS_ERROR_IO_CODE;
        auto* const cp = page_cache::get_page(ino, page_idx, &failure);
        if (!cp) {
            return done ? static_cast<isize>(done) : static_cast<isize>(failure);
        }
        sync::IrqLockGuard writer(ino->writeback_lock);
        memcpy(arch::direct_ptr<u8>(cp->data_pa) + page_off, src + done, chunk);
        page_cache::mark_dirty(cp);
        page_cache::release_page(cp);

        position += chunk;
        file->offset = position;
        done += chunk;
        if (position > ino->size) {
            ino->size = position;
        }
    }
    return static_cast<isize>(done);
}

bool pc_file_sync(Inode* inode, u64& cursor) {
    if (!inode) {
        return false;
    }
    const auto written = page_cache::sync_inode(inode);
    bool flushed = true;
    if (inode->sb && inode->sb->sync_fs) {
        flushed = inode->sb->sync_fs(inode->sb);
    }
    // 本次同步自身产生的写回错误在本次报告并消费，不能让下一次成功重试再报一次。
    const auto failed = page_cache::take_writeback_error(*inode, cursor);
    const auto complete = written && flushed;
    return complete && !failed;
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
}  // namespace fs
