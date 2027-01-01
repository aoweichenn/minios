#include <arch/address.hpp>
#include <fs/page_cache.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sched/sched.hpp>

namespace fs {
namespace {
constexpr usize MINIOS_FS_DIRECT_PAGE_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES;
using PageRef = lib::ScopedOwner<CachedPage, page_cache::release_page>;

// io_lock 阻止新的映射和缓存填充。脏页同步时已撤销共享映射写权限。
// 写入采用独立缓冲区，只有后端接受完整页后才更新现有映射和缓存。
bool direct_store(Inode& inode, u64 position, const u8* src, usize count, u8* scratch) {
    const auto index = position / MINIOS_FS_DIRECT_PAGE_BYTES;
    const auto offset = position % MINIOS_FS_DIRECT_PAGE_BYTES;
    CachedPage* existing = nullptr;
    const auto ready = page_cache::prepare_direct(inode, index, existing);
    if (!ready) {
        return false;
    }
    PageRef pinned(existing);
    sync::IrqLockGuard writer(inode.writeback_lock);
    const auto old_size = inode.size;
    if (count < MINIOS_FS_DIRECT_PAGE_BYTES) {
        const auto base = position - offset;
        if (base < old_size) {
            const auto loaded = inode.iops->read_page(&inode, index, scratch);
            if (!loaded) {
                return false;
            }
            const auto valid = old_size - base;
            if (valid < MINIOS_FS_DIRECT_PAGE_BYTES) {
                memset(scratch + valid, 0, MINIOS_FS_DIRECT_PAGE_BYTES - valid);
            }
        } else {
            memset(scratch, 0, MINIOS_FS_DIRECT_PAGE_BYTES);
        }
    }
    memcpy(scratch + offset, src, count);
    if (position + count > old_size) {
        inode.size = position + count;
    }
    const auto stored = inode.iops->write_page(&inode, index, scratch);
    if (!stored) {
        inode.size = old_size;
        return false;
    }
    if (inode.iops->block_writeback) {
        if (auto* const task = sched::current()) {
            task->account_io({.write_bytes = count});
        }
    }
    if (pinned) {
        memcpy(arch::direct_ptr<u8>(pinned->data_pa), scratch, MINIOS_FS_DIRECT_PAGE_BYTES);
    }
    return true;
}

bool reserve_write_page(Inode& inode, u64 page_index, FileError& error) {
    if (!inode.iops || !inode.iops->reserve_page) {
        return true;
    }
    error = inode.iops->reserve_page(&inode, page_index);
    return error == FileError::MINIOS_FS_ERROR_NONE_CODE;
}

void cancel_write_page(Inode& inode, u64 page_index) {
    if (inode.iops && inode.iops->cancel_reserved_page) {
        inode.iops->cancel_reserved_page(&inode, page_index);
    }
}

isize direct_write(File& file, u64 position, const u8* src, usize len) {
    const auto pa = mm::buddy::alloc_kernel_pages(0, false);
    if (!pa) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    usize done = 0;
    auto failure = FileError::MINIOS_FS_ERROR_IO_CODE;
    while (done < len) {
        const auto page_index = position / MINIOS_FS_DIRECT_PAGE_BYTES;
        if (!reserve_write_page(*file.inode, page_index, failure)) {
            break;
        }
        const auto room = MINIOS_FS_DIRECT_PAGE_BYTES - position % MINIOS_FS_DIRECT_PAGE_BYTES;
        const auto chunk = room < len - done ? room : len - done;
        const auto stored = direct_store(*file.inode, position, src + done, chunk, arch::direct_ptr<u8>(pa));
        if (!stored) {
            cancel_write_page(*file.inode, page_index);
            failure = FileError::MINIOS_FS_ERROR_IO_CODE;
            break;
        }
        position += chunk;
        file.offset = position;
        done += chunk;
    }
    mm::buddy::free_page(pa);
    return done ? static_cast<isize>(done) : static_cast<isize>(failure);
}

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
    // fs-verity 要求数据经过缓存页校验，直接 I/O 回退到缓冲读路径。
    const auto direct = (file->flags & MINIOS_FS_OPEN_DIRECT_MASK) != 0 && !ino->verity_active;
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
            CachedPage* existing = nullptr;
            const auto ready = page_cache::prepare_direct(*ino, page_idx, existing);
            PageRef pinned(existing);
            bool loaded = false;
            if (ready) {
                loaded = ino->iops->read_page(ino, page_idx, arch::direct_ptr<void>(tmp_pa));
            }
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
        const auto verified = verify_inode_verity_page(*ino, page_idx, arch::direct_ptr<const u8>(cp->data_pa));
        if (!verified) {
            page_cache::release_page(cp);
            return done ? static_cast<isize>(done) : static_cast<isize>(FileError::MINIOS_FS_ERROR_IO_CODE);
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
    if (ino->verity_active) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_PERMISSION_CODE);
    }
    sync::IrqLockGuard io(ino->io_lock);
    auto position = (file->flags & MINIOS_FS_OPEN_APPEND_MASK) ? ino->size : file->offset;
    if (position > ino->max_bytes || len > ino->max_bytes - position) {
        return static_cast<isize>(FileError::MINIOS_FS_ERROR_TOO_LARGE_CODE);
    }

    usize done = 0;
    const auto* src = static_cast<const u8*>(buf);
    if (len && (file->flags & MINIOS_FS_OPEN_DIRECT_MASK)) {
        if (!ino->iops || !ino->iops->read_page) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
        }
        if (!ino->iops->write_page) {
            return static_cast<isize>(FileError::MINIOS_FS_ERROR_READ_ONLY_CODE);
        }
        return direct_write(*file, position, src, len);
    }

    while (done < len) {
        u64 page_idx = position >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize page_off = static_cast<usize>(position & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
        if (chunk > len - done) {
            chunk = len - done;
        }

        FileError failure = FileError::MINIOS_FS_ERROR_IO_CODE;
        if (!reserve_write_page(*ino, page_idx, failure)) {
            return done ? static_cast<isize>(done) : static_cast<isize>(failure);
        }
        auto* const cp = page_cache::get_page(ino, page_idx, &failure);
        if (!cp) {
            cancel_write_page(*ino, page_idx);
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
        flushed = inode->sb->sync_fs(inode->sb, false);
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

i64 pc_file_open(File* file) {
    if (!file || !file->inode) {
        return static_cast<i64>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    return verify_inode_verity_signature(*file->inode);
}

i64 pc_file_ioctl(File* file, u64 request, u64 argument) {
    return verity_ioctl(file, request, argument);
}

}  // namespace

const FileOps MINIOS_FS_CACHE_FILE_OPS = {
    .read = pc_file_read,
    .write = pc_file_write,
    .poll = pc_file_poll,
    .sync = pc_file_sync,
    .close = nullptr,
    .open = pc_file_open,
    .ioctl = pc_file_ioctl,
};
}  // namespace fs
