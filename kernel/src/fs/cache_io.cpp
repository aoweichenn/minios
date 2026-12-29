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
    Inode* ino = file->inode;
    if (file->offset >= ino->size) {
        return 0;
    }

    usize avail = static_cast<usize>(ino->size - file->offset);
    usize to_read = len < avail ? len : avail;
    usize done = 0;
    auto* dst = static_cast<u8*>(buf);

    while (done < to_read) {
        u64 page_idx = file->offset >> mm::MINIOS_MM_PAGE_OFFSET_BITS;
        usize page_off = static_cast<usize>(file->offset & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1ULL));
        usize chunk = mm::MINIOS_MM_PAGE_SIZE_BYTES - page_off;
        if (chunk > to_read - done) {
            chunk = to_read - done;
        }

        CachedPage* cp = page_cache::get_page(ino, page_idx);
        if (!cp) {
            if (done == 0) {
                return -1;
            }
            return static_cast<isize>(done);
        }
        memcpy(dst + done, arch::direct_ptr<const u8>(cp->data_pa) + page_off, chunk);
        page_cache::release_page(cp);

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

        CachedPage* cp = page_cache::get_page(ino, page_idx);
        if (!cp) {
            if (done == 0) {
                return -1;
            }
            return static_cast<isize>(done);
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
        const auto flushed = file->inode->sb->sync_fs(file->inode->sb);
        ok = flushed && ok;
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
}  // namespace fs
