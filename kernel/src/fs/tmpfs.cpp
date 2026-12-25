#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

constexpr usize kTmpfsMaxPages = 32;  // Up to 128 KiB per tmpfs file

struct TmpDirEntry {
    char name[64];
    Inode* inode;
    lib::ListHead link;
};

struct TmpInodeData {
    sync::IrqSpinLock lock;
    // For directories:
    lib::ListHead entries;
    // For regular files:
    paddr_t pages[kTmpfsMaxPages]{};

    TmpInodeData() { this->entries.init(); }
};

lib::Atomic<u64> g_tmp_next_ino{1};

extern const InodeOps g_tmpfs_iops;

Inode* make_tmp_inode(Superblock* sb, InodeType type) {
    auto* ino = new Inode();
    ino->ino = g_tmp_next_ino.fetch_add(1, lib::MemoryOrder::Relaxed);
    ino->type = type;
    ino->size = 0;
    ino->nlink = 1;
    ino->sb = sb;
    ino->iops = &g_tmpfs_iops;
    ino->fops = &g_page_cache_fops;
    ino->fs_priv = new TmpInodeData();
    ino->init_lists();
    return ino;
}

Inode* tmp_lookup(Inode* dir, const char* name) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard g(d->lock);
    for (lib::ListHead* cur = d->entries.next; cur != &d->entries; cur = cur->next) {
        TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
        if (strcmp(e->name, name) == 0) {
            return e->inode;
        }
    }
    return nullptr;
}

Inode* tmp_create_common(Inode* dir, const char* name, InodeType type) {
    if (tmp_lookup(dir, name) != nullptr) {
        return nullptr;
    }
    Inode* child = make_tmp_inode(dir->sb, type);
    auto* ent = new TmpDirEntry();
    strncpy(ent->name, name, sizeof(ent->name) - 1);
    ent->inode = child;
    ent->link.init();

    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard g(d->lock);
    d->entries.push_back(&ent->link);
    return child;
}

Inode* tmp_create(Inode* dir, const char* name) {
    return tmp_create_common(dir, name, InodeType::Regular);
}

Inode* tmp_mkdir(Inode* dir, const char* name) {
    return tmp_create_common(dir, name, InodeType::Directory);
}

bool tmp_link(Inode* dir, const char* name, Inode* target) {
    if (tmp_lookup(dir, name) != nullptr) {
        return false;
    }
    auto* ent = new TmpDirEntry();
    strncpy(ent->name, name, sizeof(ent->name) - 1);
    ent->inode = target;
    ent->link.init();
    ++target->nlink;

    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard g(d->lock);
    d->entries.push_back(&ent->link);
    return true;
}

bool tmp_unlink(Inode* dir, const char* name) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    TmpDirEntry* found = nullptr;
    {
        sync::IrqLockGuard g(d->lock);
        for (lib::ListHead* cur = d->entries.next; cur != &d->entries; cur = cur->next) {
            TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
            if (strcmp(e->name, name) == 0) {
                e->link.unlink();
                found = e;
                break;
            }
        }
    }
    if (!found) {
        return false;
    }
    if (found->inode && found->inode->nlink > 0) {
        --found->inode->nlink;
    }
    delete found;
    return true;
}

usize tmp_readdir(Inode* dir, DirEntryInfo* out, usize max_entries) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    usize count = 0;
    sync::IrqLockGuard g(d->lock);
    for (lib::ListHead* cur = d->entries.next; cur != &d->entries && count < max_entries; cur = cur->next) {
        TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
        strncpy(out[count].name, e->name, sizeof(out[count].name) - 1);
        out[count].ino = e->inode->ino;
        out[count].type = e->inode->type;
        out[count].size = e->inode->size;
        ++count;
    }
    return count;
}

bool tmp_read_page(Inode* ino, u64 page_idx, void* buf) {
    if (page_idx >= kTmpfsMaxPages) {
        return false;
    }
    auto* d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard g(d->lock);
    if (d->pages[page_idx] == 0) {
        memset(buf, 0, mm::kPageSize);
    } else {
        memcpy(buf, reinterpret_cast<const void*>(d->pages[page_idx]), mm::kPageSize);
    }
    return true;
}

bool tmp_write_page(Inode* ino, u64 page_idx, const void* buf) {
    if (page_idx >= kTmpfsMaxPages) {
        return false;
    }
    auto* d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard g(d->lock);
    if (d->pages[page_idx] == 0) {
        d->pages[page_idx] = mm::buddy::alloc_page(/*zeroed=*/true);
        if (d->pages[page_idx] == 0) {
            return false;
        }
    }
    memcpy(reinterpret_cast<void*>(d->pages[page_idx]), buf, mm::kPageSize);
    return true;
}

void tmp_truncate(Inode* ino, u64 new_size) {
    page_cache::invalidate_inode(ino);
    auto* d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard g(d->lock);
    if (new_size == 0) {
        for (usize i = 0; i < kTmpfsMaxPages; ++i) {
            if (d->pages[i] != 0) {
                mm::buddy::free_page(d->pages[i]);
                d->pages[i] = 0;
            }
        }
    }
    ino->size = new_size;
}

const InodeOps g_tmpfs_iops = {
    .lookup = tmp_lookup,
    .create = tmp_create,
    .mkdir = tmp_mkdir,
    .unlink = tmp_unlink,
    .link = tmp_link,
    .readdir = tmp_readdir,
    .read_page = tmp_read_page,
    .write_page = tmp_write_page,
    .truncate = tmp_truncate,
};

}  // namespace

Superblock* create_tmpfs() {
    auto* sb = new Superblock();
    strncpy(sb->fs_type, "tmpfs", sizeof(sb->fs_type) - 1);

    Inode* root_ino = make_tmp_inode(sb, InodeType::Directory);
    auto* root_d = new Dentry();
    strncpy(root_d->name, "/", sizeof(root_d->name) - 1);
    root_d->parent = root_d;
    root_d->inode.store(root_ino, lib::MemoryOrder::Release);
    root_d->init_lists();

    sb->root = root_d;
    return sb;
}

}  // namespace fs
