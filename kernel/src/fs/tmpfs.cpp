#include <arch/address.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/buddy.hpp>
#include <mm/page.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {

// 两级稀疏页索引。每级恰好一页，数据页和索引页都在首次写回时分配。
constexpr usize MINIOS_FS_TMPFS_TABLE_ENTRIES = mm::MINIOS_MM_PAGE_SIZE_BYTES / sizeof(paddr_t);
constexpr usize MINIOS_FS_TMPFS_PAGE_LIMIT = MINIOS_FS_TMPFS_TABLE_ENTRIES * MINIOS_FS_TMPFS_TABLE_ENTRIES;
struct PageTable {
    paddr_t pages[MINIOS_FS_TMPFS_TABLE_ENTRIES]{};
};
struct PageIndex {
    PageTable* tables[MINIOS_FS_TMPFS_TABLE_ENTRIES]{};
};
static_assert(sizeof(PageIndex) == mm::MINIOS_MM_PAGE_SIZE_BYTES);

struct TmpDirEntry {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
    Inode* inode;
    lib::ListHead link;
};

struct TmpInodeData {
    sync::IrqSpinLock lock;
    // For directories:
    lib::ListHead entries;
    // For regular files:
    PageIndex* index = nullptr;

    TmpInodeData() { this->entries.init(); }
};

lib::Atomic<u64> g_tmp_next_ino{1};

extern const InodeOps MINIOS_FS_TMPFS_INODE_OPS;

Inode* make_tmp_inode(Superblock* sb, InodeType type) {
    auto* ino = new Inode();
    if (!ino) {
        return nullptr;
    }
    ino->ino = g_tmp_next_ino.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    ino->type = type;
    ino->size = 0;
    ino->nlink = 1;
    ino->sb = sb;
    ino->iops = &MINIOS_FS_TMPFS_INODE_OPS;
    ino->max_bytes = MINIOS_FS_TMPFS_PAGE_LIMIT * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    ino->fops = &MINIOS_FS_CACHE_FILE_OPS;
    ino->fs_priv = new TmpInodeData();
    if (!ino->fs_priv) {
        delete ino;
        return nullptr;
    }
    ino->init_lists();
    return ino;
}

LookupResult tmp_lookup(Inode* dir, const char* name) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    sync::IrqLockGuard g(d->lock);
    for (lib::ListHead* cur = d->entries.next; cur != &d->entries; cur = cur->next) {
        TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
        if (strcmp(e->name, name) == 0) {
            return {e->inode};
        }
    }
    return {};
}

Inode* tmp_create_common(Inode* dir, const char* name, InodeType type) {
    if (tmp_lookup(dir, name).inode != nullptr) {
        return nullptr;
    }
    Inode* child = make_tmp_inode(dir->sb, type);
    if (!child) {
        return nullptr;
    }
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
    return tmp_create_common(dir, name, InodeType::MINIOS_FS_INODE_REGULAR_TYPE);
}

Inode* tmp_mkdir(Inode* dir, const char* name) {
    return tmp_create_common(dir, name, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
}

bool tmp_link(Inode* dir, const char* name, Inode* target) {
    if (tmp_lookup(dir, name).inode != nullptr) {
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

bool tmp_unlink(Inode* dir, const char* name, Inode* target) {
    auto* d = static_cast<TmpInodeData*>(dir->fs_priv);
    TmpDirEntry* found = nullptr;
    {
        sync::IrqLockGuard g(d->lock);
        for (lib::ListHead* cur = d->entries.next; cur != &d->entries; cur = cur->next) {
            TmpDirEntry* e = lib::container_of(cur, &TmpDirEntry::link);
            if (strcmp(e->name, name) == 0) {
                if (e->inode != target) {
                    return false;
                }
                if (target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
                    auto* const child = static_cast<TmpInodeData*>(target->fs_priv);
                    sync::IrqLockGuard guard(child->lock);
                    if (!child->entries.empty()) {
                        return false;
                    }
                }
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
        memcpy(out[count].name, e->name, sizeof(e->name));
        out[count].ino = e->inode->ino;
        out[count].type = e->inode->type;
        out[count].size = e->inode->size;
        ++count;
    }
    return count;
}

bool tmp_read_page(Inode* ino, u64 page_idx, void* buf) {
    if (page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return false;
    }
    auto* const d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    const auto* table = d->index ? d->index->tables[page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES] : nullptr;
    const paddr_t page = table ? table->pages[page_idx % MINIOS_FS_TMPFS_TABLE_ENTRIES] : 0;
    if (!page) {
        memset(buf, 0, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    } else {
        memcpy(buf, arch::direct_ptr<const void>(page), mm::MINIOS_MM_PAGE_SIZE_BYTES);
    }
    return true;
}

bool tmp_write_page(Inode* ino, u64 page_idx, const void* buf) {
    if (page_idx >= MINIOS_FS_TMPFS_PAGE_LIMIT) {
        return false;
    }
    auto* const d = static_cast<TmpInodeData*>(ino->fs_priv);
    sync::IrqLockGuard guard(d->lock);
    if (!d->index) {
        d->index = new PageIndex();
        if (!d->index) {
            return false;
        }
    }
    auto*& table = d->index->tables[page_idx / MINIOS_FS_TMPFS_TABLE_ENTRIES];
    if (!table) {
        table = new PageTable();
        if (!table) {
            return false;
        }
    }
    auto& page = table->pages[page_idx % MINIOS_FS_TMPFS_TABLE_ENTRIES];
    if (!page) {
        page = mm::buddy::alloc_page(false);
        if (!page) {
            return false;
        }
    }
    memcpy(arch::direct_ptr<void>(page), buf, mm::MINIOS_MM_PAGE_SIZE_BYTES);
    return true;
}

void tmp_truncate(Inode* ino, u64 new_size) {
    page_cache::invalidate_inode(ino);
    auto* const d = static_cast<TmpInodeData*>(ino->fs_priv);
    PageIndex* removed = nullptr;
    {
        sync::IrqLockGuard guard(d->lock);
        if (!new_size) {
            removed = d->index;
            d->index = nullptr;
        }
        ino->size = new_size;
    }
    if (!removed) {
        return;
    }
    for (auto* table : removed->tables) {
        if (!table) {
            continue;
        }
        for (const auto page : table->pages) {
            if (page) {
                mm::buddy::free_page(page);
            }
        }
        delete table;
    }
    delete removed;
}

void tmp_destroy_inode(Inode* ino) {
    if (!ino) {
        return;
    }
    tmp_truncate(ino, 0);
    auto* const data = static_cast<TmpInodeData*>(ino->fs_priv);
    delete data;
    ino->fs_priv = nullptr;
    delete ino;
}

bool tmp_replace(Inode* target, Inode* stage) {
    auto* const current = static_cast<TmpInodeData*>(target->fs_priv);
    auto* const pending = static_cast<TmpInodeData*>(stage->fs_priv);
    page_cache::invalidate_inode(target);
    sync::IrqLockGuard guard(current->lock);
    // 只交换页索引，不替换 inode。已有打开句柄和硬链接仍指向同一文件。
    auto* const previous = current->index;
    current->index = pending->index;
    pending->index = previous;
    target->size = stage->size;
    return true;
}

// 不经过目标文件的页缓存，避免脏页回写把半份新内容发布出去。
bool stage_contents(File* source, Inode* stage, u8* buffer) {
    constexpr usize MINIOS_FS_COPY_PAGE_BYTES = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    usize used = 0;
    u64 index = 0;
    for (;;) {
        const auto space = MINIOS_FS_COPY_PAGE_BYTES - used;
        const auto count = read(source, buffer + used, space);
        if (count < 0 || static_cast<usize>(count) > space) {
            return false;
        }
        stage->size += static_cast<usize>(count);
        used += static_cast<usize>(count);
        if (!count && !used) {
            return true;
        }
        if (count && used < MINIOS_FS_COPY_PAGE_BYTES) {
            continue;
        }
        // 尾页的填充字节不计入文件长度。
        memset(buffer + used, 0, MINIOS_FS_COPY_PAGE_BYTES - used);
        const auto stored = tmp_write_page(stage, index, buffer);
        if (!stored) {
            return false;
        }
        if (!count) {
            return true;
        }
        ++index;
        used = 0;
    }
}

bool is_regular_file(const File* file) {
    if (!file || !file->inode) {
        return false;
    }
    return file->inode->type == InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
}

const InodeOps MINIOS_FS_TMPFS_INODE_OPS = {
    .lookup = tmp_lookup,
    .create = tmp_create,
    .mkdir = tmp_mkdir,
    .unlink = tmp_unlink,
    .link = tmp_link,
    .readdir = tmp_readdir,
    .read_page = tmp_read_page,
    .write_page = tmp_write_page,
    .truncate = tmp_truncate,
    .replace = tmp_replace,
    .destroy = tmp_destroy_inode,
};

}  // namespace

bool replace_contents(File* source, File* destination) {
    if (!is_regular_file(source) || !is_regular_file(destination)) {
        return false;
    }
    if (source->offset || (source->flags & MINIOS_FS_OPEN_WRONLY_MODE)) {
        return false;
    }
    constexpr u32 MINIOS_FS_COPY_WRITABLE_MASK = MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_WRONLY_MODE;
    if (!(destination->flags & MINIOS_FS_COPY_WRITABLE_MASK)) {
        return false;
    }
    auto* const from = source->inode;
    auto* const target = destination->inode;
    if (from->sb == target->sb && from->ino == target->ino) {
        return false;
    }
    if (!target->iops || !target->iops->replace) {
        return false;
    }
    lib::ScopedOwner<Inode, tmp_destroy_inode> stage(make_tmp_inode(nullptr, InodeType::MINIOS_FS_INODE_REGULAR_TYPE));
    if (!stage) {
        return false;
    }
    const auto scratch = mm::buddy::alloc_page(false);
    if (!scratch) {
        return false;
    }
    const auto complete = stage_contents(source, stage.get(), arch::direct_ptr<u8>(scratch));
    mm::buddy::free_page(scratch);
    if (!complete || stage->size > target->max_bytes) {
        return false;
    }
    return target->iops->replace(target, stage.get());
}

Superblock* create_tmpfs() {
    auto* sb = new Superblock();
    strncpy(sb->fs_type, "tmpfs", sizeof(sb->fs_type) - 1);

    Inode* root_ino = make_tmp_inode(sb, InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE);
    if (!root_ino) {
        delete sb;
        return nullptr;
    }
    auto* root_d = new Dentry();
    strncpy(root_d->name, "/", sizeof(root_d->name) - 1);
    root_d->parent = root_d;
    root_d->inode.store(root_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d;
    return sb;
}

}  // namespace fs
