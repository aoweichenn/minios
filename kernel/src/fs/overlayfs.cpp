#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>

namespace fs {

namespace {
// 挂载根路径最多 63 字节，保留分隔符、白化标记和名称结尾。
constexpr usize kRootBytes = 64;
constexpr usize kOverlayBytes = kRootBytes + sizeof("/.wh.") + abi::kNameBytes;

// Mini OverlayFS: merges read-only `lower` dir + writable `upper` dir.
//   - Lookup: check whiteout `.wh.<name>` in upper -> check upper -> fall back
//   to lower
//   - Write to lower-only file: Copy-Up into upper first (lower remains
//   untouched!)
//   - Unlink lower file: create `.wh.<name>` whiteout marker in upper

struct OverlayPriv {
    char lower_root[kRootBytes];
    char upper_root[kRootBytes];
};

struct OverlayInodePriv {
    OverlayPriv* ovl;
    char rel_name[abi::kNameBytes];
    bool is_upper;
    Inode* backing;
};

void build_path(char out[kOverlayBytes], const char* base, const char* name) {
    lib::ksnprintf(out, kOverlayBytes, "%s/%s", base, name);
}

void build_wh_path(char out[kOverlayBytes], const char* upper_base, const char* name) {
    lib::ksnprintf(out, kOverlayBytes, "%s/.wh.%s", upper_base, name);
}

bool has_whiteout(const OverlayPriv* ovl, const char* name) {
    char wh[kOverlayBytes];
    build_wh_path(wh, ovl->upper_root, name);
    return path_lookup(wh) != nullptr;
}

bool copy_up(OverlayInodePriv* oip) {
    if (oip->is_upper) {
        return true;
    }
    char lpath[kOverlayBytes], upath[kOverlayBytes];
    build_path(lpath, oip->ovl->lower_root, oip->rel_name);
    build_path(upath, oip->ovl->upper_root, oip->rel_name);

    File* lf = open(lpath, kORdonly);
    File* uf = open(upath, kORdwr | kOCreat | kOTrunc);
    if (!uf) {
        if (lf) {
            close(lf);
        }
        return false;
    }

    if (lf) {
        char buf[512];
        while (true) {
            isize n = read(lf, buf, sizeof(buf));
            if (n <= 0) {
                break;
            }
            write(uf, buf, static_cast<usize>(n));
        }
        close(lf);
    }

    oip->backing = uf->inode;
    oip->is_upper = true;
    close(uf);
    return true;
}

isize ovl_file_read(File* file, void* buf, usize len) {
    auto* oip = static_cast<OverlayInodePriv*>(file->inode->fs_priv);
    char path[kOverlayBytes];
    build_path(path, oip->is_upper ? oip->ovl->upper_root : oip->ovl->lower_root, oip->rel_name);
    File* bf = open(path, kORdonly);
    if (!bf) {
        return -1;
    }
    bf->offset = file->offset;
    isize n = read(bf, buf, len);
    if (n > 0) {
        file->offset += static_cast<u64>(n);
    }
    close(bf);
    return n;
}

isize ovl_file_write(File* file, const void* buf, usize len) {
    auto* oip = static_cast<OverlayInodePriv*>(file->inode->fs_priv);
    if (!oip->is_upper) {
        if (!copy_up(oip)) {
            return -1;
        }
    }
    char upath[kOverlayBytes];
    build_path(upath, oip->ovl->upper_root, oip->rel_name);
    u32 fl = kORdwr | kOCreat | ((file->flags & kOTrunc) && file->offset == 0 ? kOTrunc : 0U);
    File* bf = open(upath, fl);
    if (!bf) {
        return -1;
    }
    bf->offset = file->offset;
    isize n = write(bf, buf, len);
    if (n > 0) {
        file->offset += static_cast<u64>(n);
        file->inode->size = bf->inode->size;
    }
    close(bf);
    return n;
}

const FileOps g_ovl_fops = {
    .read = ovl_file_read,
    .write = ovl_file_write,
    .poll = nullptr,
    .sync = nullptr,
    .close = nullptr,
};

void ovl_truncate(Inode* ino, u64 new_size) {
    auto* oip = static_cast<OverlayInodePriv*>(ino->fs_priv);
    if (!oip->is_upper) {
        copy_up(oip);
    }
    if (oip->backing && oip->backing->iops && oip->backing->iops->truncate) {
        oip->backing->iops->truncate(oip->backing, new_size);
    }
    ino->size = new_size;
}

const InodeOps g_ovl_file_iops = {
    .truncate = ovl_truncate,
};

Inode* make_ovl_file_inode(Superblock* sb, OverlayPriv* ovl, const char* name, Inode* backing, bool is_upper) {
    auto* ino = new Inode();
    ino->ino = backing->ino;
    ino->type = backing->type;
    ino->size = backing->size;
    ino->sb = sb;
    ino->iops = &g_ovl_file_iops;
    ino->fops = &g_ovl_fops;
    auto* oip = new OverlayInodePriv();
    oip->ovl = ovl;
    strncpy(oip->rel_name, name, sizeof(oip->rel_name) - 1);
    oip->is_upper = is_upper;
    oip->backing = backing;
    ino->fs_priv = oip;
    ino->init_lists();
    return ino;
}

Inode* ovl_lookup(Inode* dir, const char* name) {
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    if (has_whiteout(ovl, name)) {
        return nullptr;  // Masked by whiteout in upperdir!
    }

    // 1. Check upperdir first
    char upath[kOverlayBytes];
    build_path(upath, ovl->upper_root, name);
    if (Dentry* ud = path_lookup(upath)) {
        if (Inode* uino = ud->inode.load(lib::MemoryOrder::Acquire)) {
            return make_ovl_file_inode(dir->sb, ovl, name, uino,
                                       /*is_upper=*/true);
        }
    }

    // 2. Fall back to lowerdir (read-only layer)
    char lpath[kOverlayBytes];
    build_path(lpath, ovl->lower_root, name);
    if (Dentry* ld = path_lookup(lpath)) {
        if (Inode* lino = ld->inode.load(lib::MemoryOrder::Acquire)) {
            return make_ovl_file_inode(dir->sb, ovl, name, lino,
                                       /*is_upper=*/false);
        }
    }
    return nullptr;
}

Inode* ovl_create(Inode* dir, const char* name) {
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    // Remove whiteout if recreating a previously deleted name
    char wh[kOverlayBytes];
    build_wh_path(wh, ovl->upper_root, name);
    unlink(wh);

    char upath[kOverlayBytes];
    build_path(upath, ovl->upper_root, name);
    File* f = open(upath, kORdwr | kOCreat | kOTrunc);
    if (!f) {
        return nullptr;
    }
    Inode* backing = f->inode;
    close(f);
    return make_ovl_file_inode(dir->sb, ovl, name, backing, /*is_upper=*/true);
}

bool ovl_unlink(Inode* dir, const char* name) {
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    char upath[kOverlayBytes], lpath[kOverlayBytes];
    build_path(upath, ovl->upper_root, name);
    build_path(lpath, ovl->lower_root, name);

    bool existed_upper = unlink(upath);
    bool exists_lower = (path_lookup(lpath) != nullptr);

    if (exists_lower) {
        // Create whiteout marker `.wh.<name>` in upperdir without touching
        // lowerdir!
        char wh[kOverlayBytes];
        build_wh_path(wh, ovl->upper_root, name);
        File* wf = open(wh, kORdwr | kOCreat | kOTrunc);
        if (wf) {
            close(wf);
            return true;
        }
        return false;
    }
    return existed_upper;
}

usize ovl_readdir(Inode* dir, DirEntryInfo* out, usize max_entries) {
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    auto* upper_ents = new DirEntryInfo[32];
    auto* lower_ents = new DirEntryInfo[32];
    usize nu = readdir(ovl->upper_root, upper_ents, 32);
    usize nl = readdir(ovl->lower_root, lower_ents, 32);

    usize count = 0;
    for (usize i = 0; i < nu && count < max_entries; ++i) {
        if (strncmp(upper_ents[i].name, ".wh.", 4) == 0) {
            continue;
        }
        out[count++] = upper_ents[i];
    }
    for (usize i = 0; i < nl && count < max_entries; ++i) {
        if (has_whiteout(ovl, lower_ents[i].name)) {
            continue;
        }
        bool dup = false;
        for (usize j = 0; j < count; ++j) {
            if (strcmp(out[j].name, lower_ents[i].name) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            out[count++] = lower_ents[i];
        }
    }
    delete[] upper_ents;
    delete[] lower_ents;
    return count;
}

const InodeOps g_ovl_dir_iops = {
    .lookup = ovl_lookup,
    .create = ovl_create,
    .unlink = ovl_unlink,
    .readdir = ovl_readdir,
};

}  // namespace

Superblock* create_overlayfs(const char* lower_path, const char* upper_path) {
    if (strlen(lower_path) >= kRootBytes || strlen(upper_path) >= kRootBytes) {
        return nullptr;
    }
    auto* ovl = new OverlayPriv();
    strncpy(ovl->lower_root, lower_path, sizeof(ovl->lower_root) - 1);
    strncpy(ovl->upper_root, upper_path, sizeof(ovl->upper_root) - 1);

    auto* sb = new Superblock();
    strncpy(sb->fs_type, "overlayfs", sizeof(sb->fs_type) - 1);
    sb->fs_priv = ovl;

    auto* root_ino = new Inode();
    root_ino->ino = 500;
    root_ino->type = InodeType::Directory;
    root_ino->sb = sb;
    root_ino->iops = &g_ovl_dir_iops;
    root_ino->fs_priv = ovl;
    root_ino->init_lists();

    auto* root_d = new Dentry();
    strncpy(root_d->name, "overlay", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::Release);
    root_d->init_lists();

    sb->root = root_d;
    return sb;
}

}  // namespace fs
