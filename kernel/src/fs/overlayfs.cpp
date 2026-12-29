#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>

namespace fs {

namespace {
// 挂载根路径最多 63 字节，保留分隔符、白化标记和名称结尾。
constexpr usize MINIOS_FS_OVERLAY_ROOT_BYTES = 64;
constexpr usize MINIOS_FS_OVERLAY_PATH_BYTES =
    MINIOS_FS_OVERLAY_ROOT_BYTES + sizeof("/.wh.") + abi::MINIOS_ABI_FILE_NAME_BYTES;

// Mini OverlayFS: merges read-only `lower` dir + writable `upper` dir.
//   - Lookup: check whiteout `.wh.<name>` in upper -> check upper -> fall back
//   to lower
//   - Write to lower-only file: Copy-Up into upper first (lower remains
//   untouched!)
//   - Unlink lower file: create `.wh.<name>` whiteout marker in upper

struct OverlayPriv {
    char lower_root[MINIOS_FS_OVERLAY_ROOT_BYTES];
    char upper_root[MINIOS_FS_OVERLAY_ROOT_BYTES];
};

struct OverlayInodePriv {
    OverlayPriv* ovl;
    char rel_name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    bool is_upper;
    Inode* backing;
};

void build_path(char out[MINIOS_FS_OVERLAY_PATH_BYTES], const char* base, const char* name) {
    lib::ksnprintf(out, MINIOS_FS_OVERLAY_PATH_BYTES, "%s/%s", base, name);
}

void build_wh_path(char out[MINIOS_FS_OVERLAY_PATH_BYTES], const char* upper_base, const char* name) {
    lib::ksnprintf(out, MINIOS_FS_OVERLAY_PATH_BYTES, "%s/.wh.%s", upper_base, name);
}

bool has_whiteout(const OverlayPriv* ovl, const char* name) {
    char wh[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_wh_path(wh, ovl->upper_root, name);
    return path_lookup(wh) != nullptr;
}

bool copy_up(OverlayInodePriv* oip) {
    if (oip->is_upper) {
        return true;
    }
    char lpath[MINIOS_FS_OVERLAY_PATH_BYTES], upath[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(lpath, oip->ovl->lower_root, oip->rel_name);
    build_path(upath, oip->ovl->upper_root, oip->rel_name);

    File* lf = open(lpath, MINIOS_FS_OPEN_RDONLY_MODE);
    File* uf = open(upath, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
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
    char path[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(path, oip->is_upper ? oip->ovl->upper_root : oip->ovl->lower_root, oip->rel_name);
    File* bf = open(path, MINIOS_FS_OPEN_RDONLY_MODE);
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
    char upath[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(upath, oip->ovl->upper_root, oip->rel_name);
    u32 fl = MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK |
             ((file->flags & MINIOS_FS_OPEN_TRUNCATE_MASK) && file->offset == 0 ? MINIOS_FS_OPEN_TRUNCATE_MASK : 0U);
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

const FileOps MINIOS_FS_OVERLAY_FILE_OPS = {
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
    const auto* ops = oip->backing ? oip->backing->iops : nullptr;
    if (ops && ops->truncate) {
        ops->truncate(oip->backing, new_size);
    }
    ino->size = new_size;
}

bool ovl_replace(Inode* target, Inode* stage) {
    auto* const priv = static_cast<OverlayInodePriv*>(target->fs_priv);
    char path[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(path, priv->ovl->upper_root, priv->rel_name);
    auto* const file = open(path, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK);
    if (!file) {
        return false;
    }
    auto* const upper = file->inode;
    const auto* const ops = upper->iops;
    if (!ops || !ops->replace) {
        close(file);
        return false;
    }
    const auto replaced = ops->replace(upper, stage);
    if (replaced) {
        priv->is_upper = true;
        priv->backing = upper;
        target->size = upper->size;
    }
    close(file);
    return replaced;
}

const InodeOps MINIOS_FS_OVERLAY_FILE_INODE_OPS = {
    .truncate = ovl_truncate,
    .replace = ovl_replace,
};

Inode* make_ovl_file_inode(Superblock* sb, OverlayPriv* ovl, const char* name, Inode* backing, bool is_upper) {
    auto* ino = new Inode();
    ino->ino = backing->ino;
    ino->type = backing->type;
    ino->size = backing->size;
    ino->sb = sb;
    ino->iops = &MINIOS_FS_OVERLAY_FILE_INODE_OPS;
    ino->fops = &MINIOS_FS_OVERLAY_FILE_OPS;
    auto* oip = new OverlayInodePriv();
    oip->ovl = ovl;
    strncpy(oip->rel_name, name, sizeof(oip->rel_name) - 1);
    oip->is_upper = is_upper;
    oip->backing = backing;
    ino->fs_priv = oip;
    ino->init_lists();
    return ino;
}

LookupResult ovl_lookup(Inode* dir, const char* name) {
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    if (has_whiteout(ovl, name)) {
        return {};  // Masked by whiteout in upperdir!
    }

    // 1. Check upperdir first
    char upath[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(upath, ovl->upper_root, name);
    if (Dentry* ud = path_lookup(upath)) {
        if (Inode* uino = ud->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return {make_ovl_file_inode(dir->sb, ovl, name, uino,
                                        /*is_upper=*/true)};
        }
    }

    // 2. Fall back to lowerdir (read-only layer)
    char lpath[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(lpath, ovl->lower_root, name);
    if (Dentry* ld = path_lookup(lpath)) {
        if (Inode* lino = ld->inode.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
            return {make_ovl_file_inode(dir->sb, ovl, name, lino,
                                        /*is_upper=*/false)};
        }
    }
    return {};
}

Inode* ovl_create(Inode* dir, const char* name) {
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    // Remove whiteout if recreating a previously deleted name
    char wh[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_wh_path(wh, ovl->upper_root, name);
    unlink(wh);

    char upath[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(upath, ovl->upper_root, name);
    File* f = open(upath, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    if (!f) {
        return nullptr;
    }
    Inode* backing = f->inode;
    close(f);
    return make_ovl_file_inode(dir->sb, ovl, name, backing, /*is_upper=*/true);
}

bool ovl_unlink(Inode* dir, const char* name, Inode* target) {
    if (target->type == InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return false;
    }
    auto* ovl = static_cast<OverlayPriv*>(dir->fs_priv);
    char upath[MINIOS_FS_OVERLAY_PATH_BYTES], lpath[MINIOS_FS_OVERLAY_PATH_BYTES];
    build_path(upath, ovl->upper_root, name);
    build_path(lpath, ovl->lower_root, name);

    bool existed_upper = unlink(upath);
    bool exists_lower = (path_lookup(lpath) != nullptr);

    if (exists_lower) {
        // Create whiteout marker `.wh.<name>` in upperdir without touching
        // lowerdir!
        char wh[MINIOS_FS_OVERLAY_PATH_BYTES];
        build_wh_path(wh, ovl->upper_root, name);
        File* wf = open(wh, MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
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

const InodeOps MINIOS_FS_OVERLAY_DIR_INODE_OPS = {
    .lookup = ovl_lookup,
    .create = ovl_create,
    .unlink = ovl_unlink,
    .readdir = ovl_readdir,
};

}  // namespace

Superblock* create_overlayfs(const char* lower_path, const char* upper_path) {
    if (strlen(lower_path) >= MINIOS_FS_OVERLAY_ROOT_BYTES || strlen(upper_path) >= MINIOS_FS_OVERLAY_ROOT_BYTES) {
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
    root_ino->type = InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE;
    root_ino->sb = sb;
    root_ino->iops = &MINIOS_FS_OVERLAY_DIR_INODE_OPS;
    root_ino->fs_priv = ovl;
    root_ino->init_lists();

    auto* root_d = new Dentry();
    strncpy(root_d->name, "overlay", sizeof(root_d->name) - 1);
    root_d->inode.store(root_ino, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();

    sb->root = root_d;
    return sb;
}

}  // namespace fs
