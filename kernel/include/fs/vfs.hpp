#pragma once

#include <abi/file_result.hpp>
#include <abi/limits.hpp>
#include <abi/stat.hpp>
#include <fs/detail/file_caps.hpp>
#include <fs/detail/xattr.hpp>
#include <fs/page_cache.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/radix_tree.hpp>
#include <lib/types.hpp>
#include <sched/task.hpp>
#include <sync/seqlock.hpp>
#include <sync/spinlock.hpp>

namespace proc::userns {
struct UserNamespace;
}
namespace proc {
namespace container {
struct CloneNamespaces;
}
struct MountNamespace;
struct PidNamespace;
struct UtsNamespace;
struct IpcNamespace;
struct IpcShmSegment;
struct NetworkNamespace;
struct TimeNamespace;
struct CgroupNamespace;
struct Cgroup;
}  // namespace proc

namespace fs {

// Open flags
constexpr u32 MINIOS_FS_OPEN_RDONLY_MODE = 0x000;
constexpr u32 MINIOS_FS_OPEN_WRONLY_MODE = 0x001;
constexpr u32 MINIOS_FS_OPEN_RDWR_MODE = 0x002;
constexpr u32 MINIOS_FS_OPEN_CREATE_MASK = 0x040;
constexpr u32 MINIOS_FS_OPEN_EXCLUSIVE_MASK = 0x080;
constexpr u32 MINIOS_FS_OPEN_TRUNCATE_MASK = 0x200;
constexpr u32 MINIOS_FS_OPEN_APPEND_MASK = 0x400;
constexpr u32 MINIOS_FS_OPEN_DIRECT_MASK = 0x4000;  // Bypass Page Cache directly to backing store

constexpr u32 MINIOS_FS_OPEN_DIRECTORY_MASK = 0x10000;

// Permission bits follow the POSIX owner/group/other layout.
constexpr u32 MINIOS_FS_PERMISSION_OTHER_SHIFT = 0;
constexpr u32 MINIOS_FS_PERMISSION_GROUP_SHIFT = 3;
constexpr u32 MINIOS_FS_PERMISSION_OWNER_SHIFT = 6;
constexpr u32 MINIOS_FS_PERMISSION_EXECUTE_MASK = 1U << 0;
constexpr u32 MINIOS_FS_PERMISSION_WRITE_MASK = 1U << 1;
constexpr u32 MINIOS_FS_PERMISSION_READ_MASK = 1U << 2;
constexpr u32 MINIOS_FS_PERMISSION_ACCESS_MASK = 7U;
constexpr u32 MINIOS_FS_PERMISSION_UMASK_MASK = 0777U;
constexpr u32 MINIOS_FS_PERMISSION_SETUID_MASK = 04000U;
constexpr u32 MINIOS_FS_PERMISSION_SETGID_MASK = 02000U;
constexpr u32 MINIOS_FS_PERMISSION_STICKY_MASK = 01000U;
constexpr u32 MINIOS_FS_PERMISSION_SPECIAL_MASK = 07000U;
constexpr u32 MINIOS_FS_PERMISSION_MODE_MASK = 07777U;
constexpr u64 MINIOS_FS_MOUNT_READONLY_FLAG = 1ULL;
constexpr u64 MINIOS_FS_MOUNT_NOSUID_FLAG = 2ULL;
constexpr u64 MINIOS_FS_MOUNT_NODEV_FLAG = 4ULL;
constexpr u64 MINIOS_FS_MOUNT_NOEXEC_FLAG = 8ULL;
constexpr u64 MINIOS_FS_MOUNT_SYNCHRONOUS_FLAG = 16ULL;
constexpr u64 MINIOS_FS_MOUNT_REMOUNT_FLAG = 32ULL;
constexpr u64 MINIOS_FS_MOUNT_BIND_FLAG = 4096ULL;
constexpr u64 MINIOS_FS_MOUNT_MOVE_FLAG = 8192ULL;
constexpr u64 MINIOS_FS_MOUNT_REC_FLAG = 16384ULL;
constexpr u64 MINIOS_FS_MOUNT_PRIVATE_FLAG = 1ULL << 18;
constexpr u64 MINIOS_FS_MOUNT_SLAVE_FLAG = 1ULL << 19;
constexpr u64 MINIOS_FS_MOUNT_SHARED_FLAG = 1ULL << 20;
constexpr u64 MINIOS_FS_MOUNT_UNBINDABLE_FLAG = 1ULL << 17;
constexpr u64 MINIOS_FS_UMOUNT_FORCE_FLAG = 1ULL;
constexpr u64 MINIOS_FS_UMOUNT_DETACH_FLAG = 2ULL;
constexpr u64 MINIOS_FS_UMOUNT_EXPIRE_FLAG = 4ULL;
constexpr u64 MINIOS_FS_UMOUNT_NOFOLLOW_FLAG = 8ULL;
constexpr u64 MINIOS_FS_MOUNT_NOSYMFOLLOW_FLAG = 256ULL;
constexpr u64 MINIOS_FS_MOUNT_NOATIME_FLAG = 1024ULL;
constexpr u64 MINIOS_FS_MOUNT_NODIRATIME_FLAG = 2048ULL;
constexpr u64 MINIOS_FS_MOUNT_RELATIME_FLAG = 1ULL << 21;
constexpr u64 MINIOS_FS_MOUNT_STRICTATIME_FLAG = 1ULL << 24;
constexpr u64 MINIOS_FS_MOUNT_STORED_MASK = MINIOS_FS_MOUNT_READONLY_FLAG | MINIOS_FS_MOUNT_NOSUID_FLAG |
                                            MINIOS_FS_MOUNT_NODEV_FLAG | MINIOS_FS_MOUNT_NOEXEC_FLAG |
                                            MINIOS_FS_MOUNT_SYNCHRONOUS_FLAG | MINIOS_FS_MOUNT_NOSYMFOLLOW_FLAG |
                                            MINIOS_FS_MOUNT_NOATIME_FLAG | MINIOS_FS_MOUNT_NODIRATIME_FLAG |
                                            MINIOS_FS_MOUNT_RELATIME_FLAG | MINIOS_FS_MOUNT_STRICTATIME_FLAG;
constexpr u64 MINIOS_FS_TIME_NS_PER_SECOND = 1'000'000'000ULL;
// QEMU virt 的 timebase 为 10 MHz，read_time 的每个计数等于 100 ns。
constexpr u64 MINIOS_FS_TIME_NS_PER_READ_TICK = 100ULL;
// arch::timer::ticks() 为 100 Hz，每个节拍等于 10 ms。
constexpr u64 MINIOS_FS_TIME_NS_PER_TIMER_TICK = 10'000'000ULL;
constexpr u32 MINIOS_FS_MODE_REGULAR_DEFAULT = 0644U;
constexpr u32 MINIOS_FS_MODE_DIRECTORY_DEFAULT = 0755U;
constexpr u32 MINIOS_FS_MODE_SYMLINK_DEFAULT = 0777U;
constexpr u32 MINIOS_FS_MODE_SOCKET_DEFAULT = 0777U;
constexpr u32 MINIOS_FS_MODE_CREATE_DEFAULT = 0666U;
constexpr u32 MINIOS_FS_MODE_DIRECTORY_CREATE_DEFAULT = 0777U;
constexpr u32 MINIOS_FS_PERMISSION_UMASK_DEFAULT = 0022U;

enum class FileError : i32 {
    MINIOS_FS_ERROR_NONE_CODE = 0,
    MINIOS_FS_ERROR_PERMISSION_CODE = -1,
    MINIOS_FS_ERROR_MISSING_CODE = -2,
    MINIOS_FS_ERROR_IO_CODE = -5,
    MINIOS_FS_ERROR_NO_ADDRESS_CODE = -6,
    MINIOS_FS_ERROR_ARGUMENT_TOO_LONG_CODE = -7,
    MINIOS_FS_ERROR_ACCESS_CODE = -13,
    MINIOS_FS_ERROR_AGAIN_CODE = -11,
    MINIOS_FS_ERROR_MEMORY_CODE = -12,
    MINIOS_FS_ERROR_BUSY_CODE = -16,
    MINIOS_FS_ERROR_EXISTS_CODE = -17,
    MINIOS_FS_ERROR_CROSS_DEVICE_CODE = -18,
    MINIOS_FS_ERROR_NO_DEVICE_CODE = -19,
    MINIOS_FS_ERROR_NOT_DIRECTORY_CODE = -20,
    MINIOS_FS_ERROR_DIRECTORY_CODE = -21,
    MINIOS_FS_ERROR_INVALID_CODE = -22,
    MINIOS_FS_ERROR_FD_LIMIT_CODE = -24,
    MINIOS_FS_ERROR_TOO_LARGE_CODE = -27,
    MINIOS_FS_ERROR_FULL_CODE = -28,
    MINIOS_FS_ERROR_READ_ONLY_CODE = -30,
    MINIOS_FS_ERROR_RANGE_CODE = -34,
    MINIOS_FS_ERROR_NAME_LENGTH_CODE = -36,
    MINIOS_FS_ERROR_NOT_EMPTY_CODE = -39,
    MINIOS_FS_ERROR_LOOP_CODE = -40,
    MINIOS_FS_ERROR_NO_DATA_CODE = -61,
    MINIOS_FS_ERROR_OVERFLOW_CODE = -75,
    MINIOS_FS_ERROR_UNSUPPORTED_CODE = -95,
};

// Poll / Epoll event masks
constexpr u32 MINIOS_FS_POLL_IN_MASK = 0x001;
constexpr u32 MINIOS_FS_POLL_PRI_MASK = 0x002;
constexpr u32 MINIOS_FS_POLL_OUT_MASK = 0x004;
constexpr u32 MINIOS_FS_POLL_ERR_MASK = 0x008;
constexpr u32 MINIOS_FS_POLL_HUP_MASK = 0x010;

enum class InodeType : u8 {
    MINIOS_FS_INODE_REGULAR_TYPE = 1,
    MINIOS_FS_INODE_DIRECTORY_TYPE = 2,
    MINIOS_FS_INODE_CHAR_DEV_TYPE = 3,
    MINIOS_FS_INODE_PIPE_TYPE = 4,
    MINIOS_FS_INODE_SOCKET_TYPE = 5,
    MINIOS_FS_INODE_EPOLL_TYPE = 6,
    MINIOS_FS_INODE_SYMLINK_TYPE = 7,
    MINIOS_FS_INODE_PIDFD_TYPE = 8,
};

struct Superblock;
struct Inode;
struct Dentry;
struct File;
struct MountTable;
struct LinkTarget;

struct DirEntryInfo {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES];
    u64 ino;
    InodeType type;
    u64 size;
};

// inode 为借用指针。仅成功且指针为空时，VFS 才能缓存名字不存在的结果。
struct LookupResult {
    Inode* inode = nullptr;
    bool failed = false;
    FileError error = FileError::MINIOS_FS_ERROR_IO_CODE;
};

struct RenameEntry {
    Inode* directory;
    const char* name;
    Inode* inode;  // 仅目标允许为空。
};
struct InodeAttributes {
    u32 mode;
    u32 uid;
    u32 gid;
};
enum class RangeOperation : u8 {
    MINIOS_FS_RANGE_ALLOCATE,
    MINIOS_FS_RANGE_KEEP_SIZE,
    MINIOS_FS_RANGE_PUNCH_HOLE,
};
struct InodeOps {
    // 父目录锁保证旧名字在查询期间有效。重新校验时若仍是同一对象，直接返回 cached，
    // 保留已有句柄、锁和链接状态。未命中或首次查询时 cached 为空。
    LookupResult (*lookup)(Inode* dir, const char* name, Inode* cached) = nullptr;
    // stage 为空时创建空文件，否则在同一次目录发布中接收独占 tmpfs 暂存内容。
    Inode* (*create)(Inode* dir, const char* name, Inode* stage, FileError& error,
                     const InodeAttributes& attributes) = nullptr;
    Inode* (*mkdir)(Inode* dir, const char* name, const InodeAttributes& attributes, FileError& error) = nullptr;
    // 创建 socket 类型节点；调用者负责后续绑定传输对象。
    Inode* (*create_socket)(Inode* dir, const char* name, const InodeAttributes& attributes,
                            FileError& error) = nullptr;
    // 仅删除仍指向 target 的名字。目录必须确认可读且为空，失败保留链接。
    bool (*unlink)(Inode* dir, const char* name, Inode* target) = nullptr;
    // 两端均由 VFS 固定。后端必须复核身份，一次性修改两端并减少被替换者的链接数。
    FileError (*rename)(const RenameEntry& from, const RenameEntry& to) = nullptr;
    bool (*link)(Inode* dir, const char* name, Inode* target) = nullptr;
    // skip 按可见目录项计数。成功返回填入的数量，末尾为零，后端 I/O 错误返回负值。
    isize (*readdir)(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) = nullptr;
    bool (*read_page)(Inode* inode, u64 page_idx, void* buf) = nullptr;
    bool (*write_page)(Inode* inode, u64 page_idx, const void* buf) = nullptr;
    bool block_writeback = false;  // Charge write_page device requests to the first dirtier.
    // 写路径在填充页缓存前预留后端存储页；返回 FileError。支持容量上限的后端实现。
    FileError (*reserve_page)(Inode* inode, u64 page_idx) = nullptr;
    // 撤销尚未写入数据的页预留；已分配后备页或不存在预留时忽略。
    void (*cancel_reserved_page)(Inode* inode, u64 page_idx) = nullptr;
    bool (*truncate)(Inode* inode, u64 new_size) = nullptr;
    // Under mutation_lock. The byte interval is nonempty and within max_bytes.
    FileError (*allocate_range)(Inode& inode, RangeOperation operation, u64 start, u64 end) = nullptr;
    // stage 是调用者独占的、已写完的临时 tmpfs 文件。返回值区分未发布、已发布待同步和已同步。
    abi::PublishResult (*replace)(Inode* target, Inode* stage) = nullptr;
    // 分层文件系统必须返回当前后备对象的非空独立引用，调用者通过 inode_put_ref 释放。
    Inode* (*pin_backing)(Inode* inode) = nullptr;
    // 判断写入将占用的名字与已固定的另一个目录项是否不同。查找失败也拒绝执行。
    bool (*separate_write_name)(Inode* dir, const char* name, const Dentry& other) = nullptr;
    // 后端持久化 inode 权限元数据。失败时返回 false，VFS 恢复原内存值。
    bool (*set_metadata)(Inode* inode, u32 mode, u32 uid, u32 gid) = nullptr;
    // 后端持久化可调整的访问/修改时间。失败时 VFS 保留原内存值。
    bool (*set_times)(Inode* inode, u64 atime_ns, u64 mtime_ns) = nullptr;
    // 后端只刷新访问时间，供读路径延迟写回，不修改 ctime。
    bool (*flush_atime)(Inode* inode) = nullptr;
    // 后端持久化扩展属性编码块；data 为空表示删除全部扩展属性。失败保留原值。
    bool (*store_xattrs)(Inode* inode, const u8* data, usize length) = nullptr;
    // 创建符号链接并返回对应的 inode；后端分配失败返回空。
    Inode* (*symlink)(Inode* dir, const char* name, const char* target, FileError& error) = nullptr;
    // 读取符号链接目标，返回写入 out 的字节数（不含终止零），失败返回负值。
    isize (*readlink)(Inode* inode, char* out, usize capacity) = nullptr;
    // Optional magic link. Under the path read guard, return a text length
    // as for readlink, a negative errno, or zero with one owned regular
    // inode and its mount in target. May allocate, must not sleep or access user memory.
    isize (*resolve_link)(Inode& link, char* out, usize capacity, LinkTarget& target) = nullptr;
    // 最后一个链接和打开引用均已释放，回收文件系统私有数据和 inode。
    void (*destroy)(Inode* inode) = nullptr;
    // Optional additional permission for a caller with a backend-specific
    // relationship to the inode. False defers to DAC. Must not block or
    // allocate; invoked with a pinned inode, possibly under the dentry lock.
    bool (*allow_access)(const Inode& inode, u32 mask) = nullptr;
};

struct FileOps {
    isize (*read)(File* file, void* buf, usize len) = nullptr;
    isize (*write)(File* file, const void* buf, usize len) = nullptr;
    u32 (*poll)(File* file, sched::WaitQueueHead** out_wq) = nullptr;
    // cursor 属于调用者的打开文件，联合文件系统必须将它转发给实际写回的后端。
    bool (*sync)(Inode* inode, u64& cursor) = nullptr;
    void (*close)(File* file) = nullptr;
    // 每次打开为文件建立私有状态；返回 0 或负 FileError。
    i64 (*open)(File* file) = nullptr;
    // 设备私有控制命令；用户地址由实现按需复制，返回 0 或负 errno。
    i64 (*ioctl)(File* file, u64 request, u64 argument) = nullptr;
    // 为真时 write 直接返回负 errno，调用方不再把 -1 统一解释为 EIO。
    bool write_returns_errno = false;
    // Optional single-consumer priority event. Only called at delivery, under
    // the epoll instance lock. Must be lock-free; false means already taken.
    bool (*consume_priority)(File* file) = nullptr;
    // For control files that consume an entire user write but inspect only
    // its prefix. A successful full prefix write accounts for the original
    // segment. Zero selects normal streaming writes.
    usize write_prefix_bytes = 0;
    // True for controls that return the consumed prefix as a short write.
    // False accounts for the entire segment after validating the prefix.
    bool write_reports_prefix = false;
};

struct ExportOps {
    // 将 inode 编码为不透明句柄；不支持时返回 false。
    bool (*encode)(Inode& inode, u8* out, usize capacity, usize& length, i32& type) = nullptr;
    // 解码成功时返回带引用的 inode；失败返回负 errno。
    i64 (*decode)(Superblock& sb, i32 type, const u8* data, usize length, Inode*& out) = nullptr;
};

constexpr usize MINIOS_FS_OVERLAY_LOWER_LIMIT = 8;
constexpr usize MINIOS_FS_INODE_VERITY_DIGEST_BYTES = 64;
constexpr usize MINIOS_FS_INODE_VERITY_SALT_BYTES = 32;
enum class OverlayRedirectMode : u8 {
    MINIOS_FS_OVERLAY_REDIRECT_OFF,
    MINIOS_FS_OVERLAY_REDIRECT_FOLLOW,
    MINIOS_FS_OVERLAY_REDIRECT_FOLLOW_DATA,
    MINIOS_FS_OVERLAY_REDIRECT_NOFOLLOW,
    MINIOS_FS_OVERLAY_REDIRECT_ON,
};
enum class OverlayVerityMode : u8 {
    MINIOS_FS_OVERLAY_VERITY_OFF,
    MINIOS_FS_OVERLAY_VERITY_ON,
    MINIOS_FS_OVERLAY_VERITY_REQUIRE,
};
enum class OverlayUuidMode : u8 {
    MINIOS_FS_OVERLAY_UUID_OFF,
    MINIOS_FS_OVERLAY_UUID_NULL,
    MINIOS_FS_OVERLAY_UUID_AUTO,
    MINIOS_FS_OVERLAY_UUID_ON,
};
enum class OverlayXinoMode : u8 {
    MINIOS_FS_OVERLAY_XINO_OFF,
    MINIOS_FS_OVERLAY_XINO_AUTO,
    MINIOS_FS_OVERLAY_XINO_ON,
};
struct OverlayCreateOptions {
    bool userxattr = false;
    bool metacopy = false;
    bool index = false;
    bool nfs_export = false;
    bool mount_volatile = false;
    bool default_permissions = false;
    OverlayRedirectMode redirect = OverlayRedirectMode::MINIOS_FS_OVERLAY_REDIRECT_OFF;
    OverlayVerityMode verity = OverlayVerityMode::MINIOS_FS_OVERLAY_VERITY_OFF;
    OverlayUuidMode uuid = OverlayUuidMode::MINIOS_FS_OVERLAY_UUID_AUTO;
    OverlayXinoMode xino = OverlayXinoMode::MINIOS_FS_OVERLAY_XINO_AUTO;
    // 第一个 data-only lower 的下标；未启用时为 lower 总数或上限。
    usize data_lower_start = MINIOS_FS_OVERLAY_LOWER_LIMIT;
};

// Zero totals mean that this backend has no corresponding fixed quota.
struct FilesystemUsage {
    u64 block_bytes = 0;
    u64 blocks = 0;
    u64 free_blocks = 0;
    u64 files = 0;
    u64 free_files = 0;
};

struct FilesystemStats {
    u32 magic = 0;
    u64 id = 0;
    u64 mount_flags = 0;
    FilesystemUsage usage{};
};

// Layer 4: Superblock (represents a mounted filesystem instance)
struct Superblock {
    char fs_type[24]{};
    u32 magic = 0;
    lib::Atomic<u64> filesystem_id{0};    // Assigned once, shared across bind mounts and namespace copies.
    u32 device_minor = 1;                 // Linux stat reports major zero for virtual devices.
    const char* mount_options = nullptr;  // Immutable for the superblock lifetime, without a leading comma.
    // 挂载该文件系统的用户命名空间；空指针表示初始用户命名空间。
    proc::userns::UserNamespace* user_ns = nullptr;
    bool private_mount = false;      // 私有名字和文件页计入所属容器，共享镜像缓存归宿主。
    bool mount_release = false;      // 最后一个挂载引用消失时回收独立挂载的文件树。
    bool lookup_revalidate = false;  // 动态视图（如 procfs）每次路径解析都重新查询 inode。
    lib::Atomic<u32> mount_refs{0};
    lib::Atomic<u64> mount_flags{0};   // Remount may publish from a different mount namespace.
    lib::Atomic<u32> active_users{0};  // 打开文件、映射与路径查找持有的外部 inode 引用。
    lib::Atomic<bool> release_queued{false};
    lib::ListHead release_link{};
    Dentry* root = nullptr;
    // 快照切换或后端直接创建名字后增长，旧目录项下次访问时重查。
    lib::Atomic<u64> namespace_version{0};
    // VFS 发布名字时只通知依赖本挂载的视图。本挂载自己的缓存仍由 publish_name 原地更新。
    lib::Atomic<u64> name_changes{0};
    const Superblock* lower = nullptr;
    Superblock* upper = nullptr;
    // 多层联合视图的全部下层 superblock，用于名字发布后的目录项失效。
    const Superblock* lower_layers[MINIOS_FS_OVERLAY_LOWER_LIMIT]{};
    usize lower_layer_count = 0;
    const lib::Atomic<u64>* external_version = nullptr;
    const ExportOps* export_ops = nullptr;
    [[nodiscard]] u64 lookup_version() const;
    // Optional backend counters. Called with a pinned superblock, without
    // mount or inode locks. No allocation, user memory access or I/O.
    bool (*read_usage)(const Superblock&, FilesystemUsage&) = nullptr;
    // Whole-filesystem sync also commits delayed metadata on other inodes.
    bool (*sync_fs)(Superblock* sb, bool whole_filesystem) = nullptr;
    // 页缓存锁保护：超级块最新写回错误序号及是否已由上层直接同步观察。
    u64 superblock_writeback_error = 0;
    bool superblock_writeback_error_seen = true;
    void (*destroy_fs_priv)(Superblock* sb) = nullptr;
    void* fs_priv = nullptr;
};

// Layer 3: Inode (represents a unique file entity — no filename!)
struct Inode {
    u64 ino = 0;
    InodeType type = InodeType::MINIOS_FS_INODE_REGULAR_TYPE;
    u64 size = 0;
    u64 max_bytes = ~0ULL;
    u32 nlink = 1;
    u32 mode = MINIOS_FS_MODE_REGULAR_DEFAULT;
    u32 uid = 0;
    u32 gid = 0;
    u64 atime_ns = 0;
    u64 mtime_ns = 0;
    u64 ctime_ns = 0;
    // Zero means no delayed access time. A newer read may race a metadata commit.
    lib::Atomic<u64> pending_atime_ns{0};
    bool anonymous = false;
    // 仅由 System V 共享内存段持有并映射的无名 tmpfs inode，用于 shmdt 识别。
    bool shm_segment = false;
    // Only an in-flight attachment or a live System V VMA may follow this
    // back-reference. Each pins the segment slot in its original namespace.
    proc::IpcShmSegment* shm_owner = nullptr;
    // Writers hold the IPC namespace and page cache locks in that order.
    // Status and reclaim readers hold the corresponding one of those locks.
    bool shm_locked = false;
    bool verity_capable = false;
    bool verity_active = false;
    // tmpfs MADV_HUGEPAGE/MADV_NOHUGEPAGE 文件映射提示（inode 级，供 huge=advise 使用）。
    lib::Atomic<bool> hugepage_advised{false};
    // 支持通过内部 xattr 跨重启保存 verity 元数据，并在首次访问时重建 Merkle 树。
    bool verity_persist = false;
    bool verity_tree_invalid = false;
    u8 verity_algorithm = 0;
    u8 verity_digest_size = 0;
    u8 verity_digest[MINIOS_FS_INODE_VERITY_DIGEST_BYTES]{};
    u8 verity_root_hash[MINIOS_FS_INODE_VERITY_DIGEST_BYTES]{};
    u8 verity_salt_size = 0;
    u8 verity_salt[MINIOS_FS_INODE_VERITY_SALT_BYTES]{};
    u32 verity_block_size = 0;
    // 启用 fs-verity 时缓存的 Merkle 树（自然层序）；inode 销毁时释放。
    u8* verity_tree = nullptr;
    u64 verity_tree_size = 0;
    // 可选 fs-verity 内置签名（不参与文件摘要计算，按原样持久化与读取）。
    u8* verity_signature = nullptr;
    u32 verity_signature_size = 0;
    lib::Atomic<u32> refcount{1};
    Superblock* sb = nullptr;
    const InodeOps* iops = nullptr;
    const FileOps* fops = nullptr;
    void* fs_priv = nullptr;
    // AF_UNIX 路径名绑定指向监听 socket；锁保护发布、连接取引用与关闭解绑。
    void* unix_socket = nullptr;
    sync::IrqSpinLock socket_lock;
    detail::XattrSet* xattrs = nullptr;
    // 只读权限检查也读取 ACL，故锁对象允许在 const 接口中串行化访问。
    mutable sync::IrqSpinLock xattr_lock;

    ~Inode();

    // 普通缓存文件按 mutation_lock → io_lock → writeback_lock → 后端锁的顺序进入。
    // 淘汰路径不获取 io_lock，避免在分配新页时重入。
    sync::IrqSpinLock links_lock;
    sync::IrqSpinLock mutation_lock;  // 写入、截断与追加时的读取到替换互斥。
    sync::IrqSpinLock io_lock;
    sync::IrqSpinLock writeback_lock;
    u64 writeback_error = 0;   // 页缓存锁保护，保留最近一次失败的序号，成功重试不清除。
    u64 cache_generation = 0;  // 由页缓存锁保护。失效时递增，禁止发布旧读结果。
    // Lazy identity for eviction history, cleared on cache invalidation.
    // Protected by the page cache lock; never derived from an inode address.
    u64 cache_shadow_id = 0;

    // Embedded Page Cache list head for this inode (AddressSpace)
    lib::ListHead cached_pages{};
#ifdef MINIOS_FS_PAGE_CACHE_RADIX_TREE_ENABLED
    // Optional O(log n) page-index lookup plugin; the list remains the
    // traversal and lifetime owner for invalidation and writeback.
    lib::RadixTree<CachedPage> page_cache_tree{};
#endif

    void init_lists() { this->cached_pages.init(); }
};

// Layer 2: Dentry (path component node cached in Dcache with SeqLock for
// RCU-walk!)
struct Dentry {
    char name[abi::MINIOS_ABI_FILE_NAME_BYTES]{};
    Dentry* parent = nullptr;                   // 与 name 一起由 VFS 路径读区保护，不能凭句柄在读区外解引用。
    lib::Atomic<Inode*> inode{nullptr};         // nullptr => Negative Dentry!
    lib::Atomic<Superblock*> mounted{nullptr};  // Non-null if another FS is mounted here
    sync::SeqLock d_seq;
    sync::IrqSpinLock lifetime_lock;  // 串行化打开取引用和删除最后一个名字。
    lib::Atomic<Dentry*> hash_next{nullptr};
    lib::Atomic<u32> pins{0};        // 路径句柄和缓存的子目录项各占一个。
    Superblock* owner_sb = nullptr;  // 发布后固定，独立于可被替换的 inode。
    lib::Atomic<u64> namespace_version{0};
    // Uncached terminal magic-link targets own one external inode reference.
    // Immutable after publication, freed by the last DentryRef.
    bool transient = false;
    bool mount_root = false;
    bool mount_root_permanent = false;
    u32 mount_pin_count = 0;
    lib::ListHead negative_link{};
    void init_lists() { this->negative_link.init(); }
};

// 名字的生存期与 inode 独立。只从受保护的缓存指针或已有句柄构造，复制和析构不分配。
// 引用归零后允许淘汰负目录项。访问可变 inode 仍须持有目录项锁或独立的 inode 引用。
class DentryRef {
public:
    DentryRef() = default;
    DentryRef(decltype(nullptr)) {}
    explicit DentryRef(Dentry* entry);
    DentryRef(const DentryRef& other) : DentryRef(other.get()) {}
    DentryRef& operator=(DentryRef other);
    ~DentryRef();
    explicit operator bool() const { return this->entry_ != nullptr; }
    bool operator==(const Dentry* other) const { return this->entry_ == other; }
    Dentry* get() const { return this->entry_; }
    Dentry* operator->() const { return this->entry_; }

private:
    Dentry* entry_ = nullptr;
};

struct DirectorySnapshot {
    DirEntryInfo* entries = nullptr;
    usize count = 0;
};

enum class WritePlacement : u8 {
    MINIOS_FS_WRITE_PLACEMENT_DEFAULT,
    MINIOS_FS_WRITE_PLACEMENT_APPEND,
    MINIOS_FS_WRITE_PLACEMENT_OFFSET,
};

// A value retained across move, namespace changes and lazy unmount. Hidden
// mounts use reserved IDs and have no user-visible mounted root.
constexpr u32 MINIOS_FS_MOUNT_NSFS_ID = 1;
constexpr u64 MINIOS_FS_MOUNT_UNIQUE_BASE = static_cast<u64>(UINT32_MAX) + 1;
struct MountIdentity {
    u32 id = 0;
    u64 root_ino = UINT64_MAX;
    [[nodiscard]] constexpr u64 unique_id() const { return this->id ? MINIOS_FS_MOUNT_UNIQUE_BASE + this->id : 0; }
};
struct LinkTarget {
    Inode* inode = nullptr;
    MountIdentity mount{};
    DentryRef path{};  // Optional original name for subsequent readlink.
};

// Layer 1: File (represents an open file description with independent offset &
// FileOps)
struct File {
    DentryRef dentry;
    MountIdentity mount{};
    DirectorySnapshot directory;
    u64 writeback_cursor = 0;  // 独立打开分别观察，dup 和 fork 共享。发布后由页缓存锁保护。
    u64 syncfs_cursor = 0;     // Independent of fsync, shared by dup and fork; guarded by the page cache lock.
    Inode* inode = nullptr;
    // 共享描述符的普通文件系统调用按块串行，包括用户复制失败时的偏移回退。
    sync::IrqSpinLock position_lock;
    u64 offset = 0;
    u32 flags = 0;
    // Regular-file writes only. The inode mutation lock protects this
    // per-request override; shared descriptor flags never include it.
    WritePlacement placement = WritePlacement::MINIOS_FS_WRITE_PLACEMENT_DEFAULT;
    [[nodiscard]] bool append_requested() const {
        if (this->placement == WritePlacement::MINIOS_FS_WRITE_PLACEMENT_DEFAULT) {
            return (this->flags & MINIOS_FS_OPEN_APPEND_MASK) != 0;
        }
        return this->placement == WritePlacement::MINIOS_FS_WRITE_PLACEMENT_APPEND;
    }
    lib::Atomic<u32> refcount{1};
    const FileOps* fops = nullptr;
    void* priv = nullptr;
    // 非拥有的 epoll 反向链。最后一个普通引用撤销后，先解除全部回调再关闭后端。
    lib::Atomic<lib::ListHead*> watchers{nullptr};
    lib::Atomic<bool> output_failed{false};  // 子进程写入失败后父进程必须丢弃暂存内容。
    // Sequential readahead window state (Topic A4)
    u64 ra_last_page = ~0ULL;
    u32 ra_window = 0;
};

// 一次 write 或 writev 的所有分块共用此对象。调用者保留文件引用，禁止跨任务传递。
// 普通文件按偏移锁、内容锁的顺序串行化整个请求。流读写可能阻塞，不持有这两把锁。
// 构造和析构本身不分配。每次 write 返回实际字节数或负错误码，后端可能分配内存。
class FileWriter {
public:
    explicit FileWriter(File& file, WritePlacement placement = WritePlacement::MINIOS_FS_WRITE_PLACEMENT_DEFAULT);
    ~FileWriter();
    FileWriter(const FileWriter&) = delete;
    FileWriter& operator=(const FileWriter&) = delete;
    [[nodiscard]] isize write(const void* data, usize bytes);

private:
    File& file_;
    bool locked_ = false;
    bool position_irq_ = false;
    bool mutation_irq_ = false;
};

// Linux 允许只读打开同时清空文件。课程原生接口要求截断时显式请求写权限。
enum class OpenPolicy : u8 { MINIOS_FS_OPEN_NATIVE_POLICY, MINIOS_FS_OPEN_LINUX_POLICY };

// Per-process File Descriptor Table (fd -> File*)
class FdTable {
public:
    static constexpr usize MINIOS_FS_FD_HARD_LIMIT = 65536;
    FdTable() = default;
    ~FdTable();
    FdTable(const FdTable&) = delete;
    FdTable& operator=(const FdTable&) = delete;
    // 非线程 CLONE_FILES 共享描述符表；exec 在表被共享时先克隆解除共享再关闭 CLOEXEC 项。
    void retain();
    void release();
    [[nodiscard]] bool shared() const;
    // 软限制只约束新编号。降低限制不关闭现有描述符，越界请求失败并保留原值。
    bool set_limit(usize limit);
    usize limit();
    // Allocated descriptor slots, including unused slots. The caller
    // holds a table reference. O(1) under the table lock, no allocation.
    [[nodiscard]] usize capacity() const;
    // 成功转移一个引用。扩容按倍增分配，失败时表和原引用不变。
    // 表锁内先扩容并选择空位，再执行可能截断文件的 open。返回新编号或负的 FileError。
    // 可能分配文件、路径与描述符数组，寻找空位最坏与软限制成正比。
    [[nodiscard]] i32 open_fd(const char* path, u32 flags, i32 minimum,
                              OpenPolicy policy = OpenPolicy::MINIOS_FS_OPEN_NATIVE_POLICY, bool close_exec = false,
                              u32 create_mode = MINIOS_FS_MODE_CREATE_DEFAULT);
    i32 alloc_fd(File* file);
    // 返回编号或负 FileError。只有成功时接管引用。alloc_fd 保留课程接口的统一 -1。
    i32 alloc_fd_from(File* file, i32 min_fd, bool close_exec = false);
    // Reserve an invisible slot across open or fork. O(limit), may grow the
    // table. On success the caller must finish exactly once on the same
    // pinned table. A negative result is a FileError and reserves nothing.
    [[nodiscard]] i32 reserve_fd(i32 minimum = 0);
    // Publish one owned reference, or cancel with nullptr. O(1), table lock,
    // no allocation. Reserved slots cannot be closed, copied or replaced.
    void finish_fd(i32 slot, File* file, bool close_exec);
    // 在表锁内选两个空位，复制编号成功后一起接管引用。回调不得休眠、缺页或再访问表。
    // 与 alloc_fd_from 同样按需扩容。失败返回负 errno，调用方仍拥有两个引用。
    using PublishPair = bool (*)(vaddr_t, const void*, usize);
    [[nodiscard]] i32 install_pair(File& reader, File& writer, bool close_exec, vaddr_t dst, PublishPair publish);
    // 表锁内 O(1) 读写单个编号的标志。不存在返回 -1，设置成功返回 0。
    i32 get_close_exec(i32 fd);
    i32 set_close_exec(i32 fd, bool value);
    // 成功换入新程序时独占描述符表，线性扫描。最后一次 put 在表锁外执行。
    void close_on_exec();
    // 与 close_on_exec 相同，但关闭每个带标志的槽前先回调，供 Linux 记录锁释放使用。
    void close_on_exec(void (*before_close)(void*, File*), void* context);
    // 借用引用，调用者须保证使用期间描述符不会被并发关闭。
    File* get(i32 fd);
    // 原子快照当前占用槽位，按编号升序写入 out（最多 capacity 项），返回总占用数。不分配。
    usize snapshot_fds(i32* out, usize capacity);
    // Visit occupied numbers in ascending order after skipping `skip` of
    // them. Returns the total before skipping. O(allocated slots), no
    // allocation. The callback runs under the table lock and must only
    // write to preallocated kernel memory; it must not re-enter the VFS.
    template<typename Visit>
    [[nodiscard]] usize visit_fds(usize skip, usize capacity, Visit visit) const {
        sync::IrqLockGuard guard(this->lock_);
        usize total = 0;
        for (usize i = 0; i < this->capacity_; ++i) {
            if (!this->files_[i].file) {
                continue;
            }
            if (total >= skip && total - skip < capacity) {
                visit(total - skip, static_cast<i32>(i));
            }
            ++total;
        }
        return total;
    }
    // 与 close 互斥，成功返回独立引用，调用者必须 file_put。越界或未占用返回空，O(1) 不分配。
    // Capture close-on-exec from the same slot on success, unchanged on failure.
    [[nodiscard]] File* acquire(i32 fd, bool* close_exec = nullptr);
    bool close(i32 fd);
    void close_all();
    FdTable* clone();
    i32 dup(i32 old_fd);
    // 同一把表锁内检查并替换。非法编号返回 -1，扩容失败返回负的内存错误，旧目标不变。
    i32 dup2(i32 old_fd, i32 new_fd, bool close_exec = false);
    // 把 file 额外引用安装到指定编号，替换时输出旧文件引用供表锁外回收。
    // 成功返回 0 并接管 file 的一个引用；失败返回负 errno，不改变旧目标。
    i32 install_fixed(File* file, i32 new_fd, bool close_exec, File*& replaced);

private:
    mutable sync::IrqSpinLock lock_;  // Synchronizes const capacity snapshots with growth.
    // 仅跳过已经确定占用的前缀，close 后可以复用低号描述符。
    usize next_fd_ = 0;
    usize limit_ = abi::MINIOS_ABI_FILE_OPEN_LIMIT;
    usize capacity_ = 0;
    struct Slot {
        File* file;
        bool close_exec;
        bool reserved;  // open_checked 期间预留编号，避免持表锁进入 VFS 查询自身描述符表。
    };
    Slot* files_ = nullptr;
    lib::Atomic<u32> refs_{1};
    i32 find_slot_locked(usize minimum);
    bool grow_locked(usize fd);
};
void fd_table_get(FdTable* table);
void fd_table_put(FdTable* table);

constexpr usize MINIOS_FS_DCACHE_NEGATIVE_LIMIT = 128;
struct DcacheStats {
    u64 negative_entries;
    u64 evictions;
    u64 rcu_hits;
    u64 ref_hits;
    u64 misses;
    u64 negative_hits;
};

// ---------------------------------------------------------------------------
// Generic Page-Cache-backed FileOps (shared by filesystems using Page Cache)
// ---------------------------------------------------------------------------
extern const FileOps MINIOS_FS_CACHE_FILE_OPS;

// ---------------------------------------------------------------------------
// Core VFS API
// ---------------------------------------------------------------------------

void init();  // Initializes Page Cache, Dcache, root tmpfs, /proc, /mnt
              // (minifs), /overlay

bool mount(const char* mountpoint, Superblock* sb);
// 挂载命名空间独立持有挂载表。source 为空表示复制初始挂载表。
MountTable* clone_mount_table(MountTable* source);
MountTable* create_private_mount_table(Dentry* root);
void destroy_mount_table(MountTable* table);
// 用户挂载/卸载当前任务挂载表中的 tmpfs；失败返回负 FileError。
FileError mount_filesystem(const char* source, const char* target, const char* fs_type, u64 flags, const char* data);
FileError unmount_filesystem(const char* target, u32 flags);
Dentry* root_dentry();

// 路径解析成功返回持有引用的名字。查找失败返回空，允许负项时仅最后一级可以不存在。
// 可选错误码只在失败时写入，调用者必须区分缺失和内存或后端出错。
DentryRef path_lookup(const char* path, bool allow_negative = false, FileError* failure = nullptr,
                      bool follow_final = true);

// 借用路径，成功由调用方 close，失败提供负错误码。锁和分配开销随路径及后端变化。
[[nodiscard]] File* open_checked(const char* path, u32 flags, FileError& error,
                                 OpenPolicy policy = OpenPolicy::MINIOS_FS_OPEN_NATIVE_POLICY,
                                 u32 create_mode = MINIOS_FS_MODE_CREATE_DEFAULT);
File* open(const char* path, u32 flags = MINIOS_FS_OPEN_RDONLY_MODE);
// 成功时返回一个独占的文件引用，最终由 close 回调回收 priv。分配失败返回空，priv 仍归调用者。
[[nodiscard]] File* create_anon_file(InodeType type, const FileOps* fops, void* priv);
// 调用者先持有有效引用。get 为 O(1)，最后一次 put 可能等待 RCU 和回收磁盘块。
// 空指针无操作。在目录树和打开文件以外，文件映射和异步 I/O 也必须持有引用。
// 与 path_lookup 同样遍历路径，缓存未命中可能分配。成功返回一个
// 独立引用，调用者用 inode_put_ref 释放。不存在或后端失败时返回空。
// Optionally capture the reached mount in the same path walk, including
// bind aliases, symlinks and '..'. No mount reference escapes the path lock.
[[nodiscard]] Inode* lookup_inode(const char* path, FileError* failure = nullptr, bool follow_final = true,
                                  MountIdentity* location = nullptr);
void inode_get_ref(Inode* inode);
void inode_put_ref(Inode* inode);
void mark_mount_root(Dentry* dentry);
void pin_mount_root(Dentry* dentry);
void unpin_mount_root(Dentry* dentry);
void superblock_retain_user(Superblock* sb);
void superblock_release_user(Superblock* sb);
// Caller holds a live inode reference, including after lazy unmount.
// Returns a value snapshot or a backend error. No allocation or I/O;
// O(overlay depth + block groups), may take the MiniFS metadata lock.
[[nodiscard]] FileError filesystem_stats(const Inode& inode, FilesystemStats& out);
[[nodiscard]] bool mount_readonly(const Inode& inode);
[[nodiscard]] bool mount_noexec(const Inode& inode);
[[nodiscard]] bool mount_nosuid(const Inode& inode);
[[nodiscard]] bool mount_nosymfollow(const Inode& inode);
// 在安全的系统调用上下文回收已脱离挂载表且无外部持有者的独立挂载树。
void reap_detached_mounts();
void file_get(File* f);
void file_put(File* f);

isize read(File* file, void* buf, usize len);
isize write(File* file, const void* buf, usize len);
// Pinned regular inode from a writable file. Serializes changes with
// truncate and write. Returns a FileError; allocation failures can retain
// completed blocks. Cost scales with allocated blocks and mapped aliases.
// Storage comes from the backend, no file offset is read or changed.
[[nodiscard]] FileError allocate_range(Inode& inode, RangeOperation operation, u64 start, u64 end);
// 尝试写回并报告自打开或上次同步以来本文件的写回失败。多个历史失败合并报告一次。
// 重试已成功仍可能返回 false。再次同步成功表明没有新的失败。调用者须持有文件引用。
bool fsync(File* file);
/// Synchronize the filesystem of a pinned file, including directory handles.
/// May block. Snapshot cost O(cached pages), one pointer per pending page.
/// Return an I/O error once per description or ENOMEM before consuming errors.
[[nodiscard]] FileError syncfs(File& file);
// 借用两个普通文件句柄。源从头读取，保持原偏移，目标须可写且与源不同。
// 追加要求独占目标句柄，目标 inode 上的 VFS 写入由实现串行化。
// 耗时及暂存空间与数据量成正比，提交前失败保留目标。SYNC_PENDING 表示已发布，只重试同步。
[[nodiscard]] abi::PublishResult replace_contents(File* source, File* destination, bool append = false);
// 仅供后端发布暂存内容。stage 必须是独占的无名 tmpfs 文件，成功后可消耗其页索引。
// 目录项和内容一起发布。失败返回空，成功由调用者 close。
[[nodiscard]] File* create_from_stage(const char* path, Inode* stage);
// 新目标先暂存再独占创建。提交前失败不创建名字，已发布但同步失败返回 SYNC_PENDING，禁止再次追加。
[[nodiscard]] abi::PublishResult copy_to_path(File* source, const char* path, bool append = false);
// 创建无目录项的可读写 tmpfs 文件。失败返回空，调用方 close 时释放暂存空间。
[[nodiscard]] File* open_temporary();
// Borrow a pinned System V tmpfs inode. Count each resident logical offset
// once across the cache and backing index, up to one 64-bit mask. Holds the
// tmpfs data lock then cache lock; O(segment pages), no allocation or I/O.
[[nodiscard]] usize shm_resident_pages(const Inode& inode);
void close(File* file);

bool mkdir(const char* path);
bool mkdir_mode(const char* path, u32 mode);
[[nodiscard]] FileError make_directory(const char* path, u32 mode);
// 限同一挂载，路径为已终止的绝对路径。expected 非空时只移动该对象且不接受自身别名。
// 路径查找可能分配目录项。改名独占路径遍历，成本为目录扫描、CPU 槽同步及后端元数据提交。
// 失败保持两个名字，成功后被覆盖的对象仍由旧描述符持有。已提交的日志允许延迟写回。
[[nodiscard]] FileError rename(const char* source, const char* destination, bool no_replace = false,
                               const Inode* expected = nullptr);
[[nodiscard]] abi::RenameResult rename_matching(const char* source, const char* destination, const Inode& expected);
// 创建符号链接。父目录必须可写且可搜索，末尾名字必须不存在。
bool symlink(const char* target, const char* path);
[[nodiscard]] FileError create_symlink(const char* target, const char* path);
// 创建 socket 类型文件节点并返回独立 inode 引用；失败不发布名字。
[[nodiscard]] FileError create_socket_node(const char* path, Inode*& out);
// 读取符号链接本身，不跟随最后一级；返回写入 out 的字节数或负错误码。
isize readlink(const char* path, char* out, usize capacity);
// 查询当前目录项对应的绝对路径，用于 dirfd 相对路径与 getcwd。
// A nonzero preferred ID disambiguates bind aliases visible in the current
// table. If absent, use the visible dentry path. No allocation or user access.
[[nodiscard]] bool get_dentry_path(const Dentry* entry, char* out, usize capacity, u32 preferred_id = 0);
// 当前凭据是否可以访问 inode；mask 使用 POSIX R/W/X 位。
[[nodiscard]] bool access_allowed(const Inode& inode, u32 permission_mask);
// 删除路径项，directory 为真时只允许目录；失败返回负 FileError。
[[nodiscard]] FileError unlink_path(const char* path, bool directory, const Inode* expected = nullptr);
bool unlink(const char* path);
// 同一目录项锁内确认名字仍指向持有引用的 expected 再删除。失败不删除同名替代文件。
[[nodiscard]] bool unlink_matching(const char* path, const Inode& expected);
// 当前任务凭据下的权限检查。内核任务没有 Process 时视为 root；供 VFS 与 Linux ABI 复用。
[[nodiscard]] bool permission_allowed(const Inode& inode, u32 permission_mask);
// 修改权限和所有者。普通用户只能修改自己文件的权限，只有 root 能修改所有者。
[[nodiscard]] bool change_mode(Inode* inode, u32 mode);
// 扩展属性接口返回字节数或负 errno。允许的命名空间与权限规则见各实现注释。
[[nodiscard]] i64 get_xattr(Inode& inode, const char* name, void* out, usize capacity);
[[nodiscard]] i64 set_xattr(Inode* inode, const char* name, const void* value, usize size, u32 flags);
[[nodiscard]] i64 remove_xattr(Inode* inode, const char* name);
[[nodiscard]] i64 list_xattrs(Inode& inode, char* out, usize capacity);
// 从后端读取的 4 KiB 编码块恢复扩展属性，仅供挂载和 inode 缓存装载调用。
[[nodiscard]] bool load_xattr_block(Inode* inode, const u8* data, usize length);
// 文件系统内部隐藏 xattr：绕开用户权限与命名空间转换，不在用户 list/get 中出现。
[[nodiscard]] bool set_internal_xattr(Inode* inode, const char* name, const void* value, usize size);
[[nodiscard]] i64 get_internal_xattr(const Inode& inode, const char* name, void* out, usize capacity);
// 在分层文件系统与后备 inode 之间复制扩展属性，按双方 superblock 用户命名空间转换 capability rootid。
[[nodiscard]] bool copy_inode_xattrs(Inode& source, Inode& target);
// 将按 source_ns 编码的扩展属性块替换到 target；无法映射的 capability 返回 false。
[[nodiscard]] bool replace_inode_xattrs(Inode& target, const u8* data, usize length,
                                        const proc::userns::UserNamespace* source_ns);
// 读取并解析 security.capability；缺失或格式无效返回 false。
[[nodiscard]] bool read_file_capabilities(Inode& inode, detail::FileCapabilities& out);
[[nodiscard]] u64 current_time_ns();
void inode_touch_read(Inode* inode);
void inode_touch_write(Inode* inode);
void inode_touch_change(Inode* inode);
// 设置 atime/mtime 为纳秒值，并刷新 ctime。权限检查由调用者完成。
[[nodiscard]] bool change_times(Inode* inode, u64 atime_ns, u64 mtime_ns);
[[nodiscard]] bool change_owner(Inode* inode, u32 uid, u32 gid);
// 借用两个活动 inode，按实际后备对象识别别名。一次只固定一个后备对象，不分配。
[[nodiscard]] bool same_file(Inode& left, Inode& right);
// 查询当前可见长度。借用活动 inode，在持有后备引用期间取值，不分配。
// 调用者不能持有 io_lock。分层视图的 size 字段只记录上次本层操作观察到的值。
[[nodiscard]] u64 file_size(Inode& inode);
// 用于命令执行前的检查。逐个固定目录项，可能分配路径和缓存对象。失败或别名均返回 false。
// 只检查当前命名空间，不保留名字。删除仍需 unlink_matching 在锁内复核。
[[nodiscard]] bool distinct_targets(const char* first, const char* second);
bool link(const char* old_path, const char* new_path, bool follow = true);
[[nodiscard]] FileError create_link(const char* old_path, const char* new_path, bool follow = true);
// Linux name_to_handle_at/open_by_handle_at 的文件系统层实现。
// The mount ID output occupies four bytes by default or eight for unique IDs,
// including when the supplied handle buffer is too small.
[[nodiscard]] i64 name_to_handle_at_path(const char* path, bool follow, u64 handle_user, u64 mount_id_user,
                                         bool unique = false);
[[nodiscard]] i64 name_to_handle_at_file(File& file, u64 handle_user, u64 mount_id_user, bool unique = false);
[[nodiscard]] i64 open_by_handle_at_file(File* mount_file, u64 handle_user, u32 flags, bool& close_exec, File*& out);
// 共享句柄的调用者持有 position_lock。首次读取按目录大小分配并保存快照，失败不移动游标。
// 快照借用到 seek 回到开头或最后一次关闭为止。后续调用为常数时间。
[[nodiscard]] FileError snapshot_directory(File& file);
// 由实现串行化位置更新。目录仅支持绝对位置，定位到零时释放快照。失败返回负数。
[[nodiscard]] i64 seek(File* file, i64 offset, i32 whence);
// 路径接口只读取单批数据。未找到或读取失败返回负数，末尾返回零。
isize readdir(const char* path, DirEntryInfo* out, usize max_entries, usize skip = 0);

// Kernel global FdTable (used by kernel tests, epoll, io_uring, shell)
FdTable& kernel_fd_table();
enum class NamespaceFileKind : u8 {
    MINIOS_FS_NAMESPACE_USER_KIND = 0,
    MINIOS_FS_NAMESPACE_PID_KIND = 1,
    MINIOS_FS_NAMESPACE_PID_FOR_CHILDREN_KIND = 2,
    MINIOS_FS_NAMESPACE_MNT_KIND = 3,
    MINIOS_FS_NAMESPACE_UTS_KIND = 4,
    MINIOS_FS_NAMESPACE_IPC_KIND = 5,
    MINIOS_FS_NAMESPACE_NET_KIND = 6,
    MINIOS_FS_NAMESPACE_TIME_KIND = 7,
    MINIOS_FS_NAMESPACE_TIME_FOR_CHILDREN_KIND = 8,
    MINIOS_FS_NAMESPACE_CGROUP_KIND = 9,
};
// Borrow a pinned pidfd. Allocate the anonymous file outside the registry,
// then authorize and pin a namespace under it. O(tasks), returns one file
// reference or null with a negative Linux error.
[[nodiscard]] File* create_pidfd_namespace_file(const File& pidfd, NamespaceFileKind kind, i64& error);
// Caller pins the namespace. Allocate an independent read-only file and
// retain the namespace until close. O(1), null on allocation failure.
// The initial user namespace is represented by null; PID requires a pointer.
[[nodiscard]] File* create_user_namespace_file(proc::userns::UserNamespace* ns);
[[nodiscard]] File* create_pid_namespace_file(proc::PidNamespace* ns);
[[nodiscard]] File* create_mount_namespace_file(proc::MountNamespace& ns);
// Borrow one selection while the caller pins the file. A null result means
// an unrelated file, an empty selection the initial user namespace. O(1),
// immutable after publication, no allocation or locking.
[[nodiscard]] const proc::container::CloneNamespaces* namespace_from_file(const File& file);
// 识别 cgroup2 目录 fd 并返回其所属 cgroup；借用指针，调用者持有文件引用。
[[nodiscard]] bool cgroup_from_file(File& file, proc::Cgroup*& group);
// CPU 0 timer callback, IRQ-safe. Scans a bounded set of armed descriptions
// and wakes their subscribers, without allocating or retaining file pointers.
void cgroup_pressure_tick();

DcacheStats dcache_stats();
usize list_mounts(char* buf, usize cap);
// Borrow a pinned namespace and count mounts other than its root under the
// mount table lock. O(1), no allocation.
[[nodiscard]] u32 namespace_mount_count(const proc::MountNamespace& ns);
constexpr usize MINIOS_FS_VFS_MOUNT_LIMIT = 16;
struct MountIdList {
    u64 ids[MINIOS_FS_VFS_MOUNT_LIMIT]{};
    usize count = 0;
};
constexpr usize MINIOS_FS_MOUNT_OPTIONS_BYTES = 256;
struct MountText {
    char type[sizeof(Superblock::fs_type)]{};
    char root[abi::MINIOS_ABI_FILE_PATH_BYTES]{};
    char point[abi::MINIOS_ABI_FILE_PATH_BYTES]{};
    char options[MINIOS_FS_MOUNT_OPTIONS_BYTES]{};
};
struct MountDetails {
    u32 id = 0;
    u32 parent_id = 0;
    u32 magic = 0;
    u32 device_minor = 0;
    u64 flags = 0;
    u64 propagation = 0;
    u32 peer_group = 0;
    u32 master_group = 0;
    u32 propagate_from = 0;
};
// Copy one mount's metadata and optional strings while holding its table
// lock. Caller pins ns and supplies off-stack text storage. False for an
// unknown unique ID. O(mounts + text length), no allocation or user access.
[[nodiscard]] bool mount_details(const proc::MountNamespace& ns, u64 unique_id, MountDetails& out, MountText* text);
// Borrow a pinned namespace. A UINT64_MAX parent includes the root, other
// IDs select strict descendants. The exclusive cursor need not still exist.
// O(mounts squared), bounded storage, no allocation or user access. False
// for an unknown parent. Each call observes a single mount table version.
[[nodiscard]] bool list_mount_ids(const proc::MountNamespace& ns, u64 parent, u64 cursor, bool reverse,
                                  MountIdList& out);
// Caller pins the namespace (null selects the root). Format under the
// mount table lock without allocation. O(mounts + text length).
// Return bytes written, bounded by the buffer.
usize list_namespace_mounts(const proc::MountNamespace* ns, char* buf, usize cap, bool detailed);

// Built-in filesystem factories
enum class TmpfsHugePolicy : u8 {
    MINIOS_FS_TMPFS_HUGE_NEVER = 0,
    MINIOS_FS_TMPFS_HUGE_ALWAYS = 1,
    MINIOS_FS_TMPFS_HUGE_WITHIN_SIZE = 2,
    MINIOS_FS_TMPFS_HUGE_ADVISE = 3,
};

enum class TmpfsMpolPolicy : u8 {
    MINIOS_FS_TMPFS_MPOL_DEFAULT = 0,
    MINIOS_FS_TMPFS_MPOL_LOCAL = 1,
    MINIOS_FS_TMPFS_MPOL_PREFER = 2,
    MINIOS_FS_TMPFS_MPOL_BIND = 3,
    MINIOS_FS_TMPFS_MPOL_INTERLEAVE = 4,
};

struct TmpfsMountConfig {
    const char* fs_type = "tmpfs";
    u32 mode = MINIOS_FS_MODE_DIRECTORY_DEFAULT;
    u32 uid = 0;
    u32 gid = 0;
    bool has_uid = false;
    bool has_gid = false;
    u32 max_inodes = 0;
    u64 max_pages = 0;
    // hugetlbfs counts whole 2 MiB blocks. Explicit zero is a valid cap.
    u64 max_huge_pages = UINT64_MAX;
    u64 min_huge_pages = UINT64_MAX;
    bool noswap = false;
    TmpfsHugePolicy huge_policy = TmpfsHugePolicy::MINIOS_FS_TMPFS_HUGE_NEVER;
    TmpfsMpolPolicy mpol_policy = TmpfsMpolPolicy::MINIOS_FS_TMPFS_MPOL_DEFAULT;
};
Superblock* create_tmpfs(proc::userns::UserNamespace* owner = nullptr, const TmpfsMountConfig* config = nullptr);
struct TmpfsHugeStats {
    u64 active_blocks = 0;
    u64 total_allocations = 0;
    u64 fallback_allocations = 0;
};
TmpfsHugeStats get_tmpfs_huge_stats();
// 私有 OverlayFS 上层的逻辑路径。只有后端访问时才相对于当前容器的 tmpfs 解析。
constexpr char MINIOS_FS_PRIVATE_UPPER_PATH[] = "/upper";
// 最后一个挂载命名空间持有者关闭文件后调用。回收全部私有名字、缓存和文件数据。
// 无新分配，等待 RCU 宽限期。允许 view 为空以回滚初始化。
void release_private_mount(Dentry* view, Superblock* upper);
Superblock* create_procfs();
Superblock* create_devfs();
Superblock* create_minifs(bool format_if_needed = true);
// 后备挂载的生存期必须覆盖联合视图，容器私有上层由调用者提供。
Superblock* create_overlayfs(const char* lower_path, const char* upper_path, Superblock* private_upper = nullptr,
                             proc::userns::UserNamespace* owner = nullptr, const OverlayCreateOptions& options = {});
// 多下层联合视图：lower_paths[0] 优先级最高，层数不超过 MINIOS_FS_OVERLAY_LOWER_LIMIT。
Superblock* create_overlayfs(const char* const* lower_paths, usize lower_count, const char* upper_path,
                             Superblock* private_upper = nullptr, proc::userns::UserNamespace* owner = nullptr,
                             const OverlayCreateOptions& options = {}, const char* work_path = nullptr,
                             const char* mount_path = nullptr);
// 创建以 root 为视图根的 cgroup2 挂载 superblock；调用者持有挂载表引用。
Superblock* create_cgroupfs(proc::Cgroup* root, proc::userns::UserNamespace* owner = nullptr);

using MiniFsStats = abi::UserMiniFsStats;
bool get_minifs_stats(MiniFsStats& out);

}  // namespace fs
