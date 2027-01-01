#pragma once

#include <lib/atomic.hpp>
#include <lib/types.hpp>

namespace sched {
struct Credentials;
}

namespace proc::userns {

constexpr u32 MINIOS_PROC_USERNS_OVERFLOW_ID = 65534;
constexpr u32 MINIOS_PROC_USERNS_ROOT_MAP_LENGTH = 0xFFFFFFFFU;
constexpr usize MINIOS_PROC_USERNS_MAP_EXTENT_LIMIT = 8;
constexpr usize MINIOS_PROC_USERNS_MAP_WRITE_LIMIT = 512;
constexpr u64 MINIOS_PROC_USERNS_CAP_KILL = 1ULL << 5;
constexpr u64 MINIOS_PROC_USERNS_CAP_NET_ADMIN = 1ULL << 12;
constexpr u64 MINIOS_PROC_USERNS_CAP_IPC_LOCK = 1ULL << 14;
constexpr u64 MINIOS_PROC_USERNS_CAP_IPC_OWNER = 1ULL << 15;
constexpr u64 MINIOS_PROC_USERNS_CAP_SYS_CHROOT = 1ULL << 18;
constexpr u64 MINIOS_PROC_USERNS_CAP_SYS_PTRACE = 1ULL << 19;
constexpr u64 MINIOS_PROC_USERNS_CAP_SYS_ADMIN = 1ULL << 21;
constexpr u64 MINIOS_PROC_USERNS_CAP_SYS_NICE = 1ULL << 23;
constexpr u64 MINIOS_PROC_USERNS_CAP_SETUID = 1ULL << 7;
constexpr u64 MINIOS_PROC_USERNS_CAP_SETGID = 1ULL << 6;
constexpr u64 MINIOS_PROC_USERNS_CAP_SYS_RESOURCE = 1ULL << 24;
constexpr u64 MINIOS_PROC_USERNS_CAP_SYS_TIME = 1ULL << 25;
constexpr u64 MINIOS_PROC_USERNS_CAP_SETFCAP = 1ULL << 31;
constexpr u64 MINIOS_PROC_USERNS_CAP_CHECKPOINT_RESTORE = 1ULL << 40;
constexpr u64 MINIOS_PROC_USERNS_ROOT_ID = 4026531837ULL;

enum class MapKind : u8 { MINIOS_PROC_USERNS_UID_MAP_KIND, MINIOS_PROC_USERNS_GID_MAP_KIND };

struct IdExtent {
    u32 inside = 0;
    u32 outside = 0;  // 内核全局 ID；读取父命名空间视图时再转换。
    u32 count = 0;
};

struct IdMap {
    IdExtent extents[MINIOS_PROC_USERNS_MAP_EXTENT_LIMIT]{};
    lib::Atomic<u32> count{0};
};

// nullptr 表示初始用户命名空间（身份映射，不可写）。子命名空间保存父指针和已安装映射。
struct UserNamespace {
    lib::Atomic<u32> refs{1};
    UserNamespace* parent = nullptr;
    char name[32]{};
    u32 level = 0;
    u64 id = 0;
    u32 owner_uid = 0;
    u32 owner_gid = 0;
    u64 parent_memlock_bytes = 0;
    bool parent_could_setfcap = false;
    lib::Atomic<bool> setgroups_allowed{true};
    IdMap uid_map{};
    IdMap gid_map{};
};

// 创建并接管一个引用；parent 非空时也持有父命名空间引用。失败返回空。
UserNamespace* create(UserNamespace* parent, u32 owner_uid, u32 owner_gid, bool parent_could_setfcap,
                      u64 parent_memlock_bytes);
void get(UserNamespace* ns);
void put(UserNamespace* ns);
u64 id(const UserNamespace* ns);

// 命名空间内 ID 与内核全局 ID 的转换。root 命名空间身份映射。
bool to_kernel(const UserNamespace* ns, u32 id, MapKind kind, u32& out);
bool from_kernel(const UserNamespace* ns, u32 id, MapKind kind, u32& out);
u32 from_kernel_or_overflow(const UserNamespace* ns, u32 id, MapKind kind);

// 读取 /proc/<pid>/{uid_map,gid_map,setgroups}。返回写入字节数，容量含结尾零。
usize format_id_map(const UserNamespace* ns, MapKind kind, char* out, usize capacity);
usize format_setgroups(const UserNamespace* ns, char* out, usize capacity);

// 写入映射，成功返回 0，失败返回负 errno。映射只能成功写入一次。
i64 write_uid_map(UserNamespace* target, const sched::Credentials& writer, const char* text, usize length);
i64 write_gid_map(UserNamespace* target, const sched::Credentials& writer, const char* text, usize length);
i64 write_setgroups(UserNamespace* target, const sched::Credentials& writer, const char* text, usize length);

// Borrow the calling thread's credentials or a locked peer's credentials.
// O(namespace depth), no allocation or locking.
bool capable(const sched::Credentials& cred, const UserNamespace* target, u64 capability);
bool setgroups_allowed(const UserNamespace* ns);
// ancestor 为空表示初始用户命名空间，它是所有命名空间的祖先。
bool in_userns(const UserNamespace* ancestor, const UserNamespace* descendant);

}  // namespace proc::userns
