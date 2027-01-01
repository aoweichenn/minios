#pragma once

#include <lib/types.hpp>

namespace lib {
struct Pkcs7Certificate;
}

namespace sched {
struct Process;
struct Task;
}  // namespace sched

namespace fs {

constexpr i64 MINIOS_FS_KEYRING_SPEC_THREAD = -1;
constexpr i64 MINIOS_FS_KEYRING_SPEC_PROCESS = -2;
constexpr i64 MINIOS_FS_KEYRING_SPEC_SESSION = -3;
constexpr i64 MINIOS_FS_KEYRING_SPEC_USER = -4;
constexpr i64 MINIOS_FS_KEYRING_SPEC_USER_SESSION = -5;
constexpr i64 MINIOS_FS_KEYRING_SPEC_REQKEY_AUTH = -7;
constexpr i64 MINIOS_FS_KEYRING_SPEC_REQUESTOR = -8;
constexpr i64 MINIOS_FS_KEYRING_SPEC_FS_VERITY = -11;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_NO_CHANGE = -1;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_DEFAULT = 0;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_THREAD = 1;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_PROCESS = 2;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_SESSION = 3;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_USER = 4;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_USER_SESSION = 5;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_GROUP = 6;
constexpr i64 MINIOS_FS_KEYRING_REQKEY_DEFL_REQUESTOR = 7;
constexpr u32 MINIOS_FS_KEYRING_FS_VERITY_SERIAL = 0x40000000U;
constexpr usize MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES = 2048;
constexpr usize MINIOS_FS_KEYRING_DESC_MAX_BYTES = 64;
// CAPABILITIES | PERSISTENT_KEYRINGS | PUBLIC_KEY | INVALIDATE | RESTRICT_KEYRING | MOVE
constexpr u32 MINIOS_FS_KEYRING_CAPABILITY_FLAGS0_VALUE = 0x01U | 0x02U | 0x08U | 0x20U | 0x40U | 0x80U;
constexpr u32 MINIOS_FS_KEYRING_CAPABILITY_FLAGS1_VALUE = 0x04U;  // KEYCTL_CAPS1_NOTIFICATIONS
constexpr usize MINIOS_FS_KEYRING_CAPS_BYTES = 2;

struct WatchQueue;
// Caller pins the pipe for registration. One tag per key and queue; -1
// removes it. Requires VIEW. Bounded scan, no allocation, negative errno
// on failure. Last pipe close detaches all registrations before freeing it.
[[nodiscard]] i64 keyring_watch(sched::Task& task, i64 key_id, WatchQueue& queue, i32 tag);
// Snapshot one searchable asymmetric certificate into caller-owned storage.
// The key lock covers lookup and copy only, never the public-key operation.
// No allocation. Returns the byte count or a negative errno.
[[nodiscard]] i64 keyring_certificate(sched::Task& task, i32 key_id, u8 (&out)[MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES]);

// 添加 keyring/asymmetric/user 类型的键到目标密钥环。任务凭据用于权限检查。
i64 keyring_add_key(sched::Task& task, const char* type, const char* description, const u8* payload, usize payload_size,
                    i64 ring_id);
// 解析负值特殊密钥环或已有序列号；create 为真时按需建立特殊密钥环。
i64 keyring_get_keyring_id(sched::Task& task, i64 id, bool create);
// 获取/创建指定 UID 的持久密钥环并链接到 destination_ring，每次成功访问重置过期时间。
i64 keyring_get_persistent(sched::Task& task, u32 uid, i64 destination_ring);
// 加入指定名称（空指针或空串为匿名）的会话密钥环。
i64 keyring_join_session(sched::Task& task, const char* name);
// 查询密钥安全标签所需的验证与长度（无 LSM 时标签为单个 NUL 字节）。
i64 keyring_get_security(sched::Task& task, i64 key_id);
// 将调用者当前会话密钥环安排到父进程在下次返回用户态前生效。
i64 keyring_session_to_parent(sched::Task& task);
void keyring_apply_pending_session(sched::Process& process);
i64 keyring_describe(sched::Task& task, i64 key_id, char* out, usize capacity);
i64 keyring_read(sched::Task& task, i64 key_id, u8* out, usize capacity, usize& required);
i64 keyring_search(sched::Task& task, i64 ring_id, const char* type, const char* description);
i64 keyring_request_key(sched::Task& task, const char* type, const char* description, const char* callout_info,
                        i64 destination_ring);
i64 keyring_assume_authority(sched::Task& task, i64 key_id);
i64 keyring_instantiate(sched::Task& task, i64 key_id, const u8* payload, usize payload_size, i64 ring_id);
i64 keyring_reject(sched::Task& task, i64 key_id, u32 timeout, u32 error, i64 ring_id);
i64 keyring_set_reqkey_keyring(sched::Task& task, i64 defl);
i64 keyring_update(sched::Task& task, i64 key_id, const u8* payload, usize payload_size);
i64 keyring_revoke(sched::Task& task, i64 key_id);
i64 keyring_invalidate(sched::Task& task, i64 key_id);
i64 keyring_clear(sched::Task& task, i64 ring_id);
i64 keyring_unlink(sched::Task& task, i64 key_id, i64 ring_id);
i64 keyring_link(sched::Task& task, i64 key_id, i64 ring_id);
i64 keyring_restrict(sched::Task& task, i64 ring_id);
i64 keyring_setperm(sched::Task& task, i64 key_id, u32 perm);
i64 keyring_chown(sched::Task& task, i64 key_id, i64 uid, i64 gid);
i64 keyring_set_timeout(sched::Task& task, i64 key_id, i64 seconds);
i64 keyring_move(sched::Task& task, i64 key_id, i64 from_ring, i64 to_ring, u32 flags);
i64 keyring_capabilities(u8* out, usize capacity, usize& required);
// 内核内部自检接口：向 .fs-verity 密钥环添加证书或清空证书（不经过任务凭据）。
i64 keyring_verity_add_cert(const char* description, const u8* cert, usize cert_size);
i64 keyring_verity_clear();
// 将 .fs-verity 中有效的非吊销未过期证书复制到调用者缓冲，供 PKCS#7 验证快照使用。
i64 keyring_collect_verity_certs(u8* der_scratch, usize scratch_capacity, lib::Pkcs7Certificate* certs,
                                 usize cert_capacity, usize& count);

// 为内核启动的用户态 helper 进程设置初始会话密钥环（不复制父进程密钥环）。
[[nodiscard]] bool keyring_attach_initial_session(sched::Process& process, u32 serial);
// 进程 fork 时继承会话密钥环；进程销毁时释放其持有的特殊密钥环引用。
void keyring_process_forked(const sched::Process& parent, sched::Process& child);
void keyring_release_process(sched::Process& process);
void keyring_release_thread(sched::Task& task);

}  // namespace fs
