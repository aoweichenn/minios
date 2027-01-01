#include <arch/timer.hpp>
#include <fs/detail/watch_queue.hpp>
#include <fs/keyring.hpp>
#include <lib/pkcs7.hpp>
#include <lib/string.hpp>
#include <proc/usermode_helper.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sched/task.hpp>
#include <sync/spinlock.hpp>

namespace fs {
namespace {

constexpr usize MINIOS_FS_KEYRING_OBJECT_LIMIT = 24;
constexpr usize MINIOS_FS_KEYRING_MEMBER_LIMIT = 16;
constexpr usize MINIOS_FS_KEYRING_CERT_LIMIT = 8;
constexpr usize MINIOS_FS_KEYRING_USER_KEYRING_LIMIT = 8;
constexpr usize MINIOS_FS_KEYRING_DESCRIBE_LINE_BYTES = 192;
constexpr usize MINIOS_FS_KEYRING_USER_DESC_BYTES = 64;
constexpr usize MINIOS_FS_KEYRING_SEARCH_DEPTH = 8;
constexpr u32 MINIOS_FS_KEYRING_FIRST_SERIAL = 0x40000001U;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_BITS = 0x3FU;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_VALID_MASK = 0x3F3F3F3FU;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_DEFAULT_KEYRING = 0x3F3F0000U;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_DEFAULT_KEY = 0x3F010000U;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_VIEW = 1U << 0;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_READ = 1U << 1;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_WRITE = 1U << 2;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_SEARCH = 1U << 3;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_LINK = 1U << 4;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_SETATTR = 1U << 5;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_USER_SHIFT = 16;
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_GROUP_SHIFT = 8;
constexpr u32 MINIOS_FS_KEYRING_HEX_DIGITS = 8;
constexpr u32 MINIOS_FS_KEYRING_HEX_SHIFT = 4;
constexpr u32 MINIOS_FS_KEYRING_HEX_BASE = 16;
constexpr u32 MINIOS_FS_KEYRING_DECIMAL_BASE = 10;
constexpr u32 MINIOS_FS_KEYRING_U64_MAX_DIGITS = 20;
constexpr u32 MINIOS_FS_KEYRING_TICKS_PER_SECOND = arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
constexpr u64 MINIOS_FS_KEYRING_NEVER_EXPIRES = 0;
constexpr u32 MINIOS_FS_KEYRING_FLAG_MOVE_EXCL = 0x00000001U;
constexpr u8 MINIOS_FS_KEYRING_STATE_VALID = 0;
constexpr u8 MINIOS_FS_KEYRING_STATE_REVOKED = 1;
constexpr u8 MINIOS_FS_KEYRING_STATE_INVALIDATED = 2;
constexpr u8 MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION = 3;
constexpr u8 MINIOS_FS_KEYRING_STATE_NEGATIVE = 4;
constexpr i64 MINIOS_FS_KEYRING_ERR_EPERM = -1;
constexpr i64 MINIOS_FS_KEYRING_ERR_ENOENT = -2;
constexpr i64 MINIOS_FS_KEYRING_ERR_EAGAIN = -11;
constexpr i64 MINIOS_FS_KEYRING_ERR_EACCES = -13;
constexpr i64 MINIOS_FS_KEYRING_ERR_EINVAL = -22;
constexpr i64 MINIOS_FS_KEYRING_ERR_ENOSPC = -28;
constexpr i64 MINIOS_FS_KEYRING_ERR_ERANGE = -34;
constexpr i64 MINIOS_FS_KEYRING_ERR_ENAMETOOLONG = -36;
constexpr i64 MINIOS_FS_KEYRING_ERR_EBADMSG = -74;
constexpr i64 MINIOS_FS_KEYRING_ERR_EMSGSIZE = -90;
constexpr i64 MINIOS_FS_KEYRING_ERR_ENODEV = -19;
constexpr i64 MINIOS_FS_KEYRING_ERR_ENOTDIR = -20;
constexpr i64 MINIOS_FS_KEYRING_ERR_EOPNOTSUPP = -95;
constexpr i64 MINIOS_FS_KEYRING_ERR_EEXIST = -17;
constexpr i64 MINIOS_FS_KEYRING_ERR_ENOKEY = -126;
constexpr i64 MINIOS_FS_KEYRING_ERR_EKEYEXPIRED = -127;
constexpr i64 MINIOS_FS_KEYRING_ERR_EKEYREVOKED = -128;
constexpr char MINIOS_FS_KEYRING_TYPE_KEYRING[] = "keyring";
constexpr char MINIOS_FS_KEYRING_TYPE_ASYMMETRIC[] = "asymmetric";
constexpr char MINIOS_FS_KEYRING_TYPE_USER[] = "user";
constexpr char MINIOS_FS_KEYRING_TYPE_REQUEST_KEY_AUTH[] = ".request_key_auth";
constexpr char MINIOS_FS_KEYRING_REQUEST_KEY_PATH[] = "/sbin/request-key";
constexpr char MINIOS_FS_KEYRING_REQUEST_KEY_OP[] = "create";
constexpr char MINIOS_FS_KEYRING_CALLOUT_EMPTY[] = "-";
constexpr u32 MINIOS_FS_KEYRING_PERMISSION_REQUEST_KEY_AUTH = 0x0b010000U;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES = 16;
constexpr usize MINIOS_FS_KEYRING_REQUEST_KEY_ARG_COUNT = 8;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_REJECT_ERROR_MIN = 1;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_REJECT_ERROR_MAX = 4095;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTARTSYS = 512;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTARTNOINTR = 513;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTARTNOHAND = 514;
constexpr u32 MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTART_RESTARTBLOCK = 516;
constexpr usize MINIOS_FS_KEYRING_REQUEST_KEY_RING_COUNT = 5;
constexpr i64 MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND = -1000;
constexpr i64 MINIOS_FS_KEYRING_LOOKUP_UNDER_CONSTRUCTION = -1001;
constexpr char MINIOS_FS_KEYRING_FS_VERITY_DESCRIPTION[] = ".fs-verity";
constexpr char MINIOS_FS_KEYRING_DESC_SESSION[] = "_ses";
constexpr char MINIOS_FS_KEYRING_DESC_PROCESS[] = "_pid";
constexpr char MINIOS_FS_KEYRING_DESC_THREAD[] = "_tid";
constexpr char MINIOS_FS_KEYRING_DESC_USER_PREFIX[] = "_uid.";
constexpr char MINIOS_FS_KEYRING_DESC_USER_SESSION_PREFIX[] = "_uid_ses.";
constexpr char MINIOS_FS_KEYRING_DESC_PERSISTENT_PREFIX[] = "_persistent.";
constexpr u64 MINIOS_FS_KEYRING_PERSISTENT_EXPIRY_SECONDS = 3ULL * 24ULL * 3600ULL;
constexpr char MINIOS_FS_KEYRING_HEX_DIGITS_LOWER[] = "0123456789abcdef";

enum class KeyKind : u8 {
    MINIOS_FS_KEYRING_KIND_RING = 0,
    MINIOS_FS_KEYRING_KIND_ASYMMETRIC = 1,
    MINIOS_FS_KEYRING_KIND_USER = 2,
    MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH = 3,
};

struct KeyObject {
    bool used = false;
    bool permanent = false;
    bool restricted = false;
    KeyKind kind = KeyKind::MINIOS_FS_KEYRING_KIND_RING;
    u8 state = MINIOS_FS_KEYRING_STATE_VALID;
    u32 serial = 0;
    u32 uid = 0;
    u32 gid = 0;
    u32 perm = 0;
    u64 expiry_tick = 0;
    char description[MINIOS_FS_KEYRING_DESC_MAX_BYTES]{};
    u32 size = 0;
    u32 member_count = 0;
    u32 members[MINIOS_FS_KEYRING_MEMBER_LIMIT]{};
    u32 refs = 0;
    u32 request_key_target_serial = 0;
    u32 request_key_dest_serial = 0;
    u32 request_key_reject_error = 0;
    u32 request_key_requester_rings[MINIOS_FS_KEYRING_REQUEST_KEY_RING_COUNT]{};
    u8 payload[MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES]{};
};

struct UserKeyringRecord {
    bool used = false;
    u32 uid = 0;
    u32 user_serial = 0;
    u32 session_serial = 0;
    u32 persistent_serial = 0;
};

sync::IrqSpinLock g_keyring_lock;
KeyObject g_keyring_objects[MINIOS_FS_KEYRING_OBJECT_LIMIT]{};
UserKeyringRecord g_user_keyrings[MINIOS_FS_KEYRING_USER_KEYRING_LIMIT]{};
u32 g_next_keyring_serial = MINIOS_FS_KEYRING_FIRST_SERIAL;
bool g_keyring_initialized = false;

enum class KeyEvent : u8 {
    MINIOS_FS_KEYRING_NOTIFY_INSTANTIATED = 0,
    MINIOS_FS_KEYRING_NOTIFY_UPDATED = 1,
    MINIOS_FS_KEYRING_NOTIFY_LINKED = 2,
    MINIOS_FS_KEYRING_NOTIFY_UNLINKED = 3,
    MINIOS_FS_KEYRING_NOTIFY_CLEARED = 4,
    MINIOS_FS_KEYRING_NOTIFY_REVOKED = 5,
    MINIOS_FS_KEYRING_NOTIFY_INVALIDATED = 6,
    MINIOS_FS_KEYRING_NOTIFY_SETATTR = 7,
};

void notify_locked(const KeyObject& key, KeyEvent event, u32 auxiliary = 0) {
    detail::publish_key(key.serial, static_cast<u8>(event), auxiliary);
}

u64 now_ticks() {
    return arch::timer::ticks();
}

bool is_expired_locked(const KeyObject& object) {
    if (object.expiry_tick == MINIOS_FS_KEYRING_NEVER_EXPIRES) {
        return false;
    }
    return now_ticks() >= object.expiry_tick;
}

void format_serial_hex(u32 value, char out[MINIOS_FS_KEYRING_HEX_DIGITS + 1]) {
    for (u32 i = 0; i < MINIOS_FS_KEYRING_HEX_DIGITS; ++i) {
        const auto shift = (MINIOS_FS_KEYRING_HEX_DIGITS - i - 1) * MINIOS_FS_KEYRING_HEX_SHIFT;
        const auto digit = (value >> shift) & (MINIOS_FS_KEYRING_HEX_BASE - 1);
        out[i] = MINIOS_FS_KEYRING_HEX_DIGITS_LOWER[digit];
    }
    out[MINIOS_FS_KEYRING_HEX_DIGITS] = '\0';
}

i64 state_error_locked(const KeyObject& object) {
    if (object.state == MINIOS_FS_KEYRING_STATE_NEGATIVE) {
        const auto error = object.request_key_reject_error ? object.request_key_reject_error
                                                           : static_cast<u32>(-MINIOS_FS_KEYRING_ERR_ENOKEY);
        return -static_cast<i64>(error);
    }
    if (object.state == MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION) {
        return 0;
    }
    if (object.state != MINIOS_FS_KEYRING_STATE_VALID) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    if (is_expired_locked(object)) {
        return MINIOS_FS_KEYRING_ERR_EKEYEXPIRED;
    }
    return 0;
}

const char* kind_name(KeyKind kind) {
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_TYPE_KEYRING;
    }
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC) {
        return MINIOS_FS_KEYRING_TYPE_ASYMMETRIC;
    }
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH) {
        return MINIOS_FS_KEYRING_TYPE_REQUEST_KEY_AUTH;
    }
    return MINIOS_FS_KEYRING_TYPE_USER;
}

KeyKind parse_kind(const char* type) {
    if (strcmp(type, MINIOS_FS_KEYRING_TYPE_KEYRING) == 0) {
        return KeyKind::MINIOS_FS_KEYRING_KIND_RING;
    }
    if (strcmp(type, MINIOS_FS_KEYRING_TYPE_ASYMMETRIC) == 0) {
        return KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC;
    }
    return KeyKind::MINIOS_FS_KEYRING_KIND_USER;
}

bool valid_type(const char* type) {
    if (strcmp(type, MINIOS_FS_KEYRING_TYPE_KEYRING) == 0) {
        return true;
    }
    if (strcmp(type, MINIOS_FS_KEYRING_TYPE_ASYMMETRIC) == 0) {
        return true;
    }
    return strcmp(type, MINIOS_FS_KEYRING_TYPE_USER) == 0;
}

bool valid_request_key_type(const char* type) {
    return type && strcmp(type, MINIOS_FS_KEYRING_TYPE_USER) == 0;
}

void ensure_initialized_locked() {
    if (g_keyring_initialized) {
        return;
    }
    auto& ring = g_keyring_objects[0];
    ring.used = true;
    ring.permanent = true;
    ring.kind = KeyKind::MINIOS_FS_KEYRING_KIND_RING;
    ring.state = MINIOS_FS_KEYRING_STATE_VALID;
    ring.serial = MINIOS_FS_KEYRING_FS_VERITY_SERIAL;
    ring.uid = 0;
    ring.gid = 0;
    ring.perm = MINIOS_FS_KEYRING_PERMISSION_DEFAULT_KEYRING;
    memcpy(ring.description, MINIOS_FS_KEYRING_FS_VERITY_DESCRIPTION, sizeof(MINIOS_FS_KEYRING_FS_VERITY_DESCRIPTION));
    g_keyring_initialized = true;
}

bool find_slot_locked(u32 serial, usize& index) {
    for (usize i = 0; i < MINIOS_FS_KEYRING_OBJECT_LIMIT; ++i) {
        if (!g_keyring_objects[i].used) {
            continue;
        }
        if (g_keyring_objects[i].serial != serial) {
            continue;
        }
        index = i;
        return true;
    }
    return false;
}

u32 count_kind_locked(KeyKind kind) {
    u32 count = 0;
    for (usize i = 0; i < MINIOS_FS_KEYRING_OBJECT_LIMIT; ++i) {
        const auto& object = g_keyring_objects[i];
        if (object.used && object.kind == kind) {
            ++count;
        }
    }
    return count;
}

bool ring_contains_locked(usize ring_index, u32 serial, usize depth) {
    if (depth >= MINIOS_FS_KEYRING_SEARCH_DEPTH) {
        return false;
    }
    const auto& ring = g_keyring_objects[ring_index];
    for (u32 i = 0; i < ring.member_count; ++i) {
        const auto member = ring.members[i];
        if (member == serial) {
            return true;
        }
        usize member_index = 0;
        if (!find_slot_locked(member, member_index)) {
            continue;
        }
        const auto& object = g_keyring_objects[member_index];
        if (object.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            continue;
        }
        if (ring_contains_locked(member_index, serial, depth + 1)) {
            return true;
        }
    }
    return false;
}

void release_object_locked(usize index);

void drop_reference_locked(usize index) {
    auto& object = g_keyring_objects[index];
    if (!object.used || object.permanent) {
        return;
    }
    if (object.refs > 0) {
        --object.refs;
    }
    if (object.refs == 0) {
        release_object_locked(index);
    }
}

void release_object_locked(usize index) {
    auto& object = g_keyring_objects[index];
    if (!object.used || object.permanent) {
        return;
    }
    detail::retire_key(object.serial);
    if (object.kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        while (object.member_count > 0) {
            --object.member_count;
            const auto member_serial = object.members[object.member_count];
            usize member_index = 0;
            if (find_slot_locked(member_serial, member_index)) {
                drop_reference_locked(member_index);
            }
        }
    }
    memset(&object, 0, sizeof(object));
    object.kind = KeyKind::MINIOS_FS_KEYRING_KIND_RING;
}

i64 create_object_locked(KeyKind kind, const char* description, const u8* payload, usize payload_size, u32 uid, u32 gid,
                         usize& out_index) {
    for (usize i = 0; i < MINIOS_FS_KEYRING_OBJECT_LIMIT; ++i) {
        if (g_keyring_objects[i].used) {
            continue;
        }
        auto& object = g_keyring_objects[i];
        object.used = true;
        object.permanent = false;
        object.restricted = false;
        object.kind = kind;
        object.state = MINIOS_FS_KEYRING_STATE_VALID;
        object.serial = g_next_keyring_serial++;
        object.uid = uid;
        object.gid = gid;
        if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            object.perm = MINIOS_FS_KEYRING_PERMISSION_DEFAULT_KEYRING;
        } else {
            object.perm = MINIOS_FS_KEYRING_PERMISSION_DEFAULT_KEY;
        }
        object.expiry_tick = MINIOS_FS_KEYRING_NEVER_EXPIRES;
        memset(object.description, 0, sizeof(object.description));
        memcpy(object.description, description, strlen(description));
        object.size = static_cast<u32>(payload_size);
        object.member_count = 0;
        object.refs = 0;
        object.request_key_target_serial = 0;
        object.request_key_dest_serial = 0;
        object.request_key_reject_error = 0;
        memset(object.request_key_requester_rings, 0, sizeof(object.request_key_requester_rings));
        if (payload_size) {
            memcpy(object.payload, payload, payload_size);
        }
        out_index = i;
        return static_cast<i64>(object.serial);
    }
    return MINIOS_FS_KEYRING_ERR_ENOSPC;
}

bool caller_privileged(const sched::Task* task) {
    if (!task || !task->process) {
        return false;
    }
    return proc::userns::capable(task->credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
}

bool caller_in_group(const sched::Credentials& cred, u32 gid) {
    if (cred.fsgid == gid) {
        return true;
    }
    for (u32 i = 0; i < cred.group_count; ++i) {
        if (cred.groups[i] == gid) {
            return true;
        }
    }
    return false;
}

u32 caller_permission_bits_locked(const KeyObject& object, const sched::Task* task) {
    if (!task || !task->process) {
        return 0;
    }
    if (object.kind == KeyKind::MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH &&
        task->request_key_auth_serial == object.serial) {
        return (object.perm >> 24) & MINIOS_FS_KEYRING_PERMISSION_BITS;
    }
    const auto& cred = task->credentials;
    if (cred.fsuid == object.uid) {
        return (object.perm >> MINIOS_FS_KEYRING_PERMISSION_USER_SHIFT) & MINIOS_FS_KEYRING_PERMISSION_BITS;
    }
    if (caller_in_group(cred, object.gid)) {
        return (object.perm >> MINIOS_FS_KEYRING_PERMISSION_GROUP_SHIFT) & MINIOS_FS_KEYRING_PERMISSION_BITS;
    }
    return object.perm & MINIOS_FS_KEYRING_PERMISSION_BITS;
}

bool has_permission_locked(const KeyObject& object, const sched::Task* task, u32 permission) {
    if (caller_privileged(task)) {
        return true;
    }
    const auto bits = caller_permission_bits_locked(object, task);
    return (bits & permission) != 0;
}

void append_char(char* out, usize capacity, usize& offset, char value) {
    if (offset < capacity) {
        out[offset] = value;
    }
    ++offset;
}

void append_text(char* out, usize capacity, usize& offset, const char* text) {
    while (*text) {
        append_char(out, capacity, offset, *text);
        ++text;
    }
}

void append_u64_decimal(char* out, usize capacity, usize& offset, u64 value) {
    char digits[MINIOS_FS_KEYRING_U64_MAX_DIGITS]{};
    usize count = 0;
    do {
        digits[count++] = static_cast<char>('0' + (value % MINIOS_FS_KEYRING_DECIMAL_BASE));
        value /= MINIOS_FS_KEYRING_DECIMAL_BASE;
    } while (value && count < sizeof(digits));
    while (count > 0) {
        --count;
        append_char(out, capacity, offset, digits[count]);
    }
}

void format_u32_decimal(u32 value, char* out, usize capacity) {
    usize offset = 0;
    append_u64_decimal(out, capacity, offset, value);
    if (offset < capacity) {
        out[offset] = '\0';
    } else if (capacity) {
        out[capacity - 1] = '\0';
    }
}

void append_u32_hex(char* out, usize capacity, usize& offset, u32 value) {
    for (u32 i = 0; i < MINIOS_FS_KEYRING_HEX_DIGITS; ++i) {
        const auto shift = (MINIOS_FS_KEYRING_HEX_DIGITS - i - 1) * MINIOS_FS_KEYRING_HEX_SHIFT;
        const auto digit = (value >> shift) & (MINIOS_FS_KEYRING_HEX_BASE - 1);
        append_char(out, capacity, offset, MINIOS_FS_KEYRING_HEX_DIGITS_LOWER[digit]);
    }
}

void append_uid_desc(char* out, const char* prefix, u32 id) {
    usize offset = 0;
    append_text(out, MINIOS_FS_KEYRING_USER_DESC_BYTES, offset, prefix);
    append_u64_decimal(out, MINIOS_FS_KEYRING_USER_DESC_BYTES, offset, id);
    if (offset < MINIOS_FS_KEYRING_USER_DESC_BYTES) {
        out[offset] = '\0';
    } else {
        out[MINIOS_FS_KEYRING_USER_DESC_BYTES - 1] = '\0';
    }
}

UserKeyringRecord* find_or_create_user_record_locked(u32 uid, bool create) {
    for (usize i = 0; i < MINIOS_FS_KEYRING_USER_KEYRING_LIMIT; ++i) {
        if (g_user_keyrings[i].used && g_user_keyrings[i].uid == uid) {
            return &g_user_keyrings[i];
        }
    }
    if (!create) {
        return nullptr;
    }
    for (usize i = 0; i < MINIOS_FS_KEYRING_USER_KEYRING_LIMIT; ++i) {
        if (g_user_keyrings[i].used) {
            continue;
        }
        auto& record = g_user_keyrings[i];
        record = {};
        record.used = true;
        record.uid = uid;
        return &record;
    }
    return nullptr;
}

i64 link_object_locked(usize key_index, usize ring_index) {
    auto& key = g_keyring_objects[key_index];
    auto& ring = g_keyring_objects[ring_index];
    if (ring.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_ERR_ENOTDIR;
    }
    if (key_index == ring_index) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (key.kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        if (ring_contains_locked(key_index, ring.serial, 0)) {
            return MINIOS_FS_KEYRING_ERR_EINVAL;
        }
    }
    for (u32 i = 0; i < ring.member_count; ++i) {
        if (ring.members[i] == key.serial) {
            return 0;
        }
    }
    if (ring.member_count >= MINIOS_FS_KEYRING_MEMBER_LIMIT) {
        return MINIOS_FS_KEYRING_ERR_ENOSPC;
    }
    ring.members[ring.member_count++] = key.serial;
    ++key.refs;
    notify_locked(ring, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_LINKED, key.serial);
    return 0;
}

i64 unlink_object_locked(usize key_index, usize ring_index) {
    auto& ring = g_keyring_objects[ring_index];
    const auto serial = g_keyring_objects[key_index].serial;
    for (u32 i = 0; i < ring.member_count; ++i) {
        if (ring.members[i] != serial) {
            continue;
        }
        for (u32 j = i + 1; j < ring.member_count; ++j) {
            ring.members[j - 1] = ring.members[j];
        }
        --ring.member_count;
        notify_locked(ring, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_UNLINKED, serial);
        drop_reference_locked(key_index);
        return 0;
    }
    return MINIOS_FS_KEYRING_ERR_ENOKEY;
}

void clear_ring_members_locked(usize ring_index) {
    auto& ring = g_keyring_objects[ring_index];
    notify_locked(ring, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_CLEARED);
    while (ring.member_count > 0) {
        --ring.member_count;
        const auto member_serial = ring.members[ring.member_count];
        usize member_index = 0;
        if (find_slot_locked(member_serial, member_index)) {
            drop_reference_locked(member_index);
        }
    }
}

i64 create_special_ring_locked(sched::Task* task, i64 id, bool create, char* desc, usize desc_capacity) {
    if (id == MINIOS_FS_KEYRING_SPEC_FS_VERITY) {
        return static_cast<i64>(MINIOS_FS_KEYRING_FS_VERITY_SERIAL);
    }
    if (!task) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    if (id == MINIOS_FS_KEYRING_SPEC_THREAD) {
        if (task->thread_keyring_serial) {
            return static_cast<i64>(task->thread_keyring_serial);
        }
        if (!create) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        usize index = 0;
        const auto serial = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, MINIOS_FS_KEYRING_DESC_THREAD,
                                                 nullptr, 0, 0, 0, index);
        if (serial < 0) {
            return serial;
        }
        ++g_keyring_objects[index].refs;
        task->thread_keyring_serial = static_cast<u32>(serial);
        return serial;
    }
    if (!task->process) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& process = *task->process;
    if (id == MINIOS_FS_KEYRING_SPEC_PROCESS) {
        if (process.process_keyring_serial) {
            return static_cast<i64>(process.process_keyring_serial);
        }
        if (!create) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        usize index = 0;
        const auto serial = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, MINIOS_FS_KEYRING_DESC_PROCESS,
                                                 nullptr, 0, task->credentials.fsuid, task->credentials.fsgid, index);
        if (serial < 0) {
            return serial;
        }
        ++g_keyring_objects[index].refs;
        process.process_keyring_serial = static_cast<u32>(serial);
        return serial;
    }
    if (id == MINIOS_FS_KEYRING_SPEC_SESSION) {
        if (process.session_keyring_serial) {
            return static_cast<i64>(process.session_keyring_serial);
        }
        if (!create) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        usize index = 0;
        const auto serial = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, MINIOS_FS_KEYRING_DESC_SESSION,
                                                 nullptr, 0, task->credentials.fsuid, task->credentials.fsgid, index);
        if (serial < 0) {
            return serial;
        }
        ++g_keyring_objects[index].refs;
        process.session_keyring_serial = static_cast<u32>(serial);
        return serial;
    }
    if (id == MINIOS_FS_KEYRING_SPEC_USER || id == MINIOS_FS_KEYRING_SPEC_USER_SESSION) {
        const auto uid = task->credentials.fsuid;
        UserKeyringRecord* record = find_or_create_user_record_locked(uid, create);
        if (!record) {
            if (!create) {
                return MINIOS_FS_KEYRING_ERR_ENOKEY;
            }
            return MINIOS_FS_KEYRING_ERR_ENOSPC;
        }
        char local_desc[MINIOS_FS_KEYRING_USER_DESC_BYTES]{};
        auto& serial_slot = id == MINIOS_FS_KEYRING_SPEC_USER ? record->user_serial : record->session_serial;
        if (serial_slot) {
            return static_cast<i64>(serial_slot);
        }
        if (!create) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        const auto* const prefix = id == MINIOS_FS_KEYRING_SPEC_USER ? MINIOS_FS_KEYRING_DESC_USER_PREFIX
                                                                     : MINIOS_FS_KEYRING_DESC_USER_SESSION_PREFIX;
        append_uid_desc(local_desc, prefix, uid);
        usize index = 0;
        const auto serial = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, local_desc, nullptr, 0, uid,
                                                 task->credentials.fsgid, index);
        if (serial < 0) {
            return serial;
        }
        ++g_keyring_objects[index].refs;
        serial_slot = static_cast<u32>(serial);
        if (desc && desc_capacity) {
            usize offset = 0;
            append_text(desc, desc_capacity, offset, local_desc);
            if (offset < desc_capacity) {
                desc[offset] = '\0';
            } else {
                desc[desc_capacity - 1] = '\0';
            }
        }
        return serial;
    }
    return MINIOS_FS_KEYRING_ERR_EINVAL;
}

i64 resolve_serial_locked(sched::Task* task, i64 id, bool create, bool require_ring) {
    if (id == MINIOS_FS_KEYRING_SPEC_REQKEY_AUTH) {
        if (!task || !task->request_key_auth_serial) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        if (require_ring) {
            return MINIOS_FS_KEYRING_ERR_ENOTDIR;
        }
        return static_cast<i64>(task->request_key_auth_serial);
    }
    if (id > 0) {
        if (static_cast<u64>(id) > UINT32_MAX) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        usize index = 0;
        if (!find_slot_locked(static_cast<u32>(id), index)) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        if (require_ring && g_keyring_objects[index].kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            return MINIOS_FS_KEYRING_ERR_ENOTDIR;
        }
        return id;
    }
    if (id == 0) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto serial = create_special_ring_locked(task, id, create, nullptr, 0);
    if (serial < 0) {
        return serial;
    }
    if (require_ring) {
        usize index = 0;
        if (!find_slot_locked(static_cast<u32>(serial), index)) {
            return MINIOS_FS_KEYRING_ERR_ENOKEY;
        }
        if (g_keyring_objects[index].kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            return MINIOS_FS_KEYRING_ERR_ENOTDIR;
        }
    }
    return serial;
}

i64 find_member_by_description_locked(usize ring_index, KeyKind kind, const char* description, usize& out_index) {
    const auto& ring = g_keyring_objects[ring_index];
    for (u32 i = 0; i < ring.member_count; ++i) {
        usize member_index = 0;
        if (!find_slot_locked(ring.members[i], member_index)) {
            continue;
        }
        const auto& member = g_keyring_objects[member_index];
        if (member.kind != kind) {
            continue;
        }
        if (strcmp(member.description, description) == 0) {
            out_index = member_index;
            return static_cast<i64>(member.serial);
        }
    }
    return MINIOS_FS_KEYRING_ERR_ENOENT;
}

bool validate_payload_locked_free(KeyKind kind, const u8* payload, usize payload_size, i64& error) {
    error = 0;
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        if (payload_size != 0) {
            error = MINIOS_FS_KEYRING_ERR_EINVAL;
            return false;
        }
        return true;
    }
    if (payload_size > MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
        error = MINIOS_FS_KEYRING_ERR_EMSGSIZE;
        return false;
    }
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC) {
        if (!payload || !payload_size) {
            error = MINIOS_FS_KEYRING_ERR_EBADMSG;
            return false;
        }
        if (!lib::pkcs7_validate_certificate(payload, payload_size)) {
            error = MINIOS_FS_KEYRING_ERR_EBADMSG;
            return false;
        }
        return true;
    }
    if (payload_size && !payload) {
        error = MINIOS_FS_KEYRING_ERR_EBADMSG;
        return false;
    }
    return true;
}

i64 search_recursive_locked(sched::Task* task, usize ring_index, KeyKind kind, const char* description, usize depth) {
    if (depth >= MINIOS_FS_KEYRING_SEARCH_DEPTH) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[ring_index];
    const auto ring_state = state_error_locked(ring);
    if (ring_state < 0) {
        return ring_state;
    }
    if (!has_permission_locked(ring, task, MINIOS_FS_KEYRING_PERMISSION_SEARCH)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        if (strcmp(ring.description, description) == 0) {
            return static_cast<i64>(ring.serial);
        }
    }
    for (u32 i = 0; i < ring.member_count; ++i) {
        usize member_index = 0;
        if (!find_slot_locked(ring.members[i], member_index)) {
            continue;
        }
        auto& member = g_keyring_objects[member_index];
        if (member.kind != kind) {
            continue;
        }
        if (strcmp(member.description, description) != 0) {
            continue;
        }
        const auto member_state = state_error_locked(member);
        if (member_state < 0) {
            return member_state;
        }
        if (!has_permission_locked(member, task, MINIOS_FS_KEYRING_PERMISSION_VIEW)) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
        return static_cast<i64>(member.serial);
    }
    for (u32 i = 0; i < ring.member_count; ++i) {
        usize member_index = 0;
        if (!find_slot_locked(ring.members[i], member_index)) {
            continue;
        }
        auto& member = g_keyring_objects[member_index];
        if (member.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            continue;
        }
        const auto found = search_recursive_locked(task, member_index, kind, description, depth + 1);
        if (found != MINIOS_FS_KEYRING_ERR_ENOKEY && found != MINIOS_FS_KEYRING_ERR_EPERM) {
            return found;
        }
    }
    return MINIOS_FS_KEYRING_ERR_ENOKEY;
}

void take_reference_locked(usize index) {
    auto& object = g_keyring_objects[index];
    if (!object.used || object.permanent) {
        return;
    }
    ++object.refs;
}

u32 special_ring_serial_locked(sched::Task& task, i64 id) {
    if (id == MINIOS_FS_KEYRING_SPEC_THREAD) {
        return task.thread_keyring_serial;
    }
    if (!task.process) {
        return 0;
    }
    if (id == MINIOS_FS_KEYRING_SPEC_PROCESS) {
        return task.process->process_keyring_serial;
    }
    if (id == MINIOS_FS_KEYRING_SPEC_SESSION) {
        return task.process->session_keyring_serial;
    }
    if (id != MINIOS_FS_KEYRING_SPEC_USER && id != MINIOS_FS_KEYRING_SPEC_USER_SESSION) {
        return 0;
    }
    auto* const record = find_or_create_user_record_locked(task.credentials.fsuid, false);
    if (!record) {
        return 0;
    }
    if (id == MINIOS_FS_KEYRING_SPEC_USER) {
        return record->user_serial;
    }
    return record->session_serial;
}

usize request_ring_candidates_locked(sched::Task& task, u32 out[MINIOS_FS_KEYRING_REQUEST_KEY_RING_COUNT + 5]) {
    usize count = 0;
    auto add = [&](u32 serial) {
        if (!serial) {
            return;
        }
        for (usize i = 0; i < count; ++i) {
            if (out[i] == serial) {
                return;
            }
        }
        out[count++] = serial;
    };
    const auto defl = task.process ? static_cast<i64>(task.process->request_key_default_keyring)
                                   : MINIOS_FS_KEYRING_REQKEY_DEFL_DEFAULT;
    if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_THREAD) {
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_THREAD));
    } else if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_PROCESS) {
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_PROCESS));
    } else if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_SESSION) {
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_SESSION));
    } else if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_USER) {
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_USER));
    } else if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_USER_SESSION) {
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_USER_SESSION));
    } else if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_DEFAULT) {
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_THREAD));
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_PROCESS));
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_SESSION));
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_USER));
        add(special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_USER_SESSION));
    }
    if (task.request_key_auth_serial) {
        usize auth_index = 0;
        if (find_slot_locked(task.request_key_auth_serial, auth_index)) {
            const auto& auth = g_keyring_objects[auth_index];
            if (auth.kind == KeyKind::MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH &&
                auth.state == MINIOS_FS_KEYRING_STATE_VALID) {
                for (const auto serial : auth.request_key_requester_rings) {
                    add(serial);
                }
            }
        }
    }
    return count;
}

i64 lookup_request_key_in_ring_locked(sched::Task& task, usize ring_index, KeyKind kind, const char* description,
                                      usize depth, usize& out_index) {
    if (depth >= MINIOS_FS_KEYRING_SEARCH_DEPTH) {
        return MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND;
    }
    auto& ring = g_keyring_objects[ring_index];
    if (!ring.used || ring.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND;
    }
    if (state_error_locked(ring) < 0) {
        return MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_SEARCH)) {
        return MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND;
    }
    for (u32 i = 0; i < ring.member_count; ++i) {
        usize member_index = 0;
        if (!find_slot_locked(ring.members[i], member_index)) {
            continue;
        }
        auto& member = g_keyring_objects[member_index];
        if (member.kind != kind) {
            continue;
        }
        if (strcmp(member.description, description) != 0) {
            continue;
        }
        if (member.state == MINIOS_FS_KEYRING_STATE_NEGATIVE) {
            if (is_expired_locked(member)) {
                continue;
            }
            out_index = member_index;
            const auto error = member.request_key_reject_error ? member.request_key_reject_error
                                                               : static_cast<u32>(-MINIOS_FS_KEYRING_ERR_ENOKEY);
            return -static_cast<i64>(error);
        }
        if (member.state == MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION) {
            out_index = member_index;
            return MINIOS_FS_KEYRING_LOOKUP_UNDER_CONSTRUCTION;
        }
        const auto state = state_error_locked(member);
        if (state < 0) {
            out_index = member_index;
            return state;
        }
        if (!has_permission_locked(member, &task, MINIOS_FS_KEYRING_PERMISSION_VIEW)) {
            continue;
        }
        out_index = member_index;
        return static_cast<i64>(member.serial);
    }
    for (u32 i = 0; i < ring.member_count; ++i) {
        usize member_index = 0;
        if (!find_slot_locked(ring.members[i], member_index)) {
            continue;
        }
        const auto& member = g_keyring_objects[member_index];
        if (member.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            continue;
        }
        const auto found =
            lookup_request_key_in_ring_locked(task, member_index, kind, description, depth + 1, out_index);
        if (found != MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND) {
            return found;
        }
    }
    return MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND;
}

i64 lookup_request_key_rings_locked(sched::Task& task, KeyKind kind, const char* description, usize& out_index) {
    u32 candidates[MINIOS_FS_KEYRING_REQUEST_KEY_RING_COUNT + 5]{};
    const auto count = request_ring_candidates_locked(task, candidates);
    for (usize i = 0; i < count; ++i) {
        usize ring_index = 0;
        if (!find_slot_locked(candidates[i], ring_index)) {
            continue;
        }
        const auto found = lookup_request_key_in_ring_locked(task, ring_index, kind, description, 0, out_index);
        if (found != MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND) {
            return found;
        }
    }
    return MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND;
}

i64 resolve_request_destination_locked(sched::Task& task, i64 ring_id, u32& destination_serial,
                                       usize& destination_index, bool& has_destination) {
    destination_serial = 0;
    destination_index = 0;
    has_destination = false;
    if (ring_id == 0) {
        return 0;
    }
    const auto serial = resolve_serial_locked(&task, ring_id, true, true);
    if (serial < 0) {
        return serial;
    }
    if (!find_slot_locked(static_cast<u32>(serial), destination_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[destination_index];
    if (ring.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_ERR_ENOTDIR;
    }
    const auto state = state_error_locked(ring);
    if (state < 0) {
        return state;
    }
    if (ring.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    destination_serial = static_cast<u32>(serial);
    has_destination = true;
    return 0;
}

i64 resolve_instantiation_destination_locked(sched::Task& task, const KeyObject& auth, i64 ring_id,
                                             u32& destination_serial, usize& destination_index, bool& has_destination) {
    destination_serial = 0;
    destination_index = 0;
    has_destination = false;
    if (ring_id == 0) {
        return 0;
    }
    if (ring_id == MINIOS_FS_KEYRING_SPEC_REQKEY_AUTH) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (ring_id > 0) {
        return resolve_request_destination_locked(task, ring_id, destination_serial, destination_index,
                                                  has_destination);
    }
    destination_serial = auth.request_key_dest_serial;
    if (!destination_serial) {
        return 0;
    }
    if (!find_slot_locked(destination_serial, destination_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[destination_index];
    if (ring.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_ERR_ENOTDIR;
    }
    if (ring.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    has_destination = true;
    return 0;
}

i64 check_assumed_auth_locked(sched::Task& task, i64 key_id, usize& auth_index, usize& target_index) {
    if (!task.request_key_auth_serial) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (!find_slot_locked(task.request_key_auth_serial, auth_index)) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    auto& auth = g_keyring_objects[auth_index];
    if (auth.kind != KeyKind::MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    if (state_error_locked(auth) < 0) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    if (auth.request_key_target_serial != static_cast<u32>(key_id)) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (!find_slot_locked(static_cast<u32>(key_id), target_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& target = g_keyring_objects[target_index];
    if (target.kind != KeyKind::MINIOS_FS_KEYRING_KIND_USER) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (target.state != MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    return 0;
}

i64 request_key_result_locked(const KeyObject& target, u32 serial) {
    if (target.state == MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION) {
        return 0;
    }
    if (target.state == MINIOS_FS_KEYRING_STATE_VALID) {
        if (is_expired_locked(target)) {
            return MINIOS_FS_KEYRING_ERR_EKEYEXPIRED;
        }
        return static_cast<i64>(serial);
    }
    if (target.state == MINIOS_FS_KEYRING_STATE_NEGATIVE) {
        if (is_expired_locked(target)) {
            return MINIOS_FS_KEYRING_ERR_EKEYEXPIRED;
        }
        const auto error = target.request_key_reject_error ? target.request_key_reject_error
                                                           : static_cast<u32>(-MINIOS_FS_KEYRING_ERR_ENOKEY);
        return -static_cast<i64>(error);
    }
    return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
}

}  // namespace

i64 keyring_add_key(sched::Task& task, const char* type, const char* description, const u8* payload, usize payload_size,
                    i64 ring_id) {
    if (!type || !description) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    const auto description_length = strlen(description);
    if (description_length >= MINIOS_FS_KEYRING_DESC_MAX_BYTES) {
        return MINIOS_FS_KEYRING_ERR_ENAMETOOLONG;
    }
    if (!valid_type(type)) {
        return MINIOS_FS_KEYRING_ERR_ENODEV;
    }
    const auto kind = parse_kind(type);
    i64 payload_error = 0;
    if (!validate_payload_locked_free(kind, payload, payload_size, payload_error)) {
        return payload_error;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto ring_serial = resolve_serial_locked(&task, ring_id, true, true);
    if (ring_serial < 0) {
        return ring_serial;
    }
    usize ring_index = 0;
    if (!find_slot_locked(static_cast<u32>(ring_serial), ring_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[ring_index];
    const auto ring_state = state_error_locked(ring);
    if (ring_state < 0) {
        return ring_state;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (ring.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    usize existing_index = 0;
    const auto existing = find_member_by_description_locked(ring_index, kind, description, existing_index);
    if (existing != MINIOS_FS_KEYRING_ERR_ENOENT) {
        if (existing < 0) {
            return existing;
        }
        auto& member = g_keyring_objects[existing_index];
        const auto member_state = state_error_locked(member);
        if (member_state < 0) {
            return member_state;
        }
        if (!has_permission_locked(member, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
        if (kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
            member.size = static_cast<u32>(payload_size);
            if (payload_size) {
                memcpy(member.payload, payload, payload_size);
            }
            notify_locked(member, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_UPDATED);
        }
        return existing;
    }
    if (kind == KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC) {
        if (count_kind_locked(kind) >= MINIOS_FS_KEYRING_CERT_LIMIT) {
            return MINIOS_FS_KEYRING_ERR_ENOSPC;
        }
    }
    const auto uid = task.process ? task.credentials.fsuid : 0;
    const auto gid = task.process ? task.credentials.fsgid : 0;
    usize new_index = 0;
    const auto created = create_object_locked(kind, description, payload, payload_size, uid, gid, new_index);
    if (created < 0) {
        return created;
    }
    const auto linked = link_object_locked(new_index, ring_index);
    if (linked < 0) {
        release_object_locked(new_index);
        return linked;
    }
    return created;
}

i64 keyring_get_keyring_id(sched::Task& task, i64 id, bool create) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    return resolve_serial_locked(&task, id, create, true);
}

i64 keyring_join_session(sched::Task& task, const char* name) {
    if (!task.process) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& process = *task.process;
    const auto name_length = name ? strlen(name) : 0;
    if (name_length >= MINIOS_FS_KEYRING_DESC_MAX_BYTES) {
        return MINIOS_FS_KEYRING_ERR_ENAMETOOLONG;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    usize ring_index = 0;
    i64 serial = MINIOS_FS_KEYRING_ERR_ENOKEY;
    if (name && name_length) {
        for (usize i = 0; i < MINIOS_FS_KEYRING_OBJECT_LIMIT; ++i) {
            auto& object = g_keyring_objects[i];
            if (!object.used || object.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
                continue;
            }
            if (strcmp(object.description, name) != 0) {
                continue;
            }
            ring_index = i;
            serial = static_cast<i64>(object.serial);
            break;
        }
    }
    if (serial < 0) {
        const auto* const description = name && name_length ? name : MINIOS_FS_KEYRING_DESC_SESSION;
        serial = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, description, nullptr, 0,
                                      task.credentials.fsuid, task.credentials.fsgid, ring_index);
        if (serial < 0) {
            return serial;
        }
    }
    const auto old_serial = process.session_keyring_serial;
    if (old_serial == static_cast<u32>(serial)) {
        return serial;
    }
    if (old_serial) {
        usize old_index = 0;
        if (find_slot_locked(old_serial, old_index)) {
            drop_reference_locked(old_index);
        }
    }
    ++g_keyring_objects[ring_index].refs;
    process.session_keyring_serial = static_cast<u32>(serial);
    return serial;
}

i64 keyring_get_security(sched::Task& task, i64 key_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_VIEW)) {
        return MINIOS_FS_KEYRING_ERR_EACCES;
    }
    return 1;
}

namespace {
i64 transfer_session_locked(sched::Task& task, sched::Process* parent) {
    if (parent->owner->pid <= 1) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (parent->owner->workers.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 0) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    const auto& recipient = parent->owner->credentials;
    sync::IrqLockGuard identity(parent->owner->credential_lock);
    if (task.credentials.euid != recipient.euid || task.credentials.egid != recipient.egid) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (task.credentials.uid != task.credentials.euid || task.credentials.gid != task.credentials.egid) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (recipient.uid != recipient.euid || recipient.gid != recipient.egid) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, MINIOS_FS_KEYRING_SPEC_SESSION, false, true);
    if (serial < 0) {
        return serial;
    }
    const auto session_serial = static_cast<u32>(serial);
    usize ring_index = 0;
    if (!find_slot_locked(session_serial, ring_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& ring = g_keyring_objects[ring_index];
    const auto state = state_error_locked(ring);
    if (state < 0) {
        return state;
    }
    if (ring.kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_ERR_ENOTDIR;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_LINK)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (ring.uid != task.credentials.euid) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    const auto parent_serial = parent->session_keyring_serial;
    if (parent_serial == session_serial) {
        return 0;
    }
    if (parent_serial) {
        usize parent_index = 0;
        if (!find_slot_locked(parent_serial, parent_index)) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
        if (g_keyring_objects[parent_index].uid != task.credentials.euid) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
    }
    const auto previous_pending =
        parent->pending_session_keyring_serial.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
    if (previous_pending == session_serial) {
        return 0;
    }
    if (previous_pending) {
        usize previous_index = 0;
        if (find_slot_locked(previous_pending, previous_index)) {
            drop_reference_locked(previous_index);
        }
    }
    ++g_keyring_objects[ring_index].refs;
    parent->pending_session_keyring_serial.store(session_serial, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    return 0;
}
}  // namespace

i64 keyring_session_to_parent(sched::Task& task) {
    if (!task.process) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    // Pin the actual parent across authorization and publication, even if
    // another CPU is about to reparent this task.
    struct Transfer {
        sched::Task& child;
        i64 result = MINIOS_FS_KEYRING_ERR_EPERM;
    } transfer{task};
    sched::for_each_task(
        [](sched::Task* candidate, void* raw) {
            auto& request = *static_cast<Transfer*>(raw);
            auto* const parent = request.child.process->parent;
            if (parent && candidate == parent->owner) {
                request.result = transfer_session_locked(request.child, parent);
            }
        },
        &transfer);
    return transfer.result;
}

void keyring_apply_pending_session(sched::Process& process) {
    if (!process.pending_session_keyring_serial.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    const auto pending =
        process.pending_session_keyring_serial.exchange(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (!pending) {
        return;
    }
    usize pending_index = 0;
    if (!find_slot_locked(pending, pending_index)) {
        return;
    }
    if (process.session_keyring_serial == pending) {
        drop_reference_locked(pending_index);
        return;
    }
    if (process.session_keyring_serial) {
        usize old_index = 0;
        if (find_slot_locked(process.session_keyring_serial, old_index)) {
            drop_reference_locked(old_index);
        }
    }
    process.session_keyring_serial = pending;
}

i64 keyring_describe(sched::Task& task, i64 key_id, char* out, usize capacity) {
    char line[MINIOS_FS_KEYRING_DESCRIBE_LINE_BYTES]{};
    usize line_length = 0;
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_VIEW)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    append_text(line, sizeof(line), line_length, kind_name(object.kind));
    append_char(line, sizeof(line), line_length, ';');
    append_u64_decimal(line, sizeof(line), line_length, object.uid);
    append_char(line, sizeof(line), line_length, ';');
    append_u64_decimal(line, sizeof(line), line_length, object.gid);
    append_char(line, sizeof(line), line_length, ';');
    append_u32_hex(line, sizeof(line), line_length, object.perm);
    append_char(line, sizeof(line), line_length, ';');
    append_text(line, sizeof(line), line_length, object.description);
    append_char(line, sizeof(line), line_length, '\n');
    if (!out) {
        return static_cast<i64>(line_length);
    }
    if (capacity < line_length) {
        return MINIOS_FS_KEYRING_ERR_ERANGE;
    }
    memcpy(out, line, line_length);
    return static_cast<i64>(line_length);
}

i64 keyring_certificate(sched::Task& task, i32 key_id, u8 (&out)[MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES]) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_SEARCH)) {
        return MINIOS_FS_KEYRING_ERR_EACCES;
    }
    if (object.kind != KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC) {
        return MINIOS_FS_KEYRING_ERR_EOPNOTSUPP;
    }
    memcpy(out, object.payload, object.size);
    return object.size;
}

i64 keyring_read(sched::Task& task, i64 key_id, u8* out, usize capacity, usize& required) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_READ)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (object.kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        required = static_cast<usize>(object.member_count) * sizeof(u32);
        if (!out) {
            return 0;
        }
        if (capacity < required) {
            return MINIOS_FS_KEYRING_ERR_ERANGE;
        }
        if (required) {
            memcpy(out, object.members, required);
        }
        return 0;
    }
    required = object.size;
    if (!out) {
        return 0;
    }
    if (capacity < required) {
        return MINIOS_FS_KEYRING_ERR_ERANGE;
    }
    if (required) {
        memcpy(out, object.payload, required);
    }
    return 0;
}

i64 keyring_search(sched::Task& task, i64 ring_id, const char* type, const char* description) {
    if (!type || !description) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (!valid_type(type)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto kind = parse_kind(type);
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, ring_id, false, true);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    return search_recursive_locked(&task, index, kind, description, 0);
}

i64 keyring_request_key(sched::Task& task, const char* type, const char* description, const char* callout_info,
                        i64 destination_ring) {
    if (!type || !description) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (strlen(description) >= MINIOS_FS_KEYRING_DESC_MAX_BYTES) {
        return MINIOS_FS_KEYRING_ERR_ENAMETOOLONG;
    }
    if (!valid_request_key_type(type)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    usize under_index = 0;
    u32 wait_serial = 0;
    bool created = false;
    u32 target_serial = 0;
    usize target_index = 0;
    usize auth_index = 0;
    usize helper_ring_index = 0;
    u32 helper_ring_serial = 0;
    u32 requester_thread = 0;
    u32 requester_process = 0;
    u32 requester_session = 0;
    {
        sync::IrqLockGuard guard(g_keyring_lock);
        ensure_initialized_locked();
        const auto found =
            lookup_request_key_rings_locked(task, KeyKind::MINIOS_FS_KEYRING_KIND_USER, description, under_index);
        if (found >= 0) {
            return found;
        }
        if (found == MINIOS_FS_KEYRING_LOOKUP_UNDER_CONSTRUCTION) {
            wait_serial = g_keyring_objects[under_index].serial;
        } else if (found != MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND) {
            return found;
        } else {
            if (!callout_info) {
                return MINIOS_FS_KEYRING_ERR_ENOKEY;
            }
            u32 destination_serial = 0;
            usize destination_index = 0;
            bool has_destination = false;
            const auto destination_result = resolve_request_destination_locked(
                task, destination_ring, destination_serial, destination_index, has_destination);
            if (destination_result < 0) {
                return destination_result;
            }
            const auto uid = task.process ? task.credentials.fsuid : 0;
            const auto gid = task.process ? task.credentials.fsgid : 0;
            const auto created_target = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_USER, description, nullptr,
                                                             0, uid, gid, target_index);
            if (created_target < 0) {
                return created_target;
            }
            target_serial = static_cast<u32>(created_target);
            g_keyring_objects[target_index].state = MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION;
            take_reference_locked(target_index);
            char auth_description[MINIOS_FS_KEYRING_HEX_DIGITS + 1]{};
            format_serial_hex(target_serial, auth_description);
            const char* stored_callout = callout_info;
            auto callout_size = strlen(callout_info);
            if (!callout_size) {
                stored_callout = MINIOS_FS_KEYRING_CALLOUT_EMPTY;
                callout_size = 1;
            }
            const auto created_auth =
                create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH, auth_description,
                                     reinterpret_cast<const u8*>(stored_callout), callout_size, uid, gid, auth_index);
            if (created_auth < 0) {
                drop_reference_locked(target_index);
                return created_auth;
            }
            auto& auth = g_keyring_objects[auth_index];
            auth.perm = MINIOS_FS_KEYRING_PERMISSION_REQUEST_KEY_AUTH;
            auth.request_key_target_serial = target_serial;
            auth.request_key_dest_serial = destination_serial;
            requester_thread = special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_THREAD);
            requester_process = special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_PROCESS);
            requester_session = special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_SESSION);
            auth.request_key_requester_rings[0] = requester_thread;
            auth.request_key_requester_rings[1] = requester_process;
            auth.request_key_requester_rings[2] = requester_session;
            auth.request_key_requester_rings[3] = special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_USER);
            auth.request_key_requester_rings[4] = special_ring_serial_locked(task, MINIOS_FS_KEYRING_SPEC_USER_SESSION);
            const auto created_ring =
                create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, MINIOS_FS_KEYRING_DESC_SESSION, nullptr, 0,
                                     uid, gid, helper_ring_index);
            if (created_ring < 0) {
                drop_reference_locked(auth_index);
                drop_reference_locked(target_index);
                return created_ring;
            }
            helper_ring_serial = static_cast<u32>(created_ring);
            ++g_keyring_objects[helper_ring_index].refs;
            const auto linked = link_object_locked(auth_index, helper_ring_index);
            if (linked < 0) {
                drop_reference_locked(helper_ring_index);
                drop_reference_locked(auth_index);
                drop_reference_locked(target_index);
                return linked;
            }
            created = true;
        }
    }
    if (!created) {
        const auto deadline = arch::timer::ticks() + proc::usermode_helper::MINIOS_PROC_USERMODE_HELPER_TIMEOUT_TICKS;
        for (;;) {
            {
                sync::IrqLockGuard guard(g_keyring_lock);
                usize index = 0;
                if (!find_slot_locked(wait_serial, index)) {
                    return MINIOS_FS_KEYRING_ERR_ENOKEY;
                }
                const auto& target = g_keyring_objects[index];
                if (target.state != MINIOS_FS_KEYRING_STATE_UNDER_CONSTRUCTION) {
                    const auto result = request_key_result_locked(target, wait_serial);
                    return result == 0 ? MINIOS_FS_KEYRING_ERR_ENOKEY : result;
                }
            }
            if (arch::timer::ticks() >= deadline) {
                return MINIOS_FS_KEYRING_ERR_EAGAIN;
            }
            sched::yield();
        }
    }
    char key_text[MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES]{};
    char uid_text[MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES]{};
    char gid_text[MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES]{};
    char thread_text[MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES]{};
    char process_text[MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES]{};
    char session_text[MINIOS_FS_KEYRING_REQUEST_KEY_NUM_BYTES]{};
    const auto uid = task.process ? task.credentials.fsuid : 0;
    const auto gid = task.process ? task.credentials.fsgid : 0;
    format_u32_decimal(target_serial, key_text, sizeof(key_text));
    format_u32_decimal(uid, uid_text, sizeof(uid_text));
    format_u32_decimal(gid, gid_text, sizeof(gid_text));
    format_u32_decimal(requester_thread, thread_text, sizeof(thread_text));
    format_u32_decimal(requester_process, process_text, sizeof(process_text));
    format_u32_decimal(requester_session, session_text, sizeof(session_text));
    const char* argv[MINIOS_FS_KEYRING_REQUEST_KEY_ARG_COUNT] = {MINIOS_FS_KEYRING_REQUEST_KEY_PATH,
                                                                 MINIOS_FS_KEYRING_REQUEST_KEY_OP,
                                                                 key_text,
                                                                 uid_text,
                                                                 gid_text,
                                                                 thread_text,
                                                                 process_text,
                                                                 session_text};
    u32 helper_pid = 0;
    if (!proc::usermode_helper::spawn(argv, MINIOS_FS_KEYRING_REQUEST_KEY_ARG_COUNT, nullptr, helper_ring_serial,
                                      helper_pid)) {
        sync::IrqLockGuard guard(g_keyring_lock);
        drop_reference_locked(helper_ring_index);
        drop_reference_locked(target_index);
        return MINIOS_FS_KEYRING_ERR_ENOENT;
    }
    {
        sync::IrqLockGuard guard(g_keyring_lock);
        drop_reference_locked(helper_ring_index);
    }
    const auto deadline = arch::timer::ticks() + proc::usermode_helper::MINIOS_PROC_USERMODE_HELPER_TIMEOUT_TICKS;
    for (;;) {
        i32 status = 0;
        if (proc::usermode_helper::poll(helper_pid, status) ==
            proc::usermode_helper::WaitState::MINIOS_PROC_USERMODE_HELPER_EXITED) {
            break;
        }
        if (arch::timer::ticks() >= deadline) {
            proc::usermode_helper::terminate(helper_pid);
            break;
        }
        sched::yield();
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    usize final_index = 0;
    if (!find_slot_locked(target_serial, final_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto result = request_key_result_locked(g_keyring_objects[final_index], target_serial);
    drop_reference_locked(final_index);
    return result == 0 ? MINIOS_FS_KEYRING_ERR_ENOKEY : result;
}

i64 keyring_assume_authority(sched::Task& task, i64 key_id) {
    if (key_id < 0) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    if (key_id == 0) {
        const auto old_serial = task.request_key_auth_serial;
        task.request_key_auth_serial = 0;
        if (old_serial) {
            usize old_index = 0;
            if (find_slot_locked(old_serial, old_index)) {
                drop_reference_locked(old_index);
            }
        }
        return 0;
    }
    if (static_cast<u64>(key_id) > UINT32_MAX) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    char description[MINIOS_FS_KEYRING_HEX_DIGITS + 1]{};
    format_serial_hex(static_cast<u32>(key_id), description);
    usize found_index = 0;
    const auto found = lookup_request_key_rings_locked(task, KeyKind::MINIOS_FS_KEYRING_KIND_REQUEST_KEY_AUTH,
                                                       description, found_index);
    if (found < 0) {
        return found == MINIOS_FS_KEYRING_LOOKUP_NOT_FOUND ? MINIOS_FS_KEYRING_ERR_ENOKEY : found;
    }
    const auto& auth = g_keyring_objects[found_index];
    if (auth.request_key_target_serial != static_cast<u32>(key_id)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    take_reference_locked(found_index);
    const auto old_serial = task.request_key_auth_serial;
    task.request_key_auth_serial = static_cast<u32>(found);
    if (old_serial) {
        usize old_index = 0;
        if (find_slot_locked(old_serial, old_index)) {
            drop_reference_locked(old_index);
        }
    }
    return found;
}

i64 keyring_instantiate(sched::Task& task, i64 key_id, const u8* payload, usize payload_size, i64 ring_id) {
    if (payload_size > MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
        return MINIOS_FS_KEYRING_ERR_EMSGSIZE;
    }
    if (payload_size && !payload) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    usize auth_index = 0;
    usize target_index = 0;
    const auto auth_result = check_assumed_auth_locked(task, key_id, auth_index, target_index);
    if (auth_result < 0) {
        return auth_result;
    }
    u32 destination_serial = 0;
    usize destination_index = 0;
    bool has_destination = false;
    const auto destination_result = resolve_instantiation_destination_locked(
        task, g_keyring_objects[auth_index], ring_id, destination_serial, destination_index, has_destination);
    if (destination_result < 0) {
        return destination_result;
    }
    if (has_destination) {
        const auto linked = link_object_locked(target_index, destination_index);
        if (linked < 0) {
            return linked;
        }
    }
    auto& target = g_keyring_objects[target_index];
    target.size = static_cast<u32>(payload_size);
    if (payload_size) {
        memcpy(target.payload, payload, payload_size);
    }
    target.request_key_reject_error = 0;
    target.state = MINIOS_FS_KEYRING_STATE_VALID;
    notify_locked(target, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_INSTANTIATED);
    auto& auth = g_keyring_objects[auth_index];
    auth.state = MINIOS_FS_KEYRING_STATE_INVALIDATED;
    notify_locked(auth, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_INVALIDATED);
    task.request_key_auth_serial = 0;
    drop_reference_locked(auth_index);
    return 0;
}

i64 keyring_reject(sched::Task& task, i64 key_id, u32 timeout, u32 error, i64 ring_id) {
    if (error < MINIOS_FS_KEYRING_REQUEST_KEY_REJECT_ERROR_MIN ||
        error > MINIOS_FS_KEYRING_REQUEST_KEY_REJECT_ERROR_MAX) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (error == MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTARTSYS ||
        error == MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTARTNOINTR) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (error == MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTARTNOHAND ||
        error == MINIOS_FS_KEYRING_REQUEST_KEY_ERRNO_ERESTART_RESTARTBLOCK) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    usize auth_index = 0;
    usize target_index = 0;
    const auto auth_result = check_assumed_auth_locked(task, key_id, auth_index, target_index);
    if (auth_result < 0) {
        return auth_result;
    }
    u32 destination_serial = 0;
    usize destination_index = 0;
    bool has_destination = false;
    const auto destination_result = resolve_instantiation_destination_locked(
        task, g_keyring_objects[auth_index], ring_id, destination_serial, destination_index, has_destination);
    if (destination_result < 0) {
        return destination_result;
    }
    if (has_destination) {
        const auto linked = link_object_locked(target_index, destination_index);
        if (linked < 0) {
            return linked;
        }
    }
    auto& target = g_keyring_objects[target_index];
    target.size = 0;
    target.request_key_reject_error = error;
    target.state = MINIOS_FS_KEYRING_STATE_NEGATIVE;
    if (timeout > 0) {
        const auto now = now_ticks();
        const auto seconds = static_cast<u64>(timeout);
        const auto max_seconds = (UINT64_MAX - now) / MINIOS_FS_KEYRING_TICKS_PER_SECOND;
        if (seconds > max_seconds) {
            target.expiry_tick = UINT64_MAX;
        } else {
            target.expiry_tick = now + seconds * MINIOS_FS_KEYRING_TICKS_PER_SECOND;
        }
    } else {
        target.expiry_tick = MINIOS_FS_KEYRING_NEVER_EXPIRES;
    }
    notify_locked(target, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_INSTANTIATED, 0U - error);
    auto& auth = g_keyring_objects[auth_index];
    auth.state = MINIOS_FS_KEYRING_STATE_INVALIDATED;
    notify_locked(auth, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_INVALIDATED);
    task.request_key_auth_serial = 0;
    drop_reference_locked(auth_index);
    return 0;
}

i64 keyring_set_reqkey_keyring(sched::Task& task, i64 defl) {
    if (!task.process) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto old = static_cast<i64>(task.process->request_key_default_keyring);
    if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_NO_CHANGE) {
        return old;
    }
    if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_THREAD) {
        const auto result = resolve_serial_locked(&task, MINIOS_FS_KEYRING_SPEC_THREAD, true, true);
        if (result < 0) {
            return result;
        }
    } else if (defl == MINIOS_FS_KEYRING_REQKEY_DEFL_PROCESS) {
        const auto result = resolve_serial_locked(&task, MINIOS_FS_KEYRING_SPEC_PROCESS, true, true);
        if (result < 0) {
            return result;
        }
    } else if (defl != MINIOS_FS_KEYRING_REQKEY_DEFL_DEFAULT && defl != MINIOS_FS_KEYRING_REQKEY_DEFL_SESSION) {
        if (defl != MINIOS_FS_KEYRING_REQKEY_DEFL_USER && defl != MINIOS_FS_KEYRING_REQKEY_DEFL_USER_SESSION) {
            if (defl != MINIOS_FS_KEYRING_REQKEY_DEFL_REQUESTOR) {
                return MINIOS_FS_KEYRING_ERR_EINVAL;
            }
        }
    }
    task.process->request_key_default_keyring = static_cast<u32>(defl);
    return old;
}

i64 keyring_update(sched::Task& task, i64 key_id, const u8* payload, usize payload_size) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (object.kind == KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return MINIOS_FS_KEYRING_ERR_EOPNOTSUPP;
    }
    i64 payload_error = 0;
    if (!validate_payload_locked_free(object.kind, payload, payload_size, payload_error)) {
        return payload_error;
    }
    object.size = static_cast<u32>(payload_size);
    if (payload_size) {
        memcpy(object.payload, payload, payload_size);
    }
    notify_locked(object, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_UPDATED);
    return 0;
}

i64 keyring_revoke(sched::Task& task, i64 key_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& object = g_keyring_objects[index];
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (object.state == MINIOS_FS_KEYRING_STATE_INVALIDATED) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    if (is_expired_locked(object)) {
        return MINIOS_FS_KEYRING_ERR_EKEYEXPIRED;
    }
    if (object.state != MINIOS_FS_KEYRING_STATE_REVOKED) {
        object.state = MINIOS_FS_KEYRING_STATE_REVOKED;
        notify_locked(object, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_REVOKED);
    }
    return 0;
}

i64 keyring_invalidate(sched::Task& task, i64 key_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& object = g_keyring_objects[index];
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (object.state != MINIOS_FS_KEYRING_STATE_VALID) {
        return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
    }
    if (is_expired_locked(object)) {
        return MINIOS_FS_KEYRING_ERR_EKEYEXPIRED;
    }
    object.state = MINIOS_FS_KEYRING_STATE_INVALIDATED;
    notify_locked(object, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_INVALIDATED);
    return 0;
}

i64 keyring_clear(sched::Task& task, i64 ring_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, ring_id, false, true);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[index];
    const auto state = state_error_locked(ring);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    clear_ring_members_locked(index);
    return 0;
}

i64 keyring_unlink(sched::Task& task, i64 key_id, i64 ring_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto key_serial = resolve_serial_locked(&task, key_id, false, false);
    if (key_serial < 0) {
        return key_serial;
    }
    const auto ring_serial = resolve_serial_locked(&task, ring_id, false, true);
    if (ring_serial < 0) {
        return ring_serial;
    }
    usize key_index = 0;
    usize ring_index = 0;
    if (!find_slot_locked(static_cast<u32>(key_serial), key_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    if (!find_slot_locked(static_cast<u32>(ring_serial), ring_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[ring_index];
    const auto ring_state = state_error_locked(ring);
    if (ring_state < 0) {
        return ring_state;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    return unlink_object_locked(key_index, ring_index);
}

i64 keyring_link(sched::Task& task, i64 key_id, i64 ring_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto key_serial = resolve_serial_locked(&task, key_id, false, false);
    if (key_serial < 0) {
        return key_serial;
    }
    const auto ring_serial = resolve_serial_locked(&task, ring_id, false, true);
    if (ring_serial < 0) {
        return ring_serial;
    }
    usize key_index = 0;
    usize ring_index = 0;
    if (!find_slot_locked(static_cast<u32>(key_serial), key_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    if (!find_slot_locked(static_cast<u32>(ring_serial), ring_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& key = g_keyring_objects[key_index];
    auto& ring = g_keyring_objects[ring_index];
    const auto key_state = state_error_locked(key);
    if (key_state < 0) {
        return key_state;
    }
    const auto ring_state = state_error_locked(ring);
    if (ring_state < 0) {
        return ring_state;
    }
    if (ring.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (!has_permission_locked(key, &task, MINIOS_FS_KEYRING_PERMISSION_LINK)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    return link_object_locked(key_index, ring_index);
}

i64 keyring_restrict(sched::Task& task, i64 ring_id) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, ring_id, false, true);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& ring = g_keyring_objects[index];
    const auto state = state_error_locked(ring);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(ring, &task, MINIOS_FS_KEYRING_PERMISSION_SETATTR)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    ring.restricted = true;
    notify_locked(ring, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_SETATTR);
    return 0;
}

i64 keyring_setperm(sched::Task& task, i64 key_id, u32 perm) {
    if ((perm & ~MINIOS_FS_KEYRING_PERMISSION_VALID_MASK) != 0) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_SETATTR)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    object.perm = perm;
    notify_locked(object, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_SETATTR);
    return 0;
}

i64 keyring_chown(sched::Task& task, i64 key_id, i64 uid, i64 gid) {
    if (uid < -1 || gid < -1) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    if (uid > UINT32_MAX || gid > UINT32_MAX) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    const auto privileged = caller_privileged(&task);
    if (!privileged) {
        if (!task.process) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
        if (task.credentials.fsuid != object.uid) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
        if (uid != -1 && uid != static_cast<i64>(object.uid)) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
        if (gid != -1 && !caller_in_group(task.credentials, static_cast<u32>(gid))) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
    }
    if (uid != -1) {
        object.uid = static_cast<u32>(uid);
    }
    if (gid != -1) {
        object.gid = static_cast<u32>(gid);
    }
    notify_locked(object, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_SETATTR);
    return 0;
}

i64 keyring_set_timeout(sched::Task& task, i64 key_id, i64 seconds) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, false, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& object = g_keyring_objects[index];
    const auto state = state_error_locked(object);
    if (state < 0) {
        return state;
    }
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_SETATTR)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (seconds <= 0) {
        object.expiry_tick = MINIOS_FS_KEYRING_NEVER_EXPIRES;
    } else {
        const auto now = now_ticks();
        const auto seconds_u64 = static_cast<u64>(seconds);
        const auto max_seconds = (UINT64_MAX - now) / MINIOS_FS_KEYRING_TICKS_PER_SECOND;
        object.expiry_tick =
            seconds_u64 > max_seconds ? UINT64_MAX : now + seconds_u64 * MINIOS_FS_KEYRING_TICKS_PER_SECOND;
    }
    notify_locked(object, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_SETATTR);
    return 0;
}

i64 keyring_move(sched::Task& task, i64 key_id, i64 from_ring, i64 to_ring, u32 flags) {
    if ((flags & ~MINIOS_FS_KEYRING_FLAG_MOVE_EXCL) != 0) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto key_serial = resolve_serial_locked(&task, key_id, false, false);
    if (key_serial < 0) {
        return key_serial;
    }
    const auto from_serial = resolve_serial_locked(&task, from_ring, false, true);
    if (from_serial < 0) {
        return from_serial;
    }
    const auto to_serial = resolve_serial_locked(&task, to_ring, false, true);
    if (to_serial < 0) {
        return to_serial;
    }
    if (from_serial == to_serial) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    usize key_index = 0;
    usize from_index = 0;
    usize to_index = 0;
    if (!find_slot_locked(static_cast<u32>(key_serial), key_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    if (!find_slot_locked(static_cast<u32>(from_serial), from_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    if (!find_slot_locked(static_cast<u32>(to_serial), to_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& key = g_keyring_objects[key_index];
    auto& from = g_keyring_objects[from_index];
    auto& to = g_keyring_objects[to_index];
    const auto key_state = state_error_locked(key);
    if (key_state < 0) {
        return key_state;
    }
    if (to.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (!has_permission_locked(from, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (!has_permission_locked(to, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    bool in_from = false;
    for (u32 i = 0; i < from.member_count; ++i) {
        if (from.members[i] == key.serial) {
            in_from = true;
            break;
        }
    }
    if (!in_from) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    bool already_linked = false;
    for (u32 i = 0; i < to.member_count; ++i) {
        if (to.members[i] == key.serial) {
            already_linked = true;
            break;
        }
    }
    if (already_linked) {
        if ((flags & MINIOS_FS_KEYRING_FLAG_MOVE_EXCL) != 0) {
            return MINIOS_FS_KEYRING_ERR_EEXIST;
        }
        return unlink_object_locked(key_index, from_index);
    }
    usize existing_index = 0;
    const auto existing = find_member_by_description_locked(to_index, key.kind, key.description, existing_index);
    if (existing >= 0 && existing != key_serial) {
        if ((flags & MINIOS_FS_KEYRING_FLAG_MOVE_EXCL) != 0) {
            return MINIOS_FS_KEYRING_ERR_EEXIST;
        }
        const auto displaced = unlink_object_locked(existing_index, to_index);
        if (displaced < 0) {
            return displaced;
        }
    }
    const auto linked = link_object_locked(key_index, to_index);
    if (linked < 0) {
        return linked;
    }
    return unlink_object_locked(key_index, from_index);
}

i64 keyring_watch(sched::Task& task, i64 key_id, WatchQueue& queue, i32 tag) {
    if (tag < -1 || tag > UINT8_MAX) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto serial = resolve_serial_locked(&task, key_id, true, false);
    if (serial < 0) {
        return serial;
    }
    usize index = 0;
    if (!find_slot_locked(static_cast<u32>(serial), index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& object = g_keyring_objects[index];
    if (!has_permission_locked(object, &task, MINIOS_FS_KEYRING_PERMISSION_VIEW)) {
        return MINIOS_FS_KEYRING_ERR_EACCES;
    }
    const auto state = state_error_locked(object);
    if (tag >= 0 && state < 0) {
        return state;
    }
    return detail::subscribe_key(queue, object.serial, tag);
}

i64 keyring_capabilities(u8* out, usize capacity, usize& required) {
    required = MINIOS_FS_KEYRING_CAPS_BYTES;
    if (!out || !capacity) {
        return 0;
    }
    out[0] = static_cast<u8>(MINIOS_FS_KEYRING_CAPABILITY_FLAGS0_VALUE);
    if (capacity > 1) {
        out[1] = static_cast<u8>(MINIOS_FS_KEYRING_CAPABILITY_FLAGS1_VALUE);
    }
    return 0;
}

void reset_persistent_expiry_locked(KeyObject& object) {
    const auto now = now_ticks();
    const auto max_seconds = (UINT64_MAX - now) / MINIOS_FS_KEYRING_TICKS_PER_SECOND;
    if (MINIOS_FS_KEYRING_PERSISTENT_EXPIRY_SECONDS > max_seconds) {
        object.expiry_tick = UINT64_MAX;
        return;
    }
    object.expiry_tick = now + MINIOS_FS_KEYRING_PERSISTENT_EXPIRY_SECONDS * MINIOS_FS_KEYRING_TICKS_PER_SECOND;
}

i64 keyring_get_persistent(sched::Task& task, u32 uid, i64 destination_ring) {
    if (!task.process) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& cred = task.credentials;
    auto target_uid = uid;
    if (uid == UINT32_MAX) {
        target_uid = cred.uid;
    } else if (uid != cred.uid && uid != cred.euid) {
        if (!proc::userns::capable(cred, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SETUID)) {
            return MINIOS_FS_KEYRING_ERR_EPERM;
        }
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto destination_serial = resolve_serial_locked(&task, destination_ring, true, true);
    if (destination_serial < 0) {
        return destination_serial;
    }
    usize destination_index = 0;
    if (!find_slot_locked(static_cast<u32>(destination_serial), destination_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    auto& destination = g_keyring_objects[destination_index];
    const auto destination_state = state_error_locked(destination);
    if (destination_state < 0) {
        return destination_state;
    }
    if (!has_permission_locked(destination, &task, MINIOS_FS_KEYRING_PERMISSION_WRITE)) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    if (destination.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    auto* const record = find_or_create_user_record_locked(target_uid, true);
    if (!record) {
        return MINIOS_FS_KEYRING_ERR_ENOSPC;
    }
    usize persistent_index = 0;
    i64 serial = MINIOS_FS_KEYRING_ERR_ENOKEY;
    bool existing = false;
    if (record->persistent_serial) {
        if (find_slot_locked(record->persistent_serial, persistent_index)) {
            auto& object = g_keyring_objects[persistent_index];
            if (object.state != MINIOS_FS_KEYRING_STATE_VALID) {
                return MINIOS_FS_KEYRING_ERR_EKEYREVOKED;
            }
            if (is_expired_locked(object)) {
                drop_reference_locked(persistent_index);
                record->persistent_serial = 0;
            } else {
                existing = true;
                serial = static_cast<i64>(object.serial);
            }
        } else {
            record->persistent_serial = 0;
        }
    }
    if (!existing) {
        char description[MINIOS_FS_KEYRING_USER_DESC_BYTES]{};
        append_uid_desc(description, MINIOS_FS_KEYRING_DESC_PERSISTENT_PREFIX, target_uid);
        serial = create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_RING, description, nullptr, 0, target_uid,
                                      cred.fsgid, persistent_index);
        if (serial < 0) {
            return serial;
        }
        ++g_keyring_objects[persistent_index].refs;
        record->persistent_serial = static_cast<u32>(serial);
    }
    auto& persistent = g_keyring_objects[persistent_index];
    if (!has_permission_locked(persistent, &task, MINIOS_FS_KEYRING_PERMISSION_LINK)) {
        if (!existing) {
            reset_persistent_expiry_locked(persistent);
        }
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    const auto linked = link_object_locked(persistent_index, destination_index);
    if (linked < 0) {
        if (!existing) {
            reset_persistent_expiry_locked(persistent);
        }
        return linked;
    }
    reset_persistent_expiry_locked(persistent);
    return serial;
}

i64 keyring_verity_add_cert(const char* description, const u8* cert, usize cert_size) {
    if (!description || !cert) {
        return MINIOS_FS_KEYRING_ERR_EBADMSG;
    }
    if (!cert_size) {
        return MINIOS_FS_KEYRING_ERR_EBADMSG;
    }
    if (cert_size > MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
        return MINIOS_FS_KEYRING_ERR_EMSGSIZE;
    }
    const auto description_length = strlen(description);
    if (description_length >= MINIOS_FS_KEYRING_DESC_MAX_BYTES) {
        return MINIOS_FS_KEYRING_ERR_ENAMETOOLONG;
    }
    i64 payload_error = 0;
    if (!validate_payload_locked_free(KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC, cert, cert_size, payload_error)) {
        return payload_error;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    auto& ring = g_keyring_objects[0];
    if (ring.restricted) {
        return MINIOS_FS_KEYRING_ERR_EPERM;
    }
    usize existing_index = 0;
    const auto existing =
        find_member_by_description_locked(0, KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC, description, existing_index);
    if (existing != MINIOS_FS_KEYRING_ERR_ENOENT) {
        if (existing < 0) {
            return existing;
        }
        auto& member = g_keyring_objects[existing_index];
        const auto state = state_error_locked(member);
        if (state < 0) {
            return state;
        }
        member.size = static_cast<u32>(cert_size);
        memcpy(member.payload, cert, cert_size);
        notify_locked(member, KeyEvent::MINIOS_FS_KEYRING_NOTIFY_UPDATED);
        return existing;
    }
    if (count_kind_locked(KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC) >= MINIOS_FS_KEYRING_CERT_LIMIT) {
        return MINIOS_FS_KEYRING_ERR_ENOSPC;
    }
    usize new_index = 0;
    const auto serial =
        create_object_locked(KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC, description, cert, cert_size, 0, 0, new_index);
    if (serial < 0) {
        return serial;
    }
    const auto linked = link_object_locked(new_index, 0);
    if (linked < 0) {
        release_object_locked(new_index);
        return linked;
    }
    return serial;
}

i64 keyring_verity_clear() {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    clear_ring_members_locked(0);
    return 0;
}

i64 keyring_collect_verity_certs(u8* der_scratch, usize scratch_capacity, lib::Pkcs7Certificate* certs,
                                 usize cert_capacity, usize& count) {
    count = 0;
    if (!der_scratch || !certs) {
        return MINIOS_FS_KEYRING_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    usize ring_index = 0;
    if (!find_slot_locked(MINIOS_FS_KEYRING_FS_VERITY_SERIAL, ring_index)) {
        return MINIOS_FS_KEYRING_ERR_ENOKEY;
    }
    const auto& ring = g_keyring_objects[ring_index];
    usize offset = 0;
    for (u32 i = 0; i < ring.member_count; ++i) {
        usize member_index = 0;
        if (!find_slot_locked(ring.members[i], member_index)) {
            continue;
        }
        const auto& member = g_keyring_objects[member_index];
        if (member.kind != KeyKind::MINIOS_FS_KEYRING_KIND_ASYMMETRIC) {
            continue;
        }
        if (state_error_locked(member) < 0) {
            continue;
        }
        if (count >= cert_capacity) {
            return MINIOS_FS_KEYRING_ERR_ENOSPC;
        }
        if (offset + member.size > scratch_capacity) {
            return MINIOS_FS_KEYRING_ERR_ENOSPC;
        }
        memcpy(der_scratch + offset, member.payload, member.size);
        certs[count].der = der_scratch + offset;
        certs[count].size = member.size;
        offset += member.size;
        ++count;
    }
    return 0;
}

bool keyring_attach_initial_session(sched::Process& process, u32 serial) {
    if (!serial) {
        return true;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    usize index = 0;
    if (!find_slot_locked(serial, index)) {
        return false;
    }
    if (g_keyring_objects[index].kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return false;
    }
    if (process.session_keyring_serial) {
        return false;
    }
    ++g_keyring_objects[index].refs;
    process.session_keyring_serial = serial;
    return true;
}

void keyring_process_forked(const sched::Process& parent, sched::Process& child) {
    if (!parent.session_keyring_serial) {
        return;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    usize index = 0;
    if (!find_slot_locked(parent.session_keyring_serial, index)) {
        return;
    }
    if (g_keyring_objects[index].kind != KeyKind::MINIOS_FS_KEYRING_KIND_RING) {
        return;
    }
    ++g_keyring_objects[index].refs;
    child.session_keyring_serial = parent.session_keyring_serial;
}

void keyring_release_process(sched::Process& process) {
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    const auto pending =
        process.pending_session_keyring_serial.exchange(0, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (pending) {
        usize pending_index = 0;
        if (find_slot_locked(pending, pending_index)) {
            drop_reference_locked(pending_index);
        }
    }
    if (process.session_keyring_serial) {
        usize index = 0;
        if (find_slot_locked(process.session_keyring_serial, index)) {
            drop_reference_locked(index);
        }
        process.session_keyring_serial = 0;
    }
    if (process.process_keyring_serial) {
        usize index = 0;
        if (find_slot_locked(process.process_keyring_serial, index)) {
            drop_reference_locked(index);
        }
        process.process_keyring_serial = 0;
    }
}

void keyring_release_thread(sched::Task& task) {
    if (!task.thread_keyring_serial && !task.request_key_auth_serial) {
        return;
    }
    sync::IrqLockGuard guard(g_keyring_lock);
    ensure_initialized_locked();
    if (task.thread_keyring_serial) {
        usize index = 0;
        if (find_slot_locked(task.thread_keyring_serial, index)) {
            drop_reference_locked(index);
        }
        task.thread_keyring_serial = 0;
    }
    if (task.request_key_auth_serial) {
        usize index = 0;
        if (find_slot_locked(task.request_key_auth_serial, index)) {
            drop_reference_locked(index);
        }
        task.request_key_auth_serial = 0;
    }
}

}  // namespace fs
