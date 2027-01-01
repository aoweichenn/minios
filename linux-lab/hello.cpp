#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>

#include <linux-lab/compile.hpp>
#include <linux-lab/fs.hpp>
#include <linux-lab/http.hpp>
#include <linux-lab/ipv6.hpp>
#include <linux-lab/mmap.hpp>
#include <linux-lab/pipe.hpp>
#include <linux-lab/process.hpp>
#include <linux-lab/sysvipc.hpp>
#include <linux-lab/tail.hpp>
#include <linux-lab/tty.hpp>

namespace {
constexpr uint64_t MINIOS_LAB_AUXV_PAGE_BYTES = 4096;
constexpr uint64_t MINIOS_LAB_FD_SOFT_LIMIT = 2048;
constexpr int32_t MINIOS_LAB_FD_DUPLICATE_START = 1024;
// 两边的启动脚本都提供独立的空白 /tmp/linux-sample。跨过原有的 64 KiB 分段再追加一个向量。
bool check_file_io() {
    constexpr size_t MINIOS_LAB_FILE_HEAD_BYTES = 65537;
    static char payload[MINIOS_LAB_FILE_HEAD_BYTES]{};
    // 两个尾字节分别来自 writev 的第二段和读写描述符的追加操作。
    static char result[MINIOS_LAB_FILE_HEAD_BYTES + 2]{};
    payload[0] = 'a';
    payload[MINIOS_LAB_FILE_HEAD_BYTES - 1] = 'b';
    char tail = 'c';
    iovec parts[] = {{payload, sizeof(payload)}, {&tail, 1}};
    const auto out = open("/tmp/linux-sample", O_WRONLY | O_APPEND);
    if (out < 0) {
        return false;
    }
    const auto written = writev(out, parts, 2);
    const auto closed = close(out);
    if (closed || written != static_cast<ssize_t>(sizeof(payload) + sizeof(tail))) {
        return false;
    }
    // O_APPEND only moves the write position. An initial read starts at byte zero.
    const auto both = open("/tmp/linux-sample", O_RDWR | O_APPEND);
    if (both < 0) {
        return false;
    }
    char first{};
    const auto initial = read(both, &first, sizeof(first));
    const char marker = 'd';
    const auto appended = write(both, &marker, sizeof(marker));
    const auto done = close(both);
    if (initial != 1 || first != payload[0]) {
        return false;
    }
    if (done || appended != 1) {
        return false;
    }
    const auto in = open("/tmp/linux-sample", O_RDONLY);
    if (in < 0) {
        return false;
    }
    const auto count = read(in, result, sizeof(result));
    const auto released = close(in);
    if (released || count != written + appended) {
        return false;
    }
    if (memcmp(result, payload, sizeof(payload)) != 0) {
        return false;
    }
    return result[sizeof(payload)] == tail && result[sizeof(payload) + 1] == marker;
}
constexpr auto MINIOS_LAB_VECTOR_PAIR_COUNT = 2;
constexpr auto MINIOS_LAB_VECTOR_TRIPLE_COUNT = 3;
constexpr auto MINIOS_LAB_VECTOR_LIMIT_COUNT = 1024;
constexpr char MINIOS_LAB_VECTOR_CONTENT[] = "abcdef";
constexpr auto MINIOS_LAB_VECTOR_CONTENT_BYTES = sizeof(MINIOS_LAB_VECTOR_CONTENT) - 1;

bool vector_positions(decltype(STDIN_FILENO) fd) {
    constexpr auto MINIOS_LAB_VECTOR_SPLIT_BYTES = 2;
    char payload[sizeof(MINIOS_LAB_VECTOR_CONTENT)]{};
    memcpy(payload, MINIOS_LAB_VECTOR_CONTENT, sizeof(payload));
    const iovec source[] = {{payload, MINIOS_LAB_VECTOR_SPLIT_BYTES},
                            {nullptr, 0},
                            {payload + MINIOS_LAB_VECTOR_SPLIT_BYTES,
                             MINIOS_LAB_VECTOR_CONTENT_BYTES - MINIOS_LAB_VECTOR_SPLIT_BYTES}};
    if (lseek(fd, 1, SEEK_SET) != 1) {
        return false;
    }
    if (syscall(SYS_pwritev, fd, source, MINIOS_LAB_VECTOR_TRIPLE_COUNT, 0, 0) != MINIOS_LAB_VECTOR_CONTENT_BYTES) {
        return false;
    }
    char data[sizeof(payload)]{};
    const iovec target[] = {{data, 1}, {data + 1, sizeof(data) - 1}};
    if (syscall(SYS_preadv, fd, target, MINIOS_LAB_VECTOR_PAIR_COUNT, 0, 0) != MINIOS_LAB_VECTOR_CONTENT_BYTES) {
        return false;
    }
    if (memcmp(data, payload, sizeof(data)) || lseek(fd, 0, SEEK_CUR) != 1) {
        return false;
    }
    const auto shared = dup(fd);
    if (shared < 0) {
        return false;
    }
    const auto count = readv(shared, target, MINIOS_LAB_VECTOR_PAIR_COUNT);
    close(shared);
    constexpr auto MINIOS_LAB_VECTOR_REMAINING_BYTES = MINIOS_LAB_VECTOR_CONTENT_BYTES - 1;
    if (count != MINIOS_LAB_VECTOR_REMAINING_BYTES || memcmp(data, payload + 1, MINIOS_LAB_VECTOR_REMAINING_BYTES)) {
        return false;
    }
    return lseek(fd, 0, SEEK_CUR) == MINIOS_LAB_VECTOR_CONTENT_BYTES &&
           !readv(fd, target, MINIOS_LAB_VECTOR_PAIR_COUNT);
}

bool vector_snapshot(decltype(STDIN_FILENO) fd) {
    // The first byte overwrites the length of the second user entry.
    // Only the initial length may be used for the second transfer.
    iovec parts[MINIOS_LAB_VECTOR_PAIR_COUNT]{};
    char data[MINIOS_LAB_VECTOR_CONTENT_BYTES]{};
    parts[0] = {&parts[1].iov_len, 1};
    parts[1] = {data, 1};
    if (lseek(fd, 0, SEEK_SET) || readv(fd, parts, MINIOS_LAB_VECTOR_PAIR_COUNT) != MINIOS_LAB_VECTOR_PAIR_COUNT) {
        return false;
    }
    if (data[0] != MINIOS_LAB_VECTOR_CONTENT[1] || data[1]) {
        return false;
    }
    static iovec many[MINIOS_LAB_VECTOR_LIMIT_COUNT]{};
    many[MINIOS_LAB_VECTOR_LIMIT_COUNT - 1] = {data, 1};
    if (readv(fd, many, MINIOS_LAB_VECTOR_LIMIT_COUNT) != 1 ||
        data[0] != MINIOS_LAB_VECTOR_CONTENT[MINIOS_LAB_VECTOR_PAIR_COUNT]) {
        return false;
    }
    if (syscall(SYS_readv, fd, 1, MINIOS_LAB_VECTOR_LIMIT_COUNT + 1) != -1 || errno != EINVAL) {
        return false;
    }
    if (syscall(SYS_readv, fd, 1, 1) != -1 || errno != EFAULT) {
        return false;
    }
    if (syscall(SYS_pwritev, fd, parts, 1, -1, 0) != -1 || errno != EINVAL) {
        return false;
    }
    parts[1] = {data, SIZE_MAX};
    if (syscall(SYS_writev, fd, parts, MINIOS_LAB_VECTOR_PAIR_COUNT) != -1 || errno != EINVAL) {
        return false;
    }
    constexpr auto MINIOS_LAB_VECTOR_FINAL_OFFSET = MINIOS_LAB_VECTOR_PAIR_COUNT + 1;
    return syscall(SYS_readv, fd, 1, 0) == 0 && lseek(fd, 0, SEEK_CUR) == MINIOS_LAB_VECTOR_FINAL_OFFSET;
}

bool vector_v2(decltype(STDIN_FILENO) fd) {
    constexpr auto MINIOS_LAB_VECTOR_DSYNC_FLAG = 0x02;
    constexpr auto MINIOS_LAB_VECTOR_SYNC_FLAG = 0x04;
    constexpr auto MINIOS_LAB_VECTOR_APPEND_FLAG = 0x10;
    constexpr auto MINIOS_LAB_VECTOR_NOAPPEND_FLAG = 0x20;
    constexpr auto MINIOS_LAB_VECTOR_INVALID_FLAG = 0x10000;
    constexpr auto MINIOS_LAB_VECTOR_BOTH_FLAGS = MINIOS_LAB_VECTOR_APPEND_FLAG | MINIOS_LAB_VECTOR_NOAPPEND_FLAG;
    constexpr char MINIOS_LAB_VECTOR_UPDATED_TEXT[] = "YbcdefX";
    constexpr auto MINIOS_LAB_VECTOR_UPDATED_BYTES = sizeof(MINIOS_LAB_VECTOR_UPDATED_TEXT) - 1;
    auto marker = MINIOS_LAB_VECTOR_UPDATED_TEXT[MINIOS_LAB_VECTOR_UPDATED_BYTES - 1];
    const iovec part{&marker, 1};
    if (lseek(fd, 1, SEEK_SET) != 1) {
        return false;
    }
    const auto append = MINIOS_LAB_VECTOR_APPEND_FLAG | MINIOS_LAB_VECTOR_DSYNC_FLAG;
    if (syscall(SYS_pwritev2, fd, &part, 1, 0, 0, append) != 1 || lseek(fd, 0, SEEK_CUR) != 1) {
        return false;
    }
    if ((fcntl(fd, F_GETFL) & O_APPEND) || fcntl(fd, F_SETFL, O_APPEND)) {
        return false;
    }
    marker = MINIOS_LAB_VECTOR_UPDATED_TEXT[0];
    const auto overwrite = MINIOS_LAB_VECTOR_NOAPPEND_FLAG | MINIOS_LAB_VECTOR_SYNC_FLAG;
    if (syscall(SYS_pwritev2, fd, &part, 1, 0, 0, overwrite) != 1 || !(fcntl(fd, F_GETFL) & O_APPEND)) {
        return false;
    }
    if (syscall(SYS_pwritev2, fd, &part, 1, 0, 0, MINIOS_LAB_VECTOR_BOTH_FLAGS) != -1 || errno != EINVAL) {
        return false;
    }
    if (syscall(SYS_preadv2, fd, &part, 1, 0, 0, MINIOS_LAB_VECTOR_INVALID_FLAG) != -1 || errno != EOPNOTSUPP) {
        return false;
    }
    char data[sizeof(MINIOS_LAB_VECTOR_UPDATED_TEXT)]{};
    const iovec all{data, sizeof(data)};
    if (syscall(SYS_preadv2, fd, &all, 1, 0, 0, 0) != MINIOS_LAB_VECTOR_UPDATED_BYTES) {
        return false;
    }
    if (memcmp(data, MINIOS_LAB_VECTOR_UPDATED_TEXT, sizeof(data)) || lseek(fd, 0, SEEK_CUR) != 1) {
        return false;
    }
    if (syscall(SYS_preadv2, fd, &part, 1, -1, 0, 0) != 1 || marker != MINIOS_LAB_VECTOR_UPDATED_TEXT[1]) {
        return false;
    }
    if (syscall(SYS_pwritev2, fd, &part, 1, -1, 0, 0) != 1) {
        return false;
    }
    return lseek(fd, 0, SEEK_CUR) == MINIOS_LAB_VECTOR_UPDATED_BYTES + 1;
}

bool check_vector_io() {
    constexpr char MINIOS_LAB_VECTOR_TEST_PATH[] = "/tmp/vector-io";
    const auto fd = open(MINIOS_LAB_VECTOR_TEST_PATH, O_CREAT | O_RDWR | O_TRUNC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return false;
    }
    const auto positions = vector_positions(fd) && vector_snapshot(fd);
    const auto passed = positions && vector_v2(fd);
    const auto closed = close(fd);
    const auto removed = unlink(MINIOS_LAB_VECTOR_TEST_PATH);
    return passed && !(closed || removed);
}

bool expect_open_error(const char* path, int32_t flags, int32_t expected) {
    const auto fd = open(path, flags, 0600);
    if (fd >= 0) {
        close(fd);
        return false;
    }
    return errno == expected;
}

bool check_create_truncate(rlimit limits) {
    constexpr char MINIOS_LAB_OPEN_TEST_PATH[] = "/tmp/create-truncate";
    constexpr int32_t MINIOS_LAB_OPEN_EXCLUSIVE_FLAGS = O_RDWR | O_CREAT | O_EXCL;
    const auto file = open(MINIOS_LAB_OPEN_TEST_PATH, MINIOS_LAB_OPEN_EXCLUSIVE_FLAGS, 0600);
    if (file < 0) {
        return false;
    }
    const auto written = write(file, "original", strlen("original"));
    const auto released = close(file);
    if (written != 8 || released) {
        return false;
    }
    const auto exists = expect_open_error(MINIOS_LAB_OPEN_TEST_PATH, MINIOS_LAB_OPEN_EXCLUSIVE_FLAGS | O_TRUNC, EEXIST);
    const auto directory = expect_open_error("/tmp", O_WRONLY | O_TRUNC, EISDIR);
    const auto bad_parent = expect_open_error("/tmp/create-truncate/child", O_CREAT | O_WRONLY, ENOTDIR);
    const auto wrong_type = expect_open_error(MINIOS_LAB_OPEN_TEST_PATH, O_DIRECTORY | O_RDONLY, ENOTDIR);
    if (!exists || !directory) {
        return false;
    }
    if (!bad_parent || !wrong_type) {
        return false;
    }
    auto small = limits;
    small.rlim_cur = 3;
    const auto lowered = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &small, nullptr);
    const auto full = expect_open_error(MINIOS_LAB_OPEN_TEST_PATH, O_WRONLY | O_TRUNC, EMFILE);
    const auto restored = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &limits, nullptr);
    if (lowered || restored) {
        return false;
    }
    const auto reader = open(MINIOS_LAB_OPEN_TEST_PATH, O_RDONLY);
    char data[8]{};
    const auto count = read(reader, data, sizeof(data));
    if (!full || count != sizeof(data)) {
        return false;
    }
    if (memcmp(data, "original", sizeof(data))) {
        return false;
    }
    const auto truncated = open(MINIOS_LAB_OPEN_TEST_PATH, O_RDONLY | O_TRUNC);
    const auto readonly_eof = read(truncated, data, sizeof(data));
    const auto denied = write(truncated, "x", 1);
    const auto failure = errno;
    const auto released_reader = close(truncated);
    if (readonly_eof || released_reader) {
        return false;
    }
    if (denied != -1 || failure != EBADF) {
        return false;
    }
    const auto empty = open(MINIOS_LAB_OPEN_TEST_PATH, O_CREAT | O_TRUNC | O_RDWR, 0600);
    const auto eof = read(empty, data, sizeof(data));
    const auto closed = close(empty);
    const auto done = close(reader);
    if (closed || done) {
        return false;
    }
    return eof == 0;
}
constexpr size_t MINIOS_LAB_THREAD_WORKER_COUNT = 4;
constexpr int32_t MINIOS_LAB_FUTEX_WAIT_PRIVATE = 128;
constexpr int32_t MINIOS_LAB_FUTEX_WAKE_PRIVATE = 129;
constexpr int32_t MINIOS_LAB_THREAD_INCREMENT_COUNT = 64;
thread_local int32_t tls_value = 7;

constexpr char MINIOS_LAB_APPEND_TEST_PATH[] = "/tmp/concurrent-append";
constexpr size_t MINIOS_LAB_APPEND_PART_BYTES = 1025;
constexpr size_t MINIOS_LAB_APPEND_RECORD_BYTES = 2 * MINIOS_LAB_APPEND_PART_BYTES;
constexpr size_t MINIOS_LAB_APPEND_RECORD_COUNT = 8;

bool append_records(int32_t slot) {
    const auto fd = open(MINIOS_LAB_APPEND_TEST_PATH, O_APPEND | O_WRONLY);
    if (fd < 0) {
        return false;
    }
    char payload[MINIOS_LAB_APPEND_PART_BYTES];
    memset(payload, 'A' + slot, sizeof(payload));
    iovec pair[] = {{payload, sizeof(payload)}, {payload, sizeof(payload)}};
    for (size_t i = 0; i < MINIOS_LAB_APPEND_RECORD_COUNT; ++i) {
        const auto written = writev(fd, pair, 2);
        if (written != static_cast<ssize_t>(MINIOS_LAB_APPEND_RECORD_BYTES)) {
            close(fd);
            return false;
        }
    }
    const auto closed = close(fd);
    return !closed;
}

bool check_records(int32_t fd) {
    size_t counts[MINIOS_LAB_THREAD_WORKER_COUNT]{};
    char record[MINIOS_LAB_APPEND_RECORD_BYTES];
    for (size_t i = 0; i < MINIOS_LAB_THREAD_WORKER_COUNT * MINIOS_LAB_APPEND_RECORD_COUNT; ++i) {
        const auto size = read(fd, record, sizeof(record));
        if (size != sizeof(record)) {
            return false;
        }
        const auto writer = static_cast<size_t>(record[0] - 'A');
        if (writer >= MINIOS_LAB_THREAD_WORKER_COUNT) {
            return false;
        }
        ++counts[writer];
        for (const auto byte : record) {
            if (byte != record[0]) {
                return false;
            }
        }
    }
    for (const auto count : counts) {
        if (count != MINIOS_LAB_APPEND_RECORD_COUNT) {
            return false;
        }
    }
    const auto eof = read(fd, record, 1);
    return !eof;
}

struct SharedState {
    int32_t parent;
    int32_t descriptor;
    int32_t arrived = 0;
    int32_t gate = 0;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    int32_t total = 0;
};

void* run_worker(void* argument) {
    auto& state = *static_cast<SharedState*>(argument);
    const auto tid = static_cast<int32_t>(syscall(SYS_gettid));
    const auto process = getpid();
    const auto initial = tls_value;
    tls_value = tid;
    const auto slot = __atomic_fetch_add(&state.arrived, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &state.arrived, MINIOS_LAB_FUTEX_WAKE_PRIVATE, 1);
    while (!__atomic_load_n(&state.gate, __ATOMIC_SEQ_CST)) {
        const auto waited = syscall(SYS_futex, &state.gate, MINIOS_LAB_FUTEX_WAIT_PRIVATE, 0, nullptr);
        if (waited < 0 && errno != EAGAIN) {
            return nullptr;
        }
    }
    if (process != state.parent || tid == process) {
        return nullptr;
    }
    if (initial != 7 || tls_value != tid) {
        return nullptr;
    }
    if (!slot) {
        const auto closed = close(state.descriptor);
        if (closed) {
            return nullptr;
        }
    }
    const auto appended = append_records(slot);
    if (!appended) {
        return nullptr;
    }
    for (int32_t i = 0; i < MINIOS_LAB_THREAD_INCREMENT_COUNT; ++i) {
        const auto acquired = pthread_mutex_lock(&state.lock);
        if (acquired) {
            return nullptr;
        }
        ++state.total;
        const auto released = pthread_mutex_unlock(&state.lock);
        if (released) {
            return nullptr;
        }
    }
    return argument;
}

bool check_threads() {
    const auto pid = getpid();
    const auto fd = open("/tmp/linux-sample", O_RDONLY);
    const auto records = open(MINIOS_LAB_APPEND_TEST_PATH, O_RDWR | O_TRUNC | O_CREAT, 0600);
    if (records < 0 || fd < 0) {
        return false;
    }
    SharedState state{pid, fd};
    const timespec instant{0, 1};
    const auto mismatch = syscall(SYS_futex, &state.gate, MINIOS_LAB_FUTEX_WAIT_PRIVATE, 1, nullptr);
    if (mismatch != -1 || errno != EAGAIN) {
        return false;
    }
    const auto timeout = syscall(SYS_futex, &state.gate, MINIOS_LAB_FUTEX_WAIT_PRIVATE, 0, &instant);
    if (timeout != -1 || errno != ETIMEDOUT) {
        return false;
    }
    tls_value = 99;
    pthread_t threads[MINIOS_LAB_THREAD_WORKER_COUNT]{};
    for (auto& worker : threads) {
        const auto created = pthread_create(&worker, nullptr, run_worker, &state);
        if (created) {
            return false;
        }
    }
    for (;;) {
        const auto observed = __atomic_load_n(&state.arrived, __ATOMIC_SEQ_CST);
        if (observed == MINIOS_LAB_THREAD_WORKER_COUNT) {
            break;
        }
        const auto waited = syscall(SYS_futex, &state.arrived, MINIOS_LAB_FUTEX_WAIT_PRIVATE, observed, nullptr);
        if (waited < 0 && errno != EAGAIN) {
            return false;
        }
    }
    __atomic_store_n(&state.gate, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &state.gate, MINIOS_LAB_FUTEX_WAKE_PRIVATE, INT32_MAX);
    for (const auto worker : threads) {
        void* result = nullptr;
        const auto joined = pthread_join(worker, &result);
        if (joined || result != &state) {
            return false;
        }
    }
    const auto intact = check_records(records);
    const auto released = close(records);
    if (!intact || released) {
        return false;
    }
    const auto closed = close(fd);
    if (closed != -1 || errno != EBADF) {
        return false;
    }
    return tls_value == 99 && state.total == MINIOS_LAB_THREAD_WORKER_COUNT * MINIOS_LAB_THREAD_INCREMENT_COUNT;
}
void* terminate_group(void* arg) {
    auto* const gate = static_cast<int32_t*>(arg);
    while (!__atomic_load_n(gate, __ATOMIC_SEQ_CST)) {
        syscall(SYS_futex, gate, MINIOS_LAB_FUTEX_WAIT_PRIVATE, 0, nullptr);
    }
    constexpr char MINIOS_LAB_THREAD_GROUP_MESSAGE[] = "exit-group\n";
    const auto length = strlen(MINIOS_LAB_THREAD_GROUP_MESSAGE);
    const auto written = write(STDOUT_FILENO, MINIOS_LAB_THREAD_GROUP_MESSAGE, length);
    syscall(SYS_exit_group, written == static_cast<ssize_t>(length) ? 23 : 24);
    return nullptr;
}

int32_t check_group_exit() {
    pthread_t worker{};
    int32_t gate = 0;
    const auto created = pthread_create(&worker, nullptr, terminate_group, &gate);
    if (created) {
        return 11;
    }
    __atomic_store_n(&gate, 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &gate, MINIOS_LAB_FUTEX_WAKE_PRIVATE, 1);
    syscall(SYS_futex, &gate, MINIOS_LAB_FUTEX_WAIT_PRIVATE, 1, nullptr);
    return 12;
}
}  // namespace

namespace {
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_DESCRIBE = 6;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_READ = 11;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_INSTANTIATE = 12;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_NEGATE = 13;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_ASSUME_AUTHORITY = 16;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_GET_SECURITY = 17;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_REJECT = 19;
constexpr unsigned long MINIOS_LAB_REQUEST_KEY_KEYCTL_INSTANTIATE_IOV = 20;
constexpr long MINIOS_LAB_REQUEST_KEY_SPEC_REQKEY_AUTH = -7;
constexpr long MINIOS_LAB_REQUEST_KEY_SPEC_REQUESTOR = -8;
constexpr size_t MINIOS_LAB_REQUEST_KEY_CALLOUT_BYTES = 128;
constexpr size_t MINIOS_LAB_REQUEST_KEY_DESCRIBE_BYTES = 192;
constexpr char MINIOS_LAB_REQUEST_KEY_AUTH_PREFIX[] = ".request_key_auth;";
constexpr int32_t MINIOS_LAB_REQUEST_KEY_HELPER_ARGC = 8;
constexpr int32_t MINIOS_LAB_REQUEST_KEY_HELPER_BASE = 10;
constexpr uint32_t MINIOS_LAB_REQUEST_KEY_NEGATE_TIMEOUT = 1;

bool parse_decimal_long(const char* text, long& out) {
    if (!text || !text[0]) {
        return false;
    }
    long value = 0;
    for (const char* p = text; *p; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        value = value * 10 + (*p - '0');
        if (value > 0x7fffffffL) {
            return false;
        }
    }
    out = value;
    return true;
}

int32_t run_request_key_helper(char** argv) {
    long target = 0;
    if (!parse_decimal_long(argv[2], target) || target <= 0) {
        return MINIOS_LAB_REQUEST_KEY_HELPER_BASE;
    }
    long ignored = 0;
    for (int32_t i = 3; i < MINIOS_LAB_REQUEST_KEY_HELPER_ARGC; ++i) {
        if (!parse_decimal_long(argv[i], ignored)) {
            return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 1;
        }
    }
    const auto assumed = syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_ASSUME_AUTHORITY, target, 0, 0, 0);
    if (assumed < 0) {
        return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 2;
    }
    char auth_description[MINIOS_LAB_REQUEST_KEY_DESCRIBE_BYTES]{};
    const auto described =
        syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_DESCRIBE, MINIOS_LAB_REQUEST_KEY_SPEC_REQKEY_AUTH,
                reinterpret_cast<unsigned long>(auth_description), sizeof(auth_description) - 1, 0);
    const auto auth_prefix_length = strlen(MINIOS_LAB_REQUEST_KEY_AUTH_PREFIX);
    if (described <= 0 || strncmp(auth_description, MINIOS_LAB_REQUEST_KEY_AUTH_PREFIX, auth_prefix_length) != 0) {
        return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 10;
    }
    if (syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_GET_SECURITY, MINIOS_LAB_REQUEST_KEY_SPEC_REQKEY_AUTH, 0, 0,
                0) != 1) {
        return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 11;
    }
    char callout[MINIOS_LAB_REQUEST_KEY_CALLOUT_BYTES]{};
    const auto callout_length =
        syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_READ, MINIOS_LAB_REQUEST_KEY_SPEC_REQKEY_AUTH,
                reinterpret_cast<unsigned long>(callout), sizeof(callout) - 1, 0);
    if (callout_length < 0 || callout_length >= static_cast<long>(sizeof(callout))) {
        return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 3;
    }
    callout[callout_length] = '\0';
    if (strcmp(callout, "fail") == 0) {
        return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 4;
    }
    if (strcmp(callout, "negate") == 0) {
        const auto result = syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_NEGATE, target,
                                    MINIOS_LAB_REQUEST_KEY_NEGATE_TIMEOUT, MINIOS_LAB_REQUEST_KEY_SPEC_REQUESTOR, 0);
        return result == 0 ? 0 : MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 5;
    }
    constexpr char MINIOS_LAB_REQUEST_KEY_REJECT_PREFIX[] = "reject:";
    const auto reject_prefix_length = strlen(MINIOS_LAB_REQUEST_KEY_REJECT_PREFIX);
    if (strncmp(callout, MINIOS_LAB_REQUEST_KEY_REJECT_PREFIX, reject_prefix_length) == 0) {
        long error = 0;
        if (!parse_decimal_long(callout + reject_prefix_length, error)) {
            return MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 6;
        }
        const auto result =
            syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_REJECT, target, MINIOS_LAB_REQUEST_KEY_NEGATE_TIMEOUT,
                    error, MINIOS_LAB_REQUEST_KEY_SPEC_REQUESTOR);
        return result == 0 ? 0 : MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 7;
    }
    if (strcmp(callout, "iov") == 0) {
        constexpr char MINIOS_LAB_REQUEST_KEY_IOV_FIRST[] = "io";
        constexpr char MINIOS_LAB_REQUEST_KEY_IOV_SECOND[] = "v-payload";
        iovec parts[] = {{const_cast<char*>(MINIOS_LAB_REQUEST_KEY_IOV_FIRST), 2},
                         {const_cast<char*>(MINIOS_LAB_REQUEST_KEY_IOV_SECOND), 9}};
        const auto result = syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_INSTANTIATE_IOV, target,
                                    reinterpret_cast<unsigned long>(parts), 2, MINIOS_LAB_REQUEST_KEY_SPEC_REQUESTOR);
        return result == 0 ? 0 : MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 8;
    }
    const auto result =
        syscall(SYS_keyctl, MINIOS_LAB_REQUEST_KEY_KEYCTL_INSTANTIATE, target, reinterpret_cast<unsigned long>(callout),
                callout_length, MINIOS_LAB_REQUEST_KEY_SPEC_REQUESTOR);
    return result == 0 ? 0 : MINIOS_LAB_REQUEST_KEY_HELPER_BASE + 9;
}

int32_t check_rename() {
    constexpr char MINIOS_LAB_RENAME_SOURCE_PATH[] = "/tmp/rename-a";
    constexpr char MINIOS_LAB_RENAME_TARGET_PATH[] = "/tmp/rename-b";
    const auto src = open(MINIOS_LAB_RENAME_SOURCE_PATH, O_CREAT | O_RDWR, 0600);
    const auto old = open(MINIOS_LAB_RENAME_TARGET_PATH, O_CREAT | O_RDWR, 0600);
    if (src < 0 || old < 0) {
        return 1;
    }
    const auto first = write(src, "new", 3);
    const auto second = write(old, "old", 3);
    if (first != 3 || second != 3) {
        return 2;
    }
    constexpr uint32_t MINIOS_LAB_RENAME_NOREPLACE_FLAG = 1;
    const auto refused = syscall(SYS_renameat2, AT_FDCWD, MINIOS_LAB_RENAME_SOURCE_PATH, AT_FDCWD,
                                 MINIOS_LAB_RENAME_TARGET_PATH, MINIOS_LAB_RENAME_NOREPLACE_FLAG);
    if (refused != -1 || errno != EEXIST) {
        return 3;
    }
    const auto moved =
        syscall(SYS_renameat2, AT_FDCWD, MINIOS_LAB_RENAME_SOURCE_PATH, AT_FDCWD, MINIOS_LAB_RENAME_TARGET_PATH, 0);
    if (moved) {
        return 4;
    }
    const auto gone = open(MINIOS_LAB_RENAME_SOURCE_PATH, O_RDONLY);
    if (gone != -1 || errno != ENOENT) {
        return 5;
    }
    const auto current = open(MINIOS_LAB_RENAME_TARGET_PATH, O_RDONLY);
    char text[3];
    const auto count = read(current, text, sizeof(text));
    if (count != 3 || memcmp(text, "new", 3)) {
        return 6;
    }
    const auto position = lseek(old, 0, SEEK_SET);
    if (position) {
        return 7;
    }
    const auto retained = read(old, text, sizeof(text));
    if (retained != 3 || memcmp(text, "old", 3)) {
        return 8;
    }
    close(old);
    close(src);
    close(current);
    constexpr char MINIOS_LAB_RENAME_SUCCESS_LINE[] = "rename-ok\n";
    const auto sent = write(1, MINIOS_LAB_RENAME_SUCCESS_LINE, strlen(MINIOS_LAB_RENAME_SUCCESS_LINE));
    return sent == static_cast<ssize_t>(strlen(MINIOS_LAB_RENAME_SUCCESS_LINE)) ? 0 : 9;
}
}  // namespace

int main(int32_t argc, char** argv) {
    if (argc == MINIOS_LAB_REQUEST_KEY_HELPER_ARGC && !strcmp(argv[1], "create")) {
        return run_request_key_helper(argv);
    }
    if (argc == 2 && !strcmp(argv[1], "exit-group")) {
        return check_group_exit();
    }
    if (argc == 2 && !strcmp(argv[1], "rename")) {
        return check_rename();
    }
    if (argc == 2 && !strcmp(argv[1], "routes")) {
        return http_tests::routes();
    }
    if (argc == 2 && !strcmp(argv[1], "http")) {
        return http_tests::run();
    }
    if (argc > 1) {
        const auto ipv6_result = ipv6_tests::run(argc, argv);
        if (ipv6_result >= 0) {
            return ipv6_result;
        }
        const auto compile_result = compile_tests::run(argc, argv);
        if (compile_result >= 0) {
            return compile_result;
        }
        const auto tail_result = tail_tests::run(argc, argv);
        if (tail_result >= 0) {
            return tail_result;
        }
        const auto tty_result = tty_tests::run(argc, argv);
        if (tty_result >= 0) {
            return tty_result;
        }
        const auto sysvipc_result = sysvipc_tests::run(argc, argv);
        if (sysvipc_result >= 0) {
            return sysvipc_result;
        }
        const auto mmap_result = mmap_tests::run(argc, argv);
        if (mmap_result >= 0) {
            return mmap_result;
        }
        const auto fs_result = fs_tests::run(argc, argv);
        if (fs_result >= 0) {
            return fs_result;
        }
        const auto result = process_tests::run(argc, argv);
        if (result >= 0) {
            return result;
        }
        return pipe_tests::run(argc, argv);
    }
    if (getauxval(AT_PAGESZ) != MINIOS_LAB_AUXV_PAGE_BYTES) {
        return 1;
    }
    if (!getauxval(AT_PHDR) || !getauxval(AT_ENTRY)) {
        return 1;
    }
    const auto absent = open("/tmp/abi/absent", O_RDONLY);
    if (absent != -1 || errno != ENOENT) {
        return 2;
    }
    rlimit limits{};
    const auto queried = getrlimit(RLIMIT_NOFILE, &limits);
    if (queried != 0 || limits.rlim_max < MINIOS_LAB_FD_SOFT_LIMIT) {
        return 4;
    }
    // 两个系统都要返回修改前的软上限，再通过独立查询确认新值。
    const auto original = limits;
    limits.rlim_cur = MINIOS_LAB_FD_SOFT_LIMIT;
    rlimit previous{};
    const auto updated = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &limits, &previous);
    if (updated != 0 || previous.rlim_cur != original.rlim_cur) {
        return 5;
    }
    rlimit current{};
    const auto verified = getrlimit(RLIMIT_NOFILE, &current);
    if (verified != 0 || current.rlim_cur != MINIOS_LAB_FD_SOFT_LIMIT) {
        return 5;
    }
    if (current.rlim_max != original.rlim_max) {
        return 5;
    }
    const auto fd = open("/tmp/linux-sample", O_RDONLY);
    if (fd < 0) {
        return 6;
    }
    const auto high = fcntl(fd, F_DUPFD, MINIOS_LAB_FD_DUPLICATE_START);
    const auto closed = close(fd);
    if (high < 0) {
        return 7;
    }
    const auto high_closed = close(high);
    if (high != MINIOS_LAB_FD_DUPLICATE_START) {
        return 7;
    }
    if (closed != 0 || high_closed != 0) {
        return 7;
    }
    const auto passed = check_file_io();
    if (!passed) {
        return 8;
    }
    if (!check_vector_io()) {
        constexpr auto MINIOS_LAB_VECTOR_TEST_FAILURE = 11;
        return MINIOS_LAB_VECTOR_TEST_FAILURE;
    }
    const auto created = check_create_truncate(current);
    if (!created) {
        return 9;
    }
    constexpr size_t MINIOS_LAB_THREAD_TEST_ROUNDS = 4;
    for (size_t i = 0; i < MINIOS_LAB_THREAD_TEST_ROUNDS; ++i) {
        const auto threaded = check_threads();
        if (!threaded) {
            return 10;
        }
    }
    char prefix[] = "static-";
    char suffix[] = "musl\n";
    iovec parts[] = {{prefix, strlen(prefix)}, {suffix, strlen(suffix)}};
    const auto expected = static_cast<ssize_t>(parts[0].iov_len + parts[1].iov_len);
    const auto sent = writev(STDOUT_FILENO, parts, 2);
    return sent == expected ? 0 : 3;
}
