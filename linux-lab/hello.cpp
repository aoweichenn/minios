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
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>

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
int32_t check_pipes() {
    int32_t ends[2]{};
    const auto created = pipe2(ends, O_CLOEXEC);
    if (created) {
        return 31;
    }
    const auto marked = fcntl(ends[1], F_GETFD);
    const auto spare = dup(ends[1]);
    const auto unmarked = fcntl(spare, F_GETFD);
    close(spare);
    if (marked != FD_CLOEXEC || unmarked) {
        return 32;
    }
    const auto child = fork();
    if (child < 0) {
        return 33;
    }
    if (!child) {
        close(ends[0]);
        const auto redirected = dup2(ends[1], STDOUT_FILENO);
        close(ends[1]);
        if (redirected != STDOUT_FILENO) {
            _exit(34);
        }
        char first[] = "pipe";
        char second[] = "-ok\n";
        iovec parts[] = {{first, strlen(first)}, {second, strlen(second)}};
        const auto sent = writev(STDOUT_FILENO, parts, 2);
        _exit(sent == 8 ? 19 : 35);
    }
    close(ends[1]);
    char result[16]{};
    const auto received = read(ends[0], result, sizeof(result));
    char extra{};
    const auto eof = read(ends[0], &extra, 1);
    close(ends[0]);
    int32_t status{};
    const auto waited = waitpid(child, &status, 0);
    if (waited != child || !WIFEXITED(status)) {
        return 36;
    }
    if (WEXITSTATUS(status) != 19 || eof) {
        return 37;
    }
    if (received != 8 || memcmp(result, "pipe-ok\n", 8)) {
        return 38;
    }
    const auto sent = write(STDOUT_FILENO, result, static_cast<size_t>(received));
    return sent == received ? 0 : 39;
}
}  // namespace

int main(int32_t argc, char** argv) {
    if (argc == 2 && !strcmp(argv[1], "pipes")) {
        return check_pipes();
    }
    if (argc == 2 && !strcmp(argv[1], "exit-group")) {
        return check_group_exit();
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
