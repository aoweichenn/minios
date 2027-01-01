#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <linux-lab/pipe.hpp>

namespace pipe_tests {
namespace {
constexpr size_t MINIOS_LAB_PIPE_ATOMIC_BYTES = 4096;
constexpr size_t MINIOS_LAB_PIPE_RECORD_COUNT = 48;
constexpr size_t MINIOS_LAB_PIPE_BULK_BYTES = 8 * 1024 * 1024;
constexpr size_t MINIOS_LAB_PIPE_SHORT_BYTES = 1024;
constexpr size_t MINIOS_LAB_PIPE_WRITER_COUNT = 2;
constexpr int32_t MINIOS_LAB_PIPE_MARKED_FD = 10;
constexpr int32_t MINIOS_LAB_PIPE_KEPT_FD = 11;
constexpr int32_t MINIOS_LAB_PIPE_EXEC_STATUS = 41;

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
    constexpr auto MINIOS_LAB_PIPE_VECTOR_NOWAIT_FLAG = 0x08;
    constexpr auto MINIOS_LAB_PIPE_VECTOR_NOWAIT_FAILURE = 42;
    char empty{};
    const iovec part{&empty, 1};
    const auto ready = syscall(SYS_preadv2, ends[0], &part, 1, -1, 0, MINIOS_LAB_PIPE_VECTOR_NOWAIT_FLAG);
    if (ready != -1 || errno != EAGAIN) {
        return MINIOS_LAB_PIPE_VECTOR_NOWAIT_FAILURE;
    }
    if (fcntl(ends[0], F_GETFL) & O_NONBLOCK) {
        return MINIOS_LAB_PIPE_VECTOR_NOWAIT_FAILURE;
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
    constexpr auto MINIOS_LAB_PIPE_SCATTER_FIRST_BYTES = 3;
    constexpr auto MINIOS_LAB_PIPE_SCATTER_PARTS = 3;
    const iovec input[] = {{result, MINIOS_LAB_PIPE_SCATTER_FIRST_BYTES},
                           {nullptr, 0},
                           {result + MINIOS_LAB_PIPE_SCATTER_FIRST_BYTES,
                            sizeof(result) - MINIOS_LAB_PIPE_SCATTER_FIRST_BYTES}};
    const auto positioned = syscall(SYS_preadv, ends[0], input, MINIOS_LAB_PIPE_SCATTER_PARTS, 0, 0);
    const auto rejected = positioned == -1 && errno == ESPIPE;
    const auto received = readv(ends[0], input, MINIOS_LAB_PIPE_SCATTER_PARTS);
    char extra{};
    const auto eof = read(ends[0], &extra, 1);
    close(ends[0]);
    int32_t status{};
    const auto waited = waitpid(child, &status, 0);
    if (!rejected) {
        constexpr auto MINIOS_LAB_PIPE_POSITION_FAILURE = 40;
        return MINIOS_LAB_PIPE_POSITION_FAILURE;
    }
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

bool waited(pid_t child, int32_t expected) {
    int32_t status = 0;
    const auto pid = waitpid(child, &status, 0);
    if (pid != child || !WIFEXITED(status)) {
        return false;
    }
    return WEXITSTATUS(status) == expected;
}

// 高位识别写者，低位随序号和字节位置变化。大记录允许两个写者交错。
uint8_t pattern(size_t writer, size_t offset) {
    return static_cast<uint8_t>((writer << 7) | ((offset + offset / 127) & 127));
}

int32_t produce(int32_t fd, size_t writer, size_t size, size_t records) {
    uint8_t record[MINIOS_LAB_PIPE_ATOMIC_BYTES + 1];
    for (size_t i = 0; i < records; ++i) {
        for (size_t j = 0; j < size; ++j) {
            record[j] = pattern(writer, i * size + j);
        }
        ssize_t written = 0;
        if (i % 2) {
            const auto split = size / 2;
            iovec parts[] = {{record, split}, {record + split, size - split}};
            written = writev(fd, parts, 2);
        } else {
            written = write(fd, record, size);
        }
        if (written != static_cast<ssize_t>(size)) {
            return 42;
        }
    }
    return 0;
}

bool consume(int32_t fd, size_t writers, size_t size, size_t records) {
    size_t positions[MINIOS_LAB_PIPE_WRITER_COUNT]{};
    size_t total = 0;
    uint8_t buffer[MINIOS_LAB_PIPE_ATOMIC_BYTES];
    for (;;) {
        // 短读取打破记录边界。判断连续性时不能假设一次读取恰好得到一条记录。
        const auto request = writers == 1 ? sizeof(buffer) : 997;
        const auto bytes = read(fd, buffer, request);
        if (bytes < 0) {
            return false;
        }
        if (!bytes) {
            break;
        }
        for (ssize_t i = 0; i < bytes; ++i) {
            const auto writer = static_cast<size_t>(buffer[i] >> 7);
            if (writer >= writers || positions[writer] >= size * records) {
                return false;
            }
            const auto atomic = size <= MINIOS_LAB_PIPE_ATOMIC_BYTES;
            if (atomic && positions[writer] % size != total % size) {
                return false;
            }
            if (buffer[i] != pattern(writer, positions[writer])) {
                return false;
            }
            ++positions[writer];
            ++total;
        }
    }
    return total == writers * size * records;
}

bool transfer(size_t writers, size_t size, size_t records) {
    int32_t data[2]{};
    int32_t start[2]{};
    const auto opened = pipe(data);
    const auto barrier = pipe(start);
    if (opened || barrier) {
        return false;
    }
    pid_t children[MINIOS_LAB_PIPE_WRITER_COUNT]{};
    for (size_t i = 0; i < writers; ++i) {
        const auto child = fork();
        if (!child) {
            close(data[0]);
            close(start[1]);
            char byte{};
            const auto ready = read(start[0], &byte, 1);
            close(start[0]);
            if (ready != 0) {
                _exit(43);
            }
            _exit(produce(data[1], i, size, records));
        }
        if (child < 0) {
            return false;
        }
        children[i] = child;
    }
    close(data[1]);
    close(start[0]);
    const auto live = waitpid(-1, nullptr, WNOHANG);
    close(start[1]);
    const auto valid = consume(data[0], writers, size, records);
    close(data[0]);
    bool passed = valid && live == 0;
    for (size_t i = 0; i < writers; ++i) {
        const auto clean = waited(children[i], 0);
        passed = passed && clean;
    }
    return passed;
}

bool check_types(int32_t reader, int32_t writer) {
    struct stat info{};
    const auto result = fstat(reader, &info);
    if (result || !S_ISFIFO(info.st_mode)) {
        return false;
    }
    const auto offset = lseek(reader, 0, SEEK_SET);
    if (offset != -1 || errno != ESPIPE) {
        return false;
    }
    char byte{};
    const auto bad_read = read(writer, &byte, 1);
    if (bad_read != -1 || errno != EBADF) {
        return false;
    }
    const auto bad_write = write(reader, &byte, 1);
    return bad_write == -1 && errno == EBADF;
}

bool check_copy_error() {
    int32_t ends[2]{};
    const auto opened = pipe2(ends, O_NONBLOCK);
    if (opened) {
        return false;
    }
    const auto types = check_types(ends[0], ends[1]);
    const auto copy = fcntl(ends[1], F_DUPFD_CLOEXEC, MINIOS_LAB_PIPE_MARKED_FD);
    const auto marked = fcntl(copy, F_GETFD);
    close(ends[1]);
    const auto sent = write(copy, "x", 1);
    close(copy);
    const auto rejected = syscall(SYS_read, ends[0], nullptr, 1);
    const auto failure = errno;
    char byte{};
    const auto received = read(ends[0], &byte, 1);
    const auto eof = read(ends[0], &byte, 1);
    close(ends[0]);
    if (!types || marked != FD_CLOEXEC) {
        return false;
    }
    if (sent != 1 || rejected != -1) {
        return false;
    }
    if (failure != EFAULT || eof) {
        return false;
    }
    return received == 1 && byte == 'x';
}

bool check_shared_offset() {
    const auto source = open("/tmp/abi/input", O_RDONLY | O_CLOEXEC);
    const auto spare = dup(source);
    const auto marked = fcntl(source, F_GETFD);
    const auto unmarked = fcntl(spare, F_GETFD);
    char data[2]{};
    const auto first = read(source, data, 1);
    const auto next = read(spare, data + 1, 1);
    close(spare);
    close(source);
    if (marked != FD_CLOEXEC || unmarked) {
        return false;
    }
    if (first != 1 || next != 1) {
        return false;
    }
    return data[0] == 'b' && data[1] == 'u';
}

bool check_limit() {
    rlimit original{};
    const auto query = getrlimit(RLIMIT_NOFILE, &original);
    if (query) {
        return false;
    }
    auto limit = original;
    limit.rlim_cur = 4;  // 已占用三个编号，只剩一个空位。
    const auto lowered = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &limit, nullptr);
    int32_t pair[2]{-1, -1};
    const auto created = pipe(pair);
    const auto failure = errno;
    const auto spare = dup(STDOUT_FILENO);
    close(spare);
    const auto restored = syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &original, nullptr);
    if (lowered || restored) {
        return false;
    }
    if (created != -1 || failure != EMFILE) {
        return false;
    }
    return spare == 3;
}

bool check_full() {
    int32_t ends[2]{};
    const auto opened = pipe2(ends, O_NONBLOCK);
    if (opened) {
        return false;
    }
    uint8_t buffer[MINIOS_LAB_PIPE_ATOMIC_BYTES]{};
    const auto empty = read(ends[0], buffer, sizeof(buffer));
    if (empty != -1 || errno != EAGAIN) {
        return false;
    }
    size_t filled = 0;
    while (filled < MINIOS_LAB_PIPE_BULK_BYTES) {
        const auto sent = write(ends[1], buffer, sizeof(buffer));
        if (sent < 0) {
            break;
        }
        if (sent != sizeof(buffer)) {
            return false;
        }
        filled += sizeof(buffer);
    }
    if (!filled || errno != EAGAIN) {
        return false;
    }
    const auto drained = read(ends[0], buffer, sizeof(buffer));
    const auto resumed = write(ends[1], buffer, sizeof(buffer));
    close(ends[0]);
    sigset_t blocked{};
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    const auto masked = sigprocmask(SIG_BLOCK, &blocked, nullptr);
    const auto broken = write(ends[1], buffer, 1);
    const auto failure = errno;
    close(ends[1]);
    if (masked || broken != -1) {
        return false;
    }
    if (drained != sizeof(buffer) || resumed != sizeof(buffer)) {
        return false;
    }
    return failure == EPIPE;
}

int32_t after_exec() {
    const auto marked = fcntl(MINIOS_LAB_PIPE_MARKED_FD, F_GETFD);
    const auto failure = errno;
    const auto kept = fcntl(MINIOS_LAB_PIPE_KEPT_FD, F_GETFD);
    const auto* const token = getenv("PIPE_TEST");
    if (marked != -1 || failure != EBADF) {
        return 44;
    }
    if (kept || !token) {
        return 45;
    }
    return strcmp(token, "yes") == 0 ? MINIOS_LAB_PIPE_EXEC_STATUS : 46;
}

int32_t before_exec() {
    const auto marked = dup3(STDOUT_FILENO, MINIOS_LAB_PIPE_MARKED_FD, O_CLOEXEC);
    const auto kept = dup2(STDOUT_FILENO, MINIOS_LAB_PIPE_KEPT_FD);
    if (marked < 0 || kept < 0) {
        return 47;
    }
    char name[] = "musl";
    char mode[] = "after-exec";
    char token[] = "PIPE_TEST=yes";
    char* args[]{name, mode, nullptr};
    char* env[]{token, nullptr};
    const auto missing = execve("/tmp/no-such-program", args, env);
    if (missing != -1 || errno != ENOENT) {
        return 48;
    }
    const auto flags = fcntl(marked, F_GETFD);
    if (flags != FD_CLOEXEC) {
        return 49;
    }
    execve("/musl", args, env);
    return 50;
}

bool check_execution() {
    const auto child = fork();
    if (!child) {
        _exit(before_exec());
    }
    if (child < 0) {
        return false;
    }
    const auto success = waited(child, MINIOS_LAB_PIPE_EXEC_STATUS);
    const auto reaped = waitpid(child, nullptr, WNOHANG);
    if (!success || reaped != -1) {
        return false;
    }
    return errno == ECHILD;
}

int32_t report(bool ok, const char* message) {
    if (!ok) {
        return 51;
    }
    const auto bytes = strlen(message);
    const auto sent = write(STDOUT_FILENO, message, bytes);
    return sent == static_cast<ssize_t>(bytes) ? 0 : 52;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2) {
        return 53;
    }
    const auto* const mode = argv[1];
    if (!strcmp(mode, "pipes")) {
        return check_pipes();
    }
    if (!strcmp(mode, "after-exec")) {
        return after_exec();
    }
    if (!strcmp(mode, "faults")) {
        const auto copy = check_copy_error();
        const auto offset = check_shared_offset();
        if (!copy || !offset) {
            return 57;
        }
        const auto limit = check_limit();
        const auto execution = check_execution();
        const auto full = check_full();
        if (!limit || !execution) {
            return 54;
        }
        return report(full, "faults-ok\n");
    }
    if (!strcmp(mode, "records")) {
        constexpr size_t MINIOS_LAB_PIPE_TEST_SIZES[]{512, 513, 4096, 4097};
        for (const auto size : MINIOS_LAB_PIPE_TEST_SIZES) {
            const auto ok = transfer(MINIOS_LAB_PIPE_WRITER_COUNT, size, MINIOS_LAB_PIPE_RECORD_COUNT);
            if (!ok) {
                return 55;
            }
        }
        return report(true, "records-ok\n");
    }
    if (!strcmp(mode, "bulk")) {
        const auto ok =
            transfer(1, MINIOS_LAB_PIPE_ATOMIC_BYTES, MINIOS_LAB_PIPE_BULK_BYTES / MINIOS_LAB_PIPE_ATOMIC_BYTES);
        return report(ok, "bulk-ok\n");
    }
    if (!strcmp(mode, "short")) {
        const auto ok = transfer(1, MINIOS_LAB_PIPE_SHORT_BYTES, 1);
        return report(ok, "short-ok\n");
    }
    return 56;
}
}  // namespace pipe_tests
