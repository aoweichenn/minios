#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>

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
}  // namespace

int main() {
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
    char prefix[] = "static-";
    char suffix[] = "musl\n";
    iovec parts[] = {{prefix, strlen(prefix)}, {suffix, strlen(suffix)}};
    const auto expected = static_cast<ssize_t>(parts[0].iov_len + parts[1].iov_len);
    const auto sent = writev(STDOUT_FILENO, parts, 2);
    return sent == expected ? 0 : 3;
}
