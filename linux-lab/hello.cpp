#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>

int main() {
    if (getauxval(AT_PAGESZ) != 4096 || !getauxval(AT_PHDR) || !getauxval(AT_ENTRY)) {
        return 1;
    }
    if (open("/tmp/abi/absent", O_RDONLY) != -1 || errno != ENOENT) {
        return 2;
    }
    rlimit limits{};
    if (getrlimit(RLIMIT_NOFILE, &limits) != 0 || limits.rlim_max < 2048) {
        return 4;
    }
    limits.rlim_cur = 2048;
    if (syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &limits, nullptr) != 0) {
        return 5;
    }
    const auto fd = open("/tmp/linux-sample", O_RDONLY);
    if (fd < 0) {
        return 6;
    }
    const auto high = fcntl(fd, F_DUPFD, 1024);
    if (high != 1024 || close(high) != 0 || close(fd) != 0) {
        return 7;
    }
    char prefix[] = "static-";
    char suffix[] = "musl\n";
    iovec parts[] = {{prefix, sizeof(prefix) - 1}, {suffix, sizeof(suffix) - 1}};
    return writev(STDOUT_FILENO, parts, 2) == 12 ? 0 : 3;
}
