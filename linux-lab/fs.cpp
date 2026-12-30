#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <linux-lab/fs.hpp>

namespace fs_tests {
namespace {
int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

void wait_monotonic_ns(int64_t duration_ns) {
    timespec start{};
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        timespec now{};
        clock_gettime(CLOCK_MONOTONIC, &now);
        const auto elapsed = static_cast<int64_t>(now.tv_sec - start.tv_sec) * 1000000000LL +
                             static_cast<int64_t>(now.tv_nsec - start.tv_nsec);
        if (elapsed >= duration_ns) {
            return;
        }
        sched_yield();
    }
}

bool write_text(int fd, const char* text) {
    const auto length = strlen(text);
    const auto written = write(fd, text, length);
    return written == static_cast<ssize_t>(length);
}

bool read_text(int fd, const char* expected) {
    char buffer[64]{};
    const auto length = strlen(expected);
    const auto got = read(fd, buffer, length);
    return got == static_cast<ssize_t>(length) && memcmp(buffer, expected, length) == 0;
}

int32_t paths() {
    constexpr char MINIOS_LAB_FS_PATHS_DIR[] = "/tmp/abi/fs-paths";
    const auto made = mkdir(MINIOS_LAB_FS_PATHS_DIR, 0777);
    if (made && errno != EEXIST) {
        return 1;
    }
    if (chdir(MINIOS_LAB_FS_PATHS_DIR) != 0) {
        return 2;
    }
    char cwd[128]{};
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, MINIOS_LAB_FS_PATHS_DIR) != 0) {
        return 3;
    }
    char small[4]{};
    if (getcwd(small, sizeof(small)) || errno != ERANGE) {
        return 4;
    }
    auto fd = open("alpha", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "alpha")) {
        return 5;
    }
    close(fd);
    fd = open("./alpha", O_RDONLY);
    if (fd < 0 || !read_text(fd, "alpha")) {
        return 6;
    }
    close(fd);
    if (mkdir("sub", 0755) != 0) {
        return 7;
    }
    const auto dirfd = open(".", O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) {
        return 8;
    }
    fd = openat(dirfd, "sub/beta", O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0 || !write_text(fd, "beta")) {
        return 9;
    }
    close(fd);
    fd = open("../fs-paths/alpha", O_RDONLY);
    if (fd < 0 || !read_text(fd, "alpha")) {
        return 10;
    }
    close(fd);
    const auto subfd = openat(dirfd, "sub", O_RDONLY | O_DIRECTORY);
    if (subfd < 0 || fchdir(subfd) != 0) {
        return 11;
    }
    if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/tmp/abi/fs-paths/sub") != 0) {
        return 12;
    }
    fd = open("gamma", O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "gamma")) {
        return 13;
    }
    close(fd);
    if (rename("gamma", "delta") != 0) {
        return 14;
    }
    if (open("gamma", O_RDONLY) != -1 || errno != ENOENT) {
        return 15;
    }
    fd = open("delta", O_RDONLY);
    if (fd < 0 || !read_text(fd, "gamma")) {
        return 16;
    }
    close(fd);
    if (unlinkat(AT_FDCWD, "delta", 0) != 0) {
        return 17;
    }
    if (fchdir(dirfd) != 0 || chdir("/") != 0) {
        return 18;
    }
    close(subfd);
    close(dirfd);
    if (unlinkat(AT_FDCWD, "/tmp/abi/fs-paths/sub/beta", 0) != 0) {
        return 19;
    }
    if (unlinkat(AT_FDCWD, "/tmp/abi/fs-paths/sub", AT_REMOVEDIR) != 0) {
        return 20;
    }
    if (unlink("/tmp/abi/fs-paths/alpha") != 0) {
        return 21;
    }
    if (unlinkat(AT_FDCWD, MINIOS_LAB_FS_PATHS_DIR, AT_REMOVEDIR) != 0) {
        return 22;
    }
    return report("paths-ok\n");
}

int32_t symlinks() {
    constexpr char MINIOS_LAB_FS_LINKS_DIR[] = "/tmp/abi/fs-links";
    const auto made = mkdir(MINIOS_LAB_FS_LINKS_DIR, 0755);
    if (made && errno != EEXIST) {
        return 1;
    }
    if (chdir(MINIOS_LAB_FS_LINKS_DIR) != 0) {
        return 2;
    }
    auto fd = open("target", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || !write_text(fd, "payload")) {
        return 3;
    }
    close(fd);
    if (symlink("target", "link") != 0) {
        return 4;
    }
    char target[128]{};
    const auto length = readlink("link", target, sizeof(target));
    if (length != 6 || memcmp(target, "target", 6) != 0) {
        return 5;
    }
    char partial[3]{};
    if (readlink("link", partial, sizeof(partial)) != 3 || memcmp(partial, "tar", 3) != 0) {
        return 6;
    }
    struct stat info{};
    if (lstat("link", &info) != 0) {
        return 7;
    }
    if (!S_ISLNK(info.st_mode) || info.st_size != 6) {
        return 7;
    }
    if (stat("link", &info) != 0) {
        return 8;
    }
    if (!S_ISREG(info.st_mode) || info.st_size != 7) {
        return 8;
    }
    fd = open("link", O_RDONLY);
    if (fd < 0 || !read_text(fd, "payload")) {
        return 9;
    }
    close(fd);
    if (mkdir("dir", 0755) != 0) {
        return 10;
    }
    fd = open("dir/file", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || !write_text(fd, "nested")) {
        return 11;
    }
    close(fd);
    if (symlink("dir/file", "link2") != 0 || symlink("dir", "dirlink") != 0) {
        return 12;
    }
    fd = open("link2", O_RDONLY);
    if (fd < 0 || !read_text(fd, "nested")) {
        return 13;
    }
    close(fd);
    fd = open("dirlink/file", O_RDONLY);
    if (fd < 0 || !read_text(fd, "nested")) {
        return 14;
    }
    close(fd);
    if (symlink("newtarget", "dangling") != 0) {
        return 15;
    }
    fd = open("dangling", O_CREAT | O_RDWR, 0600);
    if (fd < 0 || !write_text(fd, "created")) {
        return 16;
    }
    close(fd);
    if (lstat("dangling", &info) != 0 || !S_ISLNK(info.st_mode)) {
        return 17;
    }
    if (stat("newtarget", &info) != 0) {
        return 18;
    }
    if (info.st_size != 7) {
        return 18;
    }
    if (symlink("cycle-b", "cycle-a") != 0 || symlink("cycle-a", "cycle-b") != 0) {
        return 19;
    }
    if (open("cycle-a", O_RDONLY) != -1 || errno != ELOOP) {
        return 20;
    }
    if (link("target", "hard") != 0) {
        return 21;
    }
    if (lstat("target", &info) != 0 || info.st_nlink != 2) {
        return 22;
    }
    const auto dirfd = open(".", O_RDONLY | O_DIRECTORY);
    if (dirfd < 0 || readlinkat(dirfd, "link", target, sizeof(target)) != 6) {
        return 23;
    }
    close(dirfd);
    if (unlink("link") != 0) {
        return 24;
    }
    fd = open("target", O_RDONLY);
    if (fd < 0 || !read_text(fd, "payload")) {
        return 25;
    }
    close(fd);
    if (unlinkat(AT_FDCWD, "hard", AT_REMOVEDIR) != -1 || errno != ENOTDIR) {
        return 26;
    }
    chdir("/");
    return report("symlinks-ok\n");
}

int32_t permissions() {
    constexpr char MINIOS_LAB_FS_PERM_DIR[] = "/tmp/abi/fs-perm";
    constexpr uint32_t MINIOS_LAB_FS_USER_ID = 1000;
    constexpr uint32_t MINIOS_LAB_FS_GROUP_ID = 1000;
    constexpr uint32_t MINIOS_LAB_FS_EXTRA_GROUP_ID = 5000;
    constexpr uint32_t MINIOS_LAB_FS_OTHER_GROUP_ID = 6000;
    constexpr mode_t MINIOS_LAB_FS_OWNED_MODE = 0644;
    const auto made = mkdir(MINIOS_LAB_FS_PERM_DIR, 0777);
    if (made && errno != EEXIST) {
        return 1;
    }
    if (chmod(MINIOS_LAB_FS_PERM_DIR, 0777) != 0 || chown(MINIOS_LAB_FS_PERM_DIR, 1000, 1000) != 0) {
        return 2;
    }
    auto fd = open("/tmp/abi/fs-perm/root-only", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "secret")) {
        return 3;
    }
    close(fd);
    fd = open("/tmp/abi/fs-perm/public", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || !write_text(fd, "public")) {
        return 4;
    }
    close(fd);
    fd = open("/tmp/abi/fs-perm/group-readable", O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0 || !write_text(fd, "group")) {
        return 30;
    }
    close(fd);
    if (chown("/tmp/abi/fs-perm/group-readable", 0, MINIOS_LAB_FS_EXTRA_GROUP_ID) != 0) {
        return 31;
    }
    const auto child = fork();
    if (child < 0) {
        return 5;
    }
    if (!child) {
        if (chdir(MINIOS_LAB_FS_PERM_DIR) != 0) {
            _exit(1);
        }
        const gid_t supplementary[2] = {MINIOS_LAB_FS_EXTRA_GROUP_ID, MINIOS_LAB_FS_OTHER_GROUP_ID};
        if (setgroups(2, supplementary) != 0) {
            _exit(20);
        }
        if (getgroups(0, nullptr) != 2) {
            _exit(21);
        }
        gid_t listed[2]{};
        if (getgroups(2, listed) != 2 || listed[1] != MINIOS_LAB_FS_OTHER_GROUP_ID) {
            _exit(22);
        }
        if (getgroups(1, listed) != -1 || errno != EINVAL) {
            _exit(23);
        }
        if (setresgid(MINIOS_LAB_FS_GROUP_ID, MINIOS_LAB_FS_GROUP_ID, MINIOS_LAB_FS_GROUP_ID) != 0) {
            _exit(2);
        }
        if (setresuid(MINIOS_LAB_FS_USER_ID, MINIOS_LAB_FS_USER_ID, MINIOS_LAB_FS_USER_ID) != 0) {
            _exit(3);
        }
        if (getuid() != MINIOS_LAB_FS_USER_ID || geteuid() != MINIOS_LAB_FS_USER_ID) {
            _exit(4);
        }
        if (getgid() != MINIOS_LAB_FS_GROUP_ID || getegid() != MINIOS_LAB_FS_GROUP_ID) {
            _exit(5);
        }
        if (setuid(0) != -1 || errno != EPERM) {
            _exit(6);
        }
        const auto readable = open("group-readable", O_RDONLY);
        if (readable < 0 || !read_text(readable, "group")) {
            _exit(24);
        }
        close(readable);
        if (setgroups(0, nullptr) != -1 || errno != EPERM) {
            _exit(25);
        }
        if (open("root-only", O_RDONLY) != -1 || errno != EACCES) {
            _exit(7);
        }
        if (open("public", O_WRONLY) != -1 || errno != EACCES) {
            _exit(8);
        }
        if (access("public", R_OK) != 0) {
            _exit(9);
        }
        if (access("root-only", R_OK) != -1 || errno != EACCES) {
            _exit(10);
        }
        const auto old_mask = umask(0077);
        const auto owned = open("owned", O_CREAT | O_RDWR | O_TRUNC, 0666);
        if (owned < 0 || !write_text(owned, "user")) {
            _exit(11);
        }
        struct stat info{};
        if (fstat(owned, &info) != 0) {
            _exit(12);
        }
        if (info.st_uid != MINIOS_LAB_FS_USER_ID || info.st_gid != MINIOS_LAB_FS_GROUP_ID) {
            _exit(13);
        }
        if ((info.st_mode & 0777) != 0600) {
            _exit(14);
        }
        close(owned);
        umask(old_mask);
        if (chmod("owned", 0640) != 0) {
            _exit(15);
        }
        if (fchmodat(AT_FDCWD, "owned", MINIOS_LAB_FS_OWNED_MODE, 0) != 0) {
            _exit(16);
        }
        if (chown("owned", 0, 0) != -1 || errno != EPERM) {
            _exit(17);
        }
        _exit(0);
    }
    int32_t status = 0;
    if (waitpid(child, &status, 0) != child) {
        return 6;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return 20 + (WIFEXITED(status) ? WEXITSTATUS(status) : 40);
    }
    struct stat info{};
    if (stat("/tmp/abi/fs-perm/owned", &info) != 0) {
        return 7;
    }
    if (info.st_uid != MINIOS_LAB_FS_USER_ID || info.st_gid != MINIOS_LAB_FS_GROUP_ID) {
        return 8;
    }
    if ((info.st_mode & 0777) != MINIOS_LAB_FS_OWNED_MODE) {
        return 9;
    }
    if (chown("/tmp/abi/fs-perm/owned", 0, 0) != 0) {
        return 10;
    }
    return report("permissions-ok\n");
}
struct LabCapHeader {
    uint32_t version;
    int32_t pid;
};

struct LabCapData {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};
static_assert(sizeof(LabCapHeader) == 8);
static_assert(sizeof(LabCapData) == 12);

constexpr uint32_t MINIOS_LAB_FS_CAP_VERSION = 0x20080522U;
constexpr uint32_t MINIOS_LAB_FS_CAP_CHOWN = 1U << 0;
constexpr uint32_t MINIOS_LAB_FS_CAP_DAC_OVERRIDE = 1U << 1;
constexpr uint32_t MINIOS_LAB_FS_CAP_FOWNER = 1U << 3;
constexpr uint32_t MINIOS_LAB_FS_CAP_SETGID = 1U << 6;
constexpr uint32_t MINIOS_LAB_FS_CAP_SETUID = 1U << 7;

bool get_capabilities(LabCapData data[2]) {
    LabCapHeader header{MINIOS_LAB_FS_CAP_VERSION, 0};
    data[0] = {};
    data[1] = {};
    return syscall(SYS_capget, &header, data) == 0;
}

bool set_effective_capabilities(uint32_t effective_low) {
    LabCapData current[2]{};
    if (!get_capabilities(current)) {
        return false;
    }
    current[0].effective = effective_low;
    LabCapHeader header{MINIOS_LAB_FS_CAP_VERSION, 0};
    return syscall(SYS_capset, &header, current) == 0;
}

struct LabStatxTimestamp {
    int64_t seconds;
    uint32_t nanoseconds;
    uint32_t reserved;
};

struct LabStatx {
    uint32_t mask;
    uint32_t block_size;
    uint64_t attributes;
    uint32_t links;
    uint32_t uid;
    uint32_t gid;
    uint16_t mode;
    uint16_t reserved0;
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t attributes_mask;
    LabStatxTimestamp atime;
    LabStatxTimestamp btime;
    LabStatxTimestamp ctime;
    LabStatxTimestamp mtime;
    uint32_t device_major;
    uint32_t device_minor;
    uint32_t rdevice_major;
    uint32_t rdevice_minor;
    uint64_t reserved[14];
};
static_assert(sizeof(LabStatx) == 256);

int32_t timestamps() {
    constexpr char MINIOS_LAB_FS_TIME_PATH[] = "/tmp/abi/fs-times";
    constexpr int64_t MINIOS_LAB_FS_TIME_WAIT_NS = 5000000LL;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_BASIC_MASK = 0x7ff;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_ATIME_BIT = 0x20;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_MTIME_BIT = 0x40;
    constexpr uint32_t MINIOS_LAB_FS_TIME_STATX_CTIME_BIT = 0x80;
    unlink(MINIOS_LAB_FS_TIME_PATH);
    auto fd = open(MINIOS_LAB_FS_TIME_PATH, O_CREAT | O_RDWR | O_TRUNC, 0640);
    if (fd < 0 || !write_text(fd, "a")) {
        return 1;
    }
    close(fd);
    struct stat info{};
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 2;
    }
    if (info.st_atim.tv_sec == 0 && info.st_atim.tv_nsec == 0) {
        return 3;
    }
    if (info.st_mtim.tv_sec == 0 && info.st_mtim.tv_nsec == 0) {
        return 4;
    }
    if (info.st_ctim.tv_sec == 0 && info.st_ctim.tv_nsec == 0) {
        return 5;
    }
    const timespec fixed[2] = {{100, 123456789}, {200, 987654321}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, fixed, 0) != 0) {
        return 6;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 7;
    }
    if (info.st_atim.tv_sec != 100 || info.st_atim.tv_nsec != 123456789) {
        return 8;
    }
    if (info.st_mtim.tv_sec != 200 || info.st_mtim.tv_nsec != 987654321) {
        return 9;
    }
    if (info.st_ctim.tv_sec == 0 && info.st_ctim.tv_nsec == 0) {
        return 10;
    }
    LabStatx extended{};
    if (syscall(SYS_statx, AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, 0, MINIOS_LAB_FS_TIME_STATX_BASIC_MASK, &extended) != 0) {
        return 11;
    }
    const auto time_mask =
        MINIOS_LAB_FS_TIME_STATX_ATIME_BIT | MINIOS_LAB_FS_TIME_STATX_MTIME_BIT | MINIOS_LAB_FS_TIME_STATX_CTIME_BIT;
    if ((extended.mask & time_mask) != time_mask) {
        return 12;
    }
    if (extended.atime.seconds != 100 || extended.atime.nanoseconds != 123456789) {
        return 13;
    }
    if (extended.mtime.seconds != 200 || extended.mtime.nanoseconds != 987654321) {
        return 14;
    }
    const timespec partial[2] = {{0, UTIME_OMIT}, {300, 0}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, partial, 0) != 0) {
        return 15;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 16;
    }
    if (info.st_atim.tv_sec != 100 || info.st_mtim.tv_sec != 300) {
        return 17;
    }
    const timespec old[2] = {{0, 1}, {0, 1}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, old, 0) != 0) {
        return 18;
    }
    wait_monotonic_ns(MINIOS_LAB_FS_TIME_WAIT_NS);
    fd = open(MINIOS_LAB_FS_TIME_PATH, O_RDWR);
    if (fd < 0) {
        return 19;
    }
    char byte = 0;
    if (read(fd, &byte, 1) != 1 || byte != 'a') {
        return 20;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 21;
    }
    if (info.st_atim.tv_sec == 0 && info.st_atim.tv_nsec == 1) {
        return 22;
    }
    if (write_text(fd, "b") == false) {
        return 23;
    }
    if (fstat(fd, &info) != 0) {
        return 24;
    }
    const auto changed_mtime = info.st_mtim.tv_sec != 0 || info.st_mtim.tv_nsec != 1;
    if (!changed_mtime) {
        return 25;
    }
    close(fd);
    const timespec earlier[2] = {{1, 1}, {1, 1}};
    if (utimensat(AT_FDCWD, MINIOS_LAB_FS_TIME_PATH, earlier, 0) != 0) {
        return 26;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 27;
    }
    const auto before_ctime = info.st_ctim;
    wait_monotonic_ns(MINIOS_LAB_FS_TIME_WAIT_NS);
    if (chmod(MINIOS_LAB_FS_TIME_PATH, 0600) != 0) {
        return 28;
    }
    if (stat(MINIOS_LAB_FS_TIME_PATH, &info) != 0) {
        return 29;
    }
    if (info.st_ctim.tv_sec == before_ctime.tv_sec && info.st_ctim.tv_nsec == before_ctime.tv_nsec) {
        return 30;
    }
    if (info.st_mtim.tv_sec != 1 || info.st_mtim.tv_nsec != 1) {
        return 31;
    }
    unlink(MINIOS_LAB_FS_TIME_PATH);
    return report("timestamps-ok\n");
}
int32_t capabilities() {
    constexpr char MINIOS_LAB_FS_CAP_PATH[] = "/tmp/abi/fs-capabilities";
    constexpr uint32_t MINIOS_LAB_FS_CAP_OWNER = 1000;
    LabCapData caps[2]{};
    if (!get_capabilities(caps)) {
        return 1;
    }
    const auto required = MINIOS_LAB_FS_CAP_CHOWN | MINIOS_LAB_FS_CAP_DAC_OVERRIDE | MINIOS_LAB_FS_CAP_FOWNER |
                          MINIOS_LAB_FS_CAP_SETGID | MINIOS_LAB_FS_CAP_SETUID;
    if ((caps[0].effective & required) != required || (caps[0].permitted & required) != required) {
        return 2;
    }
    unlink(MINIOS_LAB_FS_CAP_PATH);
    auto fd = open(MINIOS_LAB_FS_CAP_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0 || !write_text(fd, "cap")) {
        return 3;
    }
    close(fd);
    if (chown(MINIOS_LAB_FS_CAP_PATH, MINIOS_LAB_FS_CAP_OWNER, MINIOS_LAB_FS_CAP_OWNER) != 0) {
        return 4;
    }
    const auto low_effective = caps[0].effective;
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_DAC_OVERRIDE)) {
        return 5;
    }
    if (open(MINIOS_LAB_FS_CAP_PATH, O_WRONLY) != -1 || errno != EACCES) {
        return 6;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 7;
    }
    fd = open(MINIOS_LAB_FS_CAP_PATH, O_RDONLY);
    if (fd < 0) {
        return 8;
    }
    close(fd);
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_CHOWN)) {
        return 9;
    }
    if (chown(MINIOS_LAB_FS_CAP_PATH, 0, 0) != -1 || errno != EPERM) {
        return 10;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 11;
    }
    if (chown(MINIOS_LAB_FS_CAP_PATH, 0, 0) != 0) {
        return 12;
    }
    if (chown(MINIOS_LAB_FS_CAP_PATH, MINIOS_LAB_FS_CAP_OWNER, MINIOS_LAB_FS_CAP_OWNER) != 0) {
        return 24;
    }
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_FOWNER)) {
        return 13;
    }
    if (chmod(MINIOS_LAB_FS_CAP_PATH, 0644) != -1 || errno != EPERM) {
        return 14;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 15;
    }
    if (chmod(MINIOS_LAB_FS_CAP_PATH, 0644) != 0) {
        return 16;
    }
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_SETUID)) {
        return 17;
    }
    if (setuid(MINIOS_LAB_FS_CAP_OWNER) != -1 || errno != EPERM) {
        return 18;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 19;
    }
    if (!set_effective_capabilities(low_effective & ~MINIOS_LAB_FS_CAP_SETGID)) {
        return 20;
    }
    if (setgid(MINIOS_LAB_FS_CAP_OWNER) != -1 || errno != EPERM) {
        return 21;
    }
    if (!set_effective_capabilities(low_effective)) {
        return 22;
    }
    if (!get_capabilities(caps) || (caps[0].effective & required) != required) {
        return 23;
    }
    unlink(MINIOS_LAB_FS_CAP_PATH);
    return report("capabilities-ok\n");
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2) {
        return -1;
    }
    if (!strcmp(argv[1], "paths")) {
        return paths();
    }
    if (!strcmp(argv[1], "symlinks")) {
        return symlinks();
    }
    if (!strcmp(argv[1], "permissions")) {
        return permissions();
    }
    if (!strcmp(argv[1], "timestamps")) {
        return timestamps();
    }
    if (!strcmp(argv[1], "capabilities")) {
        return capabilities();
    }
    return -1;
}
}  // namespace fs_tests
