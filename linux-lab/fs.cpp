#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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
    return -1;
}
}  // namespace fs_tests
