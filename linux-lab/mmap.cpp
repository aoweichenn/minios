#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <linux-lab/mmap.hpp>

namespace mmap_tests {
namespace {
constexpr size_t MINIOS_LAB_MMAP_PAGE_BYTES = 4096;
constexpr uintptr_t MINIOS_LAB_MMAP_FIXED_BASE = 0x60000000ULL;
constexpr uintptr_t MINIOS_LAB_MMAP_GROWSDOWN_BASE = 0x62000000ULL;
constexpr uintptr_t MINIOS_LAB_MMAP_NONGROW_BASE = 0x63000000ULL;
constexpr uintptr_t MINIOS_LAB_MMAP_MADVISE_BASE = 0x64000000ULL;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_NORMAL = 0;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_RANDOM = 1;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_SEQUENTIAL = 2;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_WILLNEED = 3;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_DONTNEED = 4;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_FREE = 8;
constexpr uint64_t MINIOS_LAB_MMAP_MADV_BAD = 99;

int32_t report(const char* line) {
    const auto size = strlen(line);
    const auto n = write(STDOUT_FILENO, line, size);
    return n == static_cast<ssize_t>(size) ? 0 : 99;
}

bool child_faults(void* address, bool write_access) {
    const auto child = fork();
    if (child < 0) {
        return false;
    }
    if (!child) {
        if (write_access) {
            *static_cast<volatile uint8_t*>(address) = 1;
        } else {
            volatile auto value = *static_cast<volatile uint8_t*>(address);
            (void)value;
        }
        _exit(0);
    }
    int32_t status = 0;
    const auto waited = waitpid(child, &status, 0);
    return waited == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV;
}

int32_t check_anonymous() {
    auto* const base = static_cast<uint8_t*>(
        mmap(nullptr, 2 * MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    if (base == MAP_FAILED) {
        return 1;
    }
    if (base[0] != 0 || base[MINIOS_LAB_MMAP_PAGE_BYTES] != 0) {
        return 2;
    }
    base[0] = 0x5a;
    base[MINIOS_LAB_MMAP_PAGE_BYTES] = 0xa5;
    if (mprotect(base, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ) != 0) {
        return 3;
    }
    if (base[0] != 0x5a) {
        return 4;
    }
    if (!child_faults(base, true)) {
        return 5;
    }
    if (mprotect(base, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE) != 0) {
        return 6;
    }
    base[0] = 0x3c;
    if (base[0] != 0x3c) {
        return 7;
    }
    if (mprotect(base, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_NONE) != 0) {
        return 8;
    }
    if (!child_faults(base, false)) {
        return 9;
    }
    if (mprotect(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE) != 0) {
        return 10;
    }
    if (base[MINIOS_LAB_MMAP_PAGE_BYTES] != 0xa5) {
        return 11;
    }
    if (munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES) != 0) {
        return 12;
    }
    if (!child_faults(base, false)) {
        return 13;
    }
    const auto fixed = reinterpret_cast<void*>(MINIOS_LAB_MMAP_FIXED_BASE);
    auto* const first = static_cast<uint8_t*>(mmap(fixed, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE,
                                                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    if (first != fixed) {
        return 14;
    }
    first[0] = 0x77;
    auto* const second = static_cast<uint8_t*>(mmap(fixed, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE,
                                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    if (second != fixed || second[0] != 0) {
        return 15;
    }
    const auto exists =
        mmap(fixed, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (exists != MAP_FAILED || errno != EEXIST) {
        return 16;
    }
    if (munmap(second, MINIOS_LAB_MMAP_PAGE_BYTES) != 0) {
        return 17;
    }
    return 0;
}

int32_t check_growsdown() {
    auto* const base = static_cast<uint8_t*>(mmap(reinterpret_cast<void*>(MINIOS_LAB_MMAP_GROWSDOWN_BASE),
                                                  MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE,
                                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_GROWSDOWN, -1, 0));
    if (base != reinterpret_cast<void*>(MINIOS_LAB_MMAP_GROWSDOWN_BASE)) {
        return 1;
    }
    base[0] = 0x11;
    auto* const lower = base - MINIOS_LAB_MMAP_PAGE_BYTES;
    lower[0] = 0x22;
    if (lower[0] != 0x22) {
        return 2;
    }
    auto* const lower_two = base - 2 * MINIOS_LAB_MMAP_PAGE_BYTES;
    lower_two[0] = 0x33;
    if (lower_two[0] != 0x33) {
        return 3;
    }
    if (base[0] != 0x11) {
        return 4;
    }
    if (munmap(lower_two, 3 * MINIOS_LAB_MMAP_PAGE_BYTES) != 0) {
        return 5;
    }
    auto* const plain =
        static_cast<uint8_t*>(mmap(reinterpret_cast<void*>(MINIOS_LAB_MMAP_NONGROW_BASE), MINIOS_LAB_MMAP_PAGE_BYTES,
                                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    if (plain != reinterpret_cast<void*>(MINIOS_LAB_MMAP_NONGROW_BASE)) {
        return 6;
    }
    if (!child_faults(plain - MINIOS_LAB_MMAP_PAGE_BYTES, false)) {
        return 7;
    }
    if (munmap(plain, MINIOS_LAB_MMAP_PAGE_BYTES) != 0) {
        return 8;
    }
    return 0;
}

int32_t check_madvise() {
    auto* const base = static_cast<uint8_t*>(mmap(reinterpret_cast<void*>(MINIOS_LAB_MMAP_MADVISE_BASE),
                                                  2 * MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ | PROT_WRITE,
                                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    if (base != reinterpret_cast<void*>(MINIOS_LAB_MMAP_MADVISE_BASE)) {
        return 1;
    }
    memset(base, 0x5a, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
    if (madvise(base, MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_MADV_DONTNEED) != 0) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 2;
    }
    for (size_t i = 0; i < MINIOS_LAB_MMAP_PAGE_BYTES; ++i) {
        if (base[i] != 0) {
            munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
            return 3;
        }
    }
    if (base[MINIOS_LAB_MMAP_PAGE_BYTES] != 0x5a) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 4;
    }
    if (madvise(base + MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_MADV_FREE) != 0) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 5;
    }
    if (base[MINIOS_LAB_MMAP_PAGE_BYTES] != 0x5a) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 6;
    }
    const uint64_t benign[] = {MINIOS_LAB_MMAP_MADV_NORMAL, MINIOS_LAB_MMAP_MADV_RANDOM,
                               MINIOS_LAB_MMAP_MADV_SEQUENTIAL, MINIOS_LAB_MMAP_MADV_WILLNEED};
    for (const auto advice : benign) {
        if (madvise(base, MINIOS_LAB_MMAP_PAGE_BYTES, static_cast<int32_t>(advice)) != 0) {
            munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
            return 7;
        }
    }
    errno = 0;
    if (madvise(base + 1, MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_MADV_DONTNEED) != -1 || errno != EINVAL) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 8;
    }
    errno = 0;
    if (madvise(base, MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_MADV_BAD) != -1 || errno != EINVAL) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 9;
    }
    if (madvise(base, 0, MINIOS_LAB_MMAP_MADV_DONTNEED) != 0) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 10;
    }
    errno = 0;
    if (madvise(base - MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_PAGE_BYTES, MINIOS_LAB_MMAP_MADV_DONTNEED) != -1 ||
        errno != ENOMEM) {
        munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES);
        return 11;
    }
    if (munmap(base, 2 * MINIOS_LAB_MMAP_PAGE_BYTES) != 0) {
        return 12;
    }
    return 0;
}

int32_t check_file() {
    constexpr char MINIOS_LAB_MMAP_FILE_PATH[] = "/tmp/abi/mmap-file";
    auto fd = open(MINIOS_LAB_MMAP_FILE_PATH, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) {
        return 1;
    }
    uint8_t original[2 * MINIOS_LAB_MMAP_PAGE_BYTES]{};
    original[0] = 0x11;
    original[MINIOS_LAB_MMAP_PAGE_BYTES] = 0x22;
    if (write(fd, original, sizeof(original)) != static_cast<ssize_t>(sizeof(original))) {
        return 2;
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        return 3;
    }
    auto* const shared =
        static_cast<uint8_t*>(mmap(nullptr, sizeof(original), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    if (shared == MAP_FAILED) {
        return 4;
    }
    if (shared[0] != 0x11 || shared[MINIOS_LAB_MMAP_PAGE_BYTES] != 0x22) {
        return 5;
    }
    shared[0] = 0x99;
    if (msync(shared, sizeof(original), MS_SYNC) != 0) {
        return 6;
    }
    uint8_t observed[2 * MINIOS_LAB_MMAP_PAGE_BYTES]{};
    if (lseek(fd, 0, SEEK_SET) != 0 || read(fd, observed, sizeof(observed)) != static_cast<ssize_t>(sizeof(observed))) {
        return 7;
    }
    if (observed[0] != 0x99) {
        return 8;
    }
    if (munmap(shared, sizeof(original)) != 0) {
        return 9;
    }
    auto* const private_map =
        static_cast<uint8_t*>(mmap(nullptr, sizeof(original), PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0));
    if (private_map == MAP_FAILED) {
        return 10;
    }
    if (private_map[0] != 0x99) {
        return 11;
    }
    private_map[0] = 0x44;
    if (private_map[0] != 0x44) {
        return 12;
    }
    if (lseek(fd, 0, SEEK_SET) != 0 || read(fd, observed, sizeof(observed)) != static_cast<ssize_t>(sizeof(observed))) {
        return 13;
    }
    if (observed[0] != 0x99) {
        return 14;
    }
    if (munmap(private_map, sizeof(original)) != 0) {
        return 15;
    }
    if (mmap(nullptr, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ, MAP_SHARED, fd, 1) != MAP_FAILED || errno != EINVAL) {
        return 16;
    }
    if (mmap(nullptr, 0, PROT_READ, MAP_SHARED, fd, 0) != MAP_FAILED || errno != EINVAL) {
        return 17;
    }
    if (mmap(nullptr, MINIOS_LAB_MMAP_PAGE_BYTES, PROT_READ, MAP_SHARED, -1, 0) != MAP_FAILED || errno != EBADF) {
        return 19;
    }
    close(fd);
    return 0;
}
}  // namespace

int32_t run(int32_t argc, char** argv) {
    if (argc != 2 || strcmp(argv[1], "mmap") != 0) {
        return -1;
    }
    const auto anonymous = check_anonymous();
    if (anonymous) {
        return anonymous;
    }
    const auto growsdown = check_growsdown();
    if (growsdown) {
        return 60 + growsdown;
    }
    const auto madvise_result = check_madvise();
    if (madvise_result) {
        return 80 + madvise_result;
    }
    const auto file = check_file();
    if (file) {
        return 40 + file;
    }
    return report("mmap-ok\n");
}
}  // namespace mmap_tests
