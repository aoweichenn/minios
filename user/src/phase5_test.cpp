#include <abi/limits.hpp>
#include <syscall_user.hpp>

extern "C" [[noreturn]] void _start() {
    user::puts("[user] Hello from genuine RISC-V U-Mode ELF64 process!\n");

    // 触及栈底附近的页面，确认按需分配支持完整的 8 MiB 栈区。
    static_assert(abi::kUserStackBytes == 8ULL * 1024 * 1024);
    constexpr uint64_t kStackProbe = 0xA5;
    auto* const bottom = reinterpret_cast<volatile uint64_t*>(abi::kUserStackTop - abi::kUserStackBytes);
    // 此地址是 ELF 加载器明确保留的栈底，测试必须触发一次真实的缺页异常。
    *bottom = kStackProbe;  // NOLINT(clang-analyzer-core.FixedAddressDereference)
    if (*bottom != kStackProbe) {
        user::exit(1);
    }
    user::puts("[limits] user stack 8 MiB: PASS\n");

    // 只写三个页面。128 MiB 虚拟机也应能保留整个 4 GiB 地址范围。
    constexpr uint64_t kBytes = 4ULL << 30;
    constexpr uint64_t kPage = 4096;
    constexpr uint32_t kRw = user::kProtRead | user::kProtWrite;
    auto* const mapping = static_cast<uint8_t*>(user::mmap(nullptr, kBytes, kRw));
    if (!mapping || reinterpret_cast<uint64_t>(mapping) + kBytes <= kBytes) {
        user::puts("[user] FAIL: sparse mmap 4 GiB\n");
        user::exit(30);
    }
    volatile auto* const bytes = mapping;
    bytes[0] = 1;
    bytes[kBytes / 2] = 2;
    bytes[kBytes - 1] = 3;
    auto* const middle = mapping + kBytes / 2;
    if (bytes[kBytes / 2] != 2 || user::mmap(middle, kPage, kRw) || user::mmap(nullptr, ~0ULL, kRw) ||
        user::munmap(middle, ~0ULL) == 0 || user::munmap(middle, kPage) != 0) {
        user::exit(31);
    }

    // 同一空洞交给内核应返回错误，在用户态直接访问应只终止该子进程。
    if (user::write(1, reinterpret_cast<const char*>(middle), 1) >= 0) {
        user::exit(32);
    }
    const auto probe = user::fork();
    if (probe == 0) {
        const auto value = bytes[kBytes / 2];
        user::exit(value);
    }
    if (probe < 0 || user::wait(probe) != -11) {
        user::exit(33);
    }
    if (user::mmap(nullptr, kPage, kRw) != middle || bytes[kBytes / 2] != 0 || bytes[0] != 1 ||
        bytes[kBytes - 1] != 3 || user::munmap(mapping, kBytes) != 0) {
        user::exit(34);
    }

    constexpr uint64_t kKernel = 0xffffffc080200000ULL;
    auto* const kernel = reinterpret_cast<void*>(kKernel);
    if (user::mmap(kernel, kPage, kRw) || user::munmap(kernel, kPage) == 0 ||
        user::write(1, static_cast<const char*>(kernel), 1) >= 0) {
        user::exit(35);
    }
    const auto denied = user::fork();
    if (denied == 0) {
        const auto value = *static_cast<volatile uint8_t*>(kernel);
        user::exit(value);
    }
    if (denied < 0 || user::wait(denied) != -11) {
        user::exit(36);
    }
    user::puts("[limits] sparse 4 GiB, hole and zero reuse: PASS\n");

#ifdef MNOS_MEMORY_PRESSURE
    // 在 128 MiB RAM 上反复触及 80 MiB 的每一页。两端写入不同的模式以发现页别名。
    constexpr uint64_t kStressBytes = 80ULL << 20;
    constexpr uint64_t kWordsPerPage = kPage / sizeof(uint64_t);
    constexpr uint64_t kWordCount = kStressBytes / sizeof(uint64_t);
    for (uint64_t pass = 1; pass <= 3; ++pass) {
        auto* const buffer = static_cast<uint64_t*>(user::mmap(nullptr, kStressBytes, kRw));
        if (!buffer) {
            user::exit(70);
        }
        volatile auto* const words = buffer;
        for (uint64_t i = 0; i < kWordCount; i += kWordsPerPage) {
            if (words[i] != 0) {
                user::exit(71);
            }
            words[i] = (i + 1) * 0xf3b835b9ULL + pass;
            words[i + kWordsPerPage - 1] = i ^ pass;
        }
        for (uint64_t i = 0; i < kWordCount; i += kWordsPerPage) {
            if (words[i] != (i + 1) * 0xf3b835b9ULL + pass || words[i + kWordsPerPage - 1] != (i ^ pass)) {
                user::exit(72);
            }
        }
        if (user::munmap(buffer, kStressBytes) != 0) {
            user::exit(73);
        }
    }
    user::puts("[pressure] 3 x 20480 pages: PASS\n");
#endif

    int64_t pid = user::getpid();
    if (pid <= 1) {
        user::puts("[user] FAIL: invalid pid\n");
        user::exit(1);
    }

    // 1. Test lazy anonymous mmap (2 pages = 8 KiB, zero physical pages
    // allocated initially)
    auto* buf = static_cast<volatile uint64_t*>(user::mmap(nullptr, 8192, user::kProtRead | user::kProtWrite));
    if (!buf) {
        user::puts("[user] FAIL: mmap returned null\n");
        user::exit(2);
    }

    // Touch page 0 and page 1 -> triggers 2 real Demand-Paging Store Page
    // Faults!
    constexpr uint64_t kParentVal = 0x1122334455667788ULL;
    constexpr uint64_t kChildVal = 0xAAAABBBBCCCCDDDDULL;
    buf[0] = kParentVal;
    buf[512] = kParentVal ^ 0xFFULL;  // Offset 4096 (second page)

    // 2. Fork a child process with Copy-on-Write (COW)!
    int64_t child_pid = user::fork();
    if (child_pid < 0) {
        user::puts("[user] FAIL: fork failed\n");
        user::exit(3);
    }

    if (child_pid == 0) {
        // --- Child U-Mode process ---
        if (buf[0] != kParentVal || buf[512] != (kParentVal ^ 0xFFULL)) {
            user::puts("[user] FAIL: child saw corrupted shared COW pages\n");
            user::exit(10);
        }
        // Write to page 0 -> triggers a real Copy-on-Write page split!
        buf[0] = kChildVal;
        if (buf[0] != kChildVal) {
            user::puts("[user] FAIL: child COW write did not persist\n");
            user::exit(11);
        }
        user::puts("[user-child] COW page split succeeded, exiting with code 55\n");
        user::exit(55);
    }

    // --- Parent U-Mode process ---
    int64_t status = user::wait(child_pid);
    if (status != 55) {
        user::puts("[user] FAIL: unexpected child exit status\n");
        user::exit(20);
    }

    // Verify child's write did NOT corrupt parent's page!
    if (buf[0] != kParentVal || buf[512] != (kParentVal ^ 0xFFULL)) {
        user::puts("[user] FAIL: COW isolation violated!\n");
        user::exit(21);
    }

    // Parent now writes to page 0 (refcount == 1 -> in-place COW upgrade
    // without copying!)
    buf[0] = 0x9988776655443322ULL;
    if (buf[0] != 0x9988776655443322ULL) {
        user::puts("[user] FAIL: parent in-place COW write failed\n");
        user::exit(22);
    }

    user::munmap(const_cast<uint64_t*>(buf), 8192);
    user::puts("[user-parent] U-Mode + Demand Paging + COW fork + munmap: PASS\n");
    user::exit(0);
}
