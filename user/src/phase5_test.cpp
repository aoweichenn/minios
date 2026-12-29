#include <abi/limits.hpp>
#include <syscall_user.hpp>

extern "C" [[noreturn]] void _start() {
    user::puts("[user] Hello from genuine RISC-V U-Mode ELF64 process!\n");

    // 触及栈底附近的页面，确认按需分配支持完整的 8 MiB 栈区。
    static_assert(abi::MINIOS_ABI_USER_STACK_BYTES == 8ULL * 1024 * 1024);
    constexpr uint64_t MINIOS_USER_TEST_STACK_PROBE = 0xA5;
    auto* const bottom =
        reinterpret_cast<volatile uint64_t*>(abi::MINIOS_ABI_USER_STACK_TOP - abi::MINIOS_ABI_USER_STACK_BYTES);
    // 此地址是 ELF 加载器明确保留的栈底，测试必须触发一次真实的缺页异常。
    *bottom = MINIOS_USER_TEST_STACK_PROBE;  // NOLINT(clang-analyzer-core.FixedAddressDereference)
    if (*bottom != MINIOS_USER_TEST_STACK_PROBE) {
        user::exit(1);
    }
    user::puts("[limits] user stack 8 MiB: PASS\n");

    // 只写三个页面。128 MiB 虚拟机也应能保留整个 4 GiB 地址范围。
    constexpr uint64_t MINIOS_USER_TEST_MAPPING_BYTES = 4ULL << 30;
    constexpr uint64_t MINIOS_USER_TEST_PAGE_BYTES = 4096;
    constexpr uint32_t MINIOS_USER_TEST_RW_MASK = user::MINIOS_USER_PROT_READ_MASK | user::MINIOS_USER_PROT_WRITE_MASK;
    auto* const mapping =
        static_cast<uint8_t*>(user::mmap(nullptr, MINIOS_USER_TEST_MAPPING_BYTES, MINIOS_USER_TEST_RW_MASK));
    if (!mapping ||
        reinterpret_cast<uint64_t>(mapping) + MINIOS_USER_TEST_MAPPING_BYTES <= MINIOS_USER_TEST_MAPPING_BYTES) {
        user::puts("[user] FAIL: sparse mmap 4 GiB\n");
        user::exit(30);
    }
    volatile auto* const bytes = mapping;
    bytes[0] = 1;
    bytes[MINIOS_USER_TEST_MAPPING_BYTES / 2] = 2;
    bytes[MINIOS_USER_TEST_MAPPING_BYTES - 1] = 3;
    auto* const middle = mapping + MINIOS_USER_TEST_MAPPING_BYTES / 2;
    if (bytes[MINIOS_USER_TEST_MAPPING_BYTES / 2] != 2) {
        user::exit(31);
    }
    const auto overlap = user::mmap(middle, MINIOS_USER_TEST_PAGE_BYTES, MINIOS_USER_TEST_RW_MASK);
    if (overlap) {
        user::exit(31);
    }
    const auto oversized = user::mmap(nullptr, ~0ULL, MINIOS_USER_TEST_RW_MASK);
    if (oversized) {
        user::exit(31);
    }
    const auto invalid_size = user::munmap(middle, ~0ULL);
    if (invalid_size == 0) {
        user::exit(31);
    }
    const auto unmapped = user::munmap(middle, MINIOS_USER_TEST_PAGE_BYTES);
    if (unmapped != 0) {
        user::exit(31);
    }

    // 同一空洞交给内核应返回错误，在用户态直接访问应只终止该子进程。
    if (user::write(1, reinterpret_cast<const char*>(middle), 1) >= 0) {
        user::exit(32);
    }
    const auto probe = user::fork();
    if (probe == 0) {
        const auto value = bytes[MINIOS_USER_TEST_MAPPING_BYTES / 2];
        user::exit(value);
    }
    if (probe < 0) {
        user::exit(33);
    }
    const auto probe_status = user::wait(probe);
    if (probe_status != -11) {
        user::exit(33);
    }
    const auto reused = user::mmap(nullptr, MINIOS_USER_TEST_PAGE_BYTES, MINIOS_USER_TEST_RW_MASK);
    if (reused != middle) {
        user::exit(34);
    }
    if (bytes[MINIOS_USER_TEST_MAPPING_BYTES / 2] != 0) {
        user::exit(34);
    }
    if (bytes[0] != 1) {
        user::exit(34);
    }
    if (bytes[MINIOS_USER_TEST_MAPPING_BYTES - 1] != 3) {
        user::exit(34);
    }
    const auto released = user::munmap(mapping, MINIOS_USER_TEST_MAPPING_BYTES);
    if (released != 0) {
        user::exit(34);
    }

    constexpr uint64_t MINIOS_USER_TEST_KERNEL_VA = 0xffffffc080200000ULL;
    auto* const kernel = reinterpret_cast<void*>(MINIOS_USER_TEST_KERNEL_VA);
    const auto kernel_mapping = user::mmap(kernel, MINIOS_USER_TEST_PAGE_BYTES, MINIOS_USER_TEST_RW_MASK);
    if (kernel_mapping) {
        user::exit(35);
    }
    const auto kernel_unmap = user::munmap(kernel, MINIOS_USER_TEST_PAGE_BYTES);
    if (kernel_unmap == 0) {
        user::exit(35);
    }
    const auto kernel_write = user::write(1, static_cast<const char*>(kernel), 1);
    if (kernel_write >= 0) {
        user::exit(35);
    }
    const auto denied = user::fork();
    if (denied == 0) {
        const auto value = *static_cast<volatile uint8_t*>(kernel);
        user::exit(value);
    }
    if (denied < 0) {
        user::exit(36);
    }
    const auto denied_status = user::wait(denied);
    if (denied_status != -11) {
        user::exit(36);
    }
    user::puts("[limits] sparse 4 GiB, hole and zero reuse: PASS\n");

#ifdef MINIOS_USER_RECLAIM_TEST_ENABLED
    // 单独的子进程消耗实际物理页，测试结束后父进程继续做写时复制和退出检查。
    const auto consumer = user::fork();
    if (consumer == 0) {
        constexpr uint64_t MINIOS_USER_RECLAIM_TEST_BYTES = 160ULL << 20;
        auto* const data = static_cast<volatile uint64_t*>(
            user::mmap(nullptr, MINIOS_USER_RECLAIM_TEST_BYTES, MINIOS_USER_TEST_RW_MASK));
        if (!data) {
            user::exit(80);
        }
        for (uint64_t offset = 0; offset < MINIOS_USER_RECLAIM_TEST_BYTES; offset += MINIOS_USER_TEST_PAGE_BYTES) {
            data[offset / sizeof(uint64_t)] = offset + 1;
            // 定期读回老页，覆盖回收后再次访问时的换入路径。
            if (offset && offset % (1ULL << 20) == 0) {
                for (uint64_t old = 0; old < offset; old += 64 * MINIOS_USER_TEST_PAGE_BYTES) {
                    if (data[old / sizeof(uint64_t)] != old + 1) {
                        user::exit(83);
                    }
                }
            }
        }
        user::exit(81);
    }
    if (consumer < 0) {
        user::exit(82);
    }
    constexpr int32_t MINIOS_USER_OOM_KILLED_STATUS = -9;
    const auto status = user::wait(consumer);
    if (status != MINIOS_USER_OOM_KILLED_STATUS) {
        user::exit(82);
    }
    user::puts("[reclaim] OOM child reaped, parent alive: PASS\n");
#endif

#ifdef MINIOS_USER_TEST_PRESSURE_ENABLED
    // 在 128 MiB RAM 上反复触及 80 MiB 的每一页。两端写入不同的模式以发现页别名。
    constexpr uint64_t MINIOS_USER_TEST_STRESS_BYTES = 80ULL << 20;
    constexpr uint64_t MINIOS_USER_TEST_PAGE_WORDS = MINIOS_USER_TEST_PAGE_BYTES / sizeof(uint64_t);
    constexpr uint64_t MINIOS_USER_TEST_WORD_COUNT = MINIOS_USER_TEST_STRESS_BYTES / sizeof(uint64_t);
    for (uint64_t pass = 1; pass <= 3; ++pass) {
        auto* const buffer =
            static_cast<uint64_t*>(user::mmap(nullptr, MINIOS_USER_TEST_STRESS_BYTES, MINIOS_USER_TEST_RW_MASK));
        if (!buffer) {
            user::exit(70);
        }
        volatile auto* const words = buffer;
        for (uint64_t i = 0; i < MINIOS_USER_TEST_WORD_COUNT; i += MINIOS_USER_TEST_PAGE_WORDS) {
            if (words[i] != 0) {
                user::exit(71);
            }
            words[i] = (i + 1) * 0xf3b835b9ULL + pass;
            words[i + MINIOS_USER_TEST_PAGE_WORDS - 1] = i ^ pass;
        }
        for (uint64_t i = 0; i < MINIOS_USER_TEST_WORD_COUNT; i += MINIOS_USER_TEST_PAGE_WORDS) {
            if (words[i] != (i + 1) * 0xf3b835b9ULL + pass ||
                words[i + MINIOS_USER_TEST_PAGE_WORDS - 1] != (i ^ pass)) {
                user::exit(72);
            }
        }
        if (user::munmap(buffer, MINIOS_USER_TEST_STRESS_BYTES) != 0) {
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
    auto* buf = static_cast<volatile uint64_t*>(
        user::mmap(nullptr, 8192, user::MINIOS_USER_PROT_READ_MASK | user::MINIOS_USER_PROT_WRITE_MASK));
    if (!buf) {
        user::puts("[user] FAIL: mmap returned null\n");
        user::exit(2);
    }

    // Touch page 0 and page 1 -> triggers 2 real Demand-Paging Store Page
    // Faults!
    constexpr uint64_t MINIOS_USER_TEST_PARENT_VALUE = 0x1122334455667788ULL;
    constexpr uint64_t MINIOS_USER_TEST_CHILD_VALUE = 0xAAAABBBBCCCCDDDDULL;
    buf[0] = MINIOS_USER_TEST_PARENT_VALUE;
    buf[512] = MINIOS_USER_TEST_PARENT_VALUE ^ 0xFFULL;  // Offset 4096 (second page)

    // 2. Fork a child process with Copy-on-Write (COW)!
    int64_t child_pid = user::fork();
    if (child_pid < 0) {
        user::puts("[user] FAIL: fork failed\n");
        user::exit(3);
    }

    if (child_pid == 0) {
        // --- Child U-Mode process ---
        if (buf[0] != MINIOS_USER_TEST_PARENT_VALUE || buf[512] != (MINIOS_USER_TEST_PARENT_VALUE ^ 0xFFULL)) {
            user::puts("[user] FAIL: child saw corrupted shared COW pages\n");
            user::exit(10);
        }
        // Write to page 0 -> triggers a real Copy-on-Write page split!
        buf[0] = MINIOS_USER_TEST_CHILD_VALUE;
        if (buf[0] != MINIOS_USER_TEST_CHILD_VALUE) {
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
    if (buf[0] != MINIOS_USER_TEST_PARENT_VALUE || buf[512] != (MINIOS_USER_TEST_PARENT_VALUE ^ 0xFFULL)) {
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
