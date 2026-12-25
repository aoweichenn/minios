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
