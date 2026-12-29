#include <arch/csr.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/syscall.hpp>
#include <sched/sched.hpp>

namespace proc::syscall {
namespace {

// RAII guard enabling RISC-V sstatus.SUM during controlled kernel accesses to
// U-Mode memory.
class [[nodiscard("keep SUM enabled only for the guarded copy")]] UserAccessGuard {
public:
    UserAccessGuard() { asm volatile("csrs sstatus, %0" : : "r"(arch::MINIOS_ARCH_SSTATUS_SUM_MASK) : "memory"); }
    ~UserAccessGuard() { asm volatile("csrc sstatus, %0" : : "r"(arch::MINIOS_ARCH_SSTATUS_SUM_MASK) : "memory"); }
    UserAccessGuard(const UserAccessGuard&) = delete;
    UserAccessGuard& operator=(const UserAccessGuard&) = delete;
};

bool page_accessible(const mm::MmStruct& space, vaddr_t page, u64 required) {
    paddr_t pa = 0;
    u64 flags = 0;
    const auto present = mm::sv39::translate(space.page_table, page, pa, &flags);
    return present && (flags & required) == required;
}

// 当前课程中每个地址空间只由一个用户任务运行。访问前逐页检查，
// 让合法的按需分配和 COW 在 SUM 关闭时完成，拒绝空洞、越界和只读目标。
bool user_range_valid(vaddr_t addr, usize len, bool write = false) {
    if (len == 0) {
        return true;
    }
    if (addr < mm::MINIOS_MM_USER_SPACE_START || addr >= mm::MINIOS_MM_USER_SPACE_END) {
        return false;
    }
    if (len > mm::MINIOS_MM_USER_SPACE_END - addr) {
        return false;
    }
    const auto* const task = sched::current();
    if (!task || !task->mm) {
        return false;
    }
    const auto required = mm::sv39::MINIOS_MM_PTE_USER_MASK |
                          (write ? mm::sv39::MINIOS_MM_PTE_WRITE_MASK : mm::sv39::MINIOS_MM_PTE_READ_MASK);
    const auto cause = write ? arch::MINIOS_ARCH_EXC_STORE_PAGE_FAULT_CODE : arch::MINIOS_ARCH_EXC_LOAD_PAGE_FAULT_CODE;
    for (auto va = addr & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1); va < addr + len; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        if (page_accessible(*task->mm, va, required)) {
            continue;
        }
        // 触发按需分配或写时复制。处理成功后也要重新验证硬件页权限。
        const auto resolved = mm::do_page_fault(task->mm, va, cause);
        if (!resolved) {
            return false;
        }
        if (!page_accessible(*task->mm, va, required)) {
            return false;
        }
    }
    return true;
}

}  // namespace
bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len) {
    if (!user_range_valid(src_user, len)) {
        return false;
    }
    UserAccessGuard sum;
    memcpy(dst_kernel, reinterpret_cast<const void*>(src_user), len);
    return true;
}

bool prepare_user_write(vaddr_t dst_user, usize len) {
    return user_range_valid(dst_user, len, true);
}

bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len) {
    const auto prepared = prepare_user_write(dst_user, len);
    if (!prepared) {
        return false;
    }
    UserAccessGuard sum;
    memcpy(reinterpret_cast<void*>(dst_user), src_kernel, len);
    return true;
}

bool copy_str_from_user(char* dst_kernel, vaddr_t src_user, usize max_len) {
    if (max_len == 0) {
        return false;
    }
    usize offset = 0;
    while (offset < max_len) {
        const auto va = src_user + offset;
        const auto remaining = mm::MINIOS_MM_PAGE_SIZE_BYTES - (va & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1));
        const auto chunk = remaining < max_len - offset ? remaining : max_len - offset;
        if (!user_range_valid(va, chunk)) {
            return false;
        }
        UserAccessGuard sum;
        const auto* const src = reinterpret_cast<const char*>(va);
        for (usize i = 0; i < chunk; ++i) {
            dst_kernel[offset + i] = src[i];
            if (src[i] == '\0') {
                return true;
            }
        }
        offset += chunk;
    }
    dst_kernel[max_len - 1] = '\0';
    return false;
}

}  // namespace proc::syscall
