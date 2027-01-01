#include <arch/csr.hpp>
#include <drivers/uart.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/detail/calls.hpp>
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

// 预检期间只在锁外处理缺页。复制开始前在同一把锁内复查所有页，
// 防止其他任务截断文件时撤销已验证的映射。回调不可阻塞，也不可再触发用户缺页。
template<typename Action>
bool with_user_range(vaddr_t addr, usize len, bool write, Action action, bool resolve = true) {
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
    auto& space = *task->mm;
    const auto first = addr & ~(mm::MINIOS_MM_PAGE_SIZE_BYTES - 1);
    const auto end = addr + len;
    for (auto va = first; resolve && va < end; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        {
            sync::IrqLockGuard guard(space.lock);
            if (page_accessible(space, va, required)) {
                continue;
            }
        }
        const auto resolved = mm::do_page_fault(&space, va, cause);
        if (!resolved) {
            return false;
        }
    }
    sync::IrqLockGuard guard(space.lock);
    for (auto va = first; va < end; va += mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        if (!page_accessible(space, va, required)) {
            return false;
        }
    }
    action();
    return true;
}

}  // namespace

i64 detail::try_read_console(vaddr_t dst, usize bytes) {
    constexpr usize MINIOS_PROC_UART_BATCH_BYTES = 512;
    char buffer[MINIOS_PROC_UART_BATCH_BYTES];
    const auto request = bytes < sizeof(buffer) ? bytes : sizeof(buffer);
    const auto remaining = mm::MINIOS_MM_PAGE_SIZE_BYTES - dst % mm::MINIOS_MM_PAGE_SIZE_BYTES;
    const auto limit = request < remaining ? request : remaining;
    usize count = 0;
    const auto ok = with_user_range(dst, limit, true, [&] {
        count = drivers::uart::read(buffer, limit);
        if (count) {
            UserAccessGuard sum;
            memcpy(reinterpret_cast<void*>(dst), buffer, count);
        }
    });
    return ok ? static_cast<i64>(count) : -1;
}

bool copy_from_user(void* dst_kernel, vaddr_t src_user, usize len) {
    return with_user_range(src_user, len, false, [&] {
        UserAccessGuard sum;
        memcpy(dst_kernel, reinterpret_cast<const void*>(src_user), len);
    });
}

bool prepare_user_write(vaddr_t dst_user, usize len) {
    return with_user_range(dst_user, len, true, [] {});
}

bool load_user_word(vaddr_t address, u32& value) {
    if (address % alignof(u32)) {
        return false;
    }
    return with_user_range(address, sizeof(value), false, [&] {
        UserAccessGuard access;
        value = __atomic_load_n(reinterpret_cast<const u32*>(address), __ATOMIC_SEQ_CST);
    });
}

bool store_user_word(vaddr_t address, u32 value) {
    if (address % alignof(u32)) {
        return false;
    }
    return with_user_range(address, sizeof(value), true, [&] {
        UserAccessGuard access;
        __atomic_store_n(reinterpret_cast<u32*>(address), value, __ATOMIC_SEQ_CST);
    });
}

bool store_present_words(const UserWord* words, usize count) {
    auto* const task = sched::current();
    if (!task || !task->mm) {
        return false;
    }
    constexpr u64 MINIOS_PROC_ACCESS_WORD_FLAGS =
        mm::sv39::MINIOS_MM_PTE_USER_MASK | mm::sv39::MINIOS_MM_PTE_WRITE_MASK;
    auto& space = *task->mm;
    sync::IrqLockGuard guard(space.lock);
    for (usize i = 0; i < count; ++i) {
        const auto address = words[i].address;
        if (!address) {
            continue;
        }
        if (address < mm::MINIOS_MM_USER_SPACE_START || address > mm::MINIOS_MM_USER_SPACE_END - sizeof(u32)) {
            return false;
        }
        if (address % alignof(u32) || !page_accessible(space, address, MINIOS_PROC_ACCESS_WORD_FLAGS)) {
            return false;
        }
    }
    UserAccessGuard access;
    for (usize i = 0; i < count; ++i) {
        if (words[i].address) {
            __atomic_store_n(reinterpret_cast<u32*>(words[i].address), words[i].value, __ATOMIC_SEQ_CST);
        }
    }
    return true;
}

bool copy_to_present_user(vaddr_t dst, const void* src, usize len) {
    return with_user_range(
        dst, len, true,
        [&] {
            UserAccessGuard sum;
            memcpy(reinterpret_cast<void*>(dst), src, len);
        },
        false);
}

bool copy_to_user(vaddr_t dst_user, const void* src_kernel, usize len) {
    return with_user_range(dst_user, len, true, [&] {
        UserAccessGuard sum;
        memcpy(reinterpret_cast<void*>(dst_user), src_kernel, len);
    });
}

bool copy_str_from_user(char* dst_kernel, vaddr_t src_user, usize max_len, bool* truncated) {
    if (truncated) {
        *truncated = false;
    }
    if (max_len == 0) {
        return false;
    }
    usize offset = 0;
    while (offset < max_len) {
        const auto va = src_user + offset;
        const auto remaining = mm::MINIOS_MM_PAGE_SIZE_BYTES - (va & (mm::MINIOS_MM_PAGE_SIZE_BYTES - 1));
        const auto chunk = remaining < max_len - offset ? remaining : max_len - offset;
        bool terminated = false;
        const auto copied = with_user_range(va, chunk, false, [&] {
            UserAccessGuard sum;
            const auto* const src = reinterpret_cast<const char*>(va);
            for (usize i = 0; i < chunk; ++i) {
                const auto byte = src[i];
                dst_kernel[offset + i] = byte;
                if (byte == '\0') {
                    terminated = true;
                    break;
                }
            }
        });
        if (!copied) {
            return false;
        }
        if (terminated) {
            return true;
        }
        offset += chunk;
    }
    dst_kernel[max_len - 1] = '\0';
    if (truncated) {
        *truncated = true;
    }
    return false;
}

}  // namespace proc::syscall
