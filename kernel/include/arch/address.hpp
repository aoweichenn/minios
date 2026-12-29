#pragma once

// Sv39 高半区的前 128 GiB 作为直接映射窗口。链接脚本通过汇编绝对符号取同一个偏移。
#define MINIOS_ARCH_DIRECT_VIRTUAL_BASE 0xffffffc000000000
#define MINIOS_ARCH_DIRECT_SIZE_GIB 128

#ifndef __ASSEMBLER__
#include <lib/types.hpp>

namespace arch {
constexpr vaddr_t MINIOS_ARCH_DIRECT_MAP_BASE = MINIOS_ARCH_DIRECT_VIRTUAL_BASE;
constexpr paddr_t MINIOS_ARCH_DIRECT_PHYSICAL_LIMIT = static_cast<paddr_t>(MINIOS_ARCH_DIRECT_SIZE_GIB) << 30;

// 只转换直接映射内的地址。调用者负责保证该物理区间存在，且具备所需的访问权限。
constexpr vaddr_t direct_address(paddr_t pa) {
    return MINIOS_ARCH_DIRECT_MAP_BASE + pa;
}

// Buddy 用物理地址 0 表示分配失败，转换后仍须返回空指针。
template<typename T>
T* direct_ptr(paddr_t pa) {
    return pa == 0 ? nullptr : reinterpret_cast<T*>(direct_address(pa));
}

// 仅用于内核镜像和直接映射的 RAM，禁止传入用户指针或临时映射。
template<typename T>
paddr_t physical_address(T* ptr) {
    return ptr == nullptr ? 0 : reinterpret_cast<vaddr_t>(ptr) - MINIOS_ARCH_DIRECT_MAP_BASE;
}
}  // namespace arch
#endif
