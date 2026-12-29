#pragma once
#include <lib/types.hpp>

namespace arch {
// RV64 用 a7 传调用号，a0 起传参数，返回时复用 a0。ecall 固定占一个 32 位指令。
constexpr usize MINIOS_ARCH_ECALL_NUMBER_REGISTER = 17;
constexpr usize MINIOS_ARCH_ECALL_FIRST_ARGUMENT = 10;
constexpr usize MINIOS_ARCH_ECALL_SECOND_ARGUMENT = 11;
constexpr usize MINIOS_ARCH_ECALL_THIRD_ARGUMENT = 12;
constexpr usize MINIOS_ARCH_ECALL_FOURTH_ARGUMENT = 13;
constexpr usize MINIOS_ARCH_ECALL_FIFTH_ARGUMENT = 14;
constexpr usize MINIOS_ARCH_ECALL_SIXTH_ARGUMENT = 15;
constexpr usize MINIOS_ARCH_ECALL_TLS_REGISTER = 4;
constexpr usize MINIOS_ARCH_ECALL_STACK_REGISTER = 2;
constexpr usize MINIOS_ARCH_ECALL_INSTRUCTION_BYTES = sizeof(u32);
}  // namespace arch
