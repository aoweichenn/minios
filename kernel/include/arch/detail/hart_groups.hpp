#pragma once
#include <arch/cpu_set.hpp>

namespace arch::smp::detail {
// 上界描述编号空间，和在线数量分开。按 hart_mask_base 分批提交，不发送空掩码。
// 本课约定逻辑编号与 hartid 相等。回调同步执行，遍历不分配也不持锁。
// 在线状态逐个读取，结果为选中的目标数，不保证远端已处理。
template<typename Online, typename Send>
    requires requires(Online online, Send send, usize cpu, u64 mask) {
        online(cpu);
        send(mask, cpu);
    }
[[nodiscard]] usize visit_hart_groups(usize limit, usize self, Online online, Send send) {
    usize total = 0;
    for (usize base = 0; base < limit; base += MINIOS_ARCH_SMP_WORD_BITS) {
        const auto remaining = limit - base;
        const auto width = remaining < MINIOS_ARCH_SMP_WORD_BITS ? remaining : MINIOS_ARCH_SMP_WORD_BITS;
        u64 mask = 0;
        for (usize bit = 0; bit < width; ++bit) {
            const auto cpu = base + bit;
            if (cpu == self) {
                continue;
            }
            if (!online(cpu)) {
                continue;
            }
            mask |= u64{1} << bit;
            ++total;
        }
        if (mask) {
            send(mask, base);
        }
    }
    return total;
}
}  // namespace arch::smp::detail
