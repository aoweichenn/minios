#include <arch/config.hpp>
#include <arch/csr.hpp>
#include <arch/percpu.hpp>

namespace arch {
namespace {
// 启动期静态初始化。后续仍可写入每个 hart 的运行状态。
constinit PerCpu g_percpus[MINIOS_ARCH_SMP_CPU_LIMIT]{};
}  // namespace

PerCpu& init_percpu(u64 hartid, u64 cpu_index, u64 boot_stack_top) {
    auto& cpu = g_percpus[cpu_index];
    cpu.hartid = hartid;
    cpu.cpu_index = cpu_index;
    cpu.boot_stack_top = boot_stack_top;
    cpu.kernel_sp = boot_stack_top;
    cpu.stack_bytes = MINIOS_ARCH_BOOT_STACK_BYTES;
    cpu.irq_depth = 0;
    cpu.current_task = nullptr;
    write_tp(reinterpret_cast<u64>(&cpu));
    return cpu;
}

PerCpu& current_cpu() {
    return *reinterpret_cast<PerCpu*>(read_tp());
}
}  // namespace arch
