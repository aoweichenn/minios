#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <mm/vma.hpp>
#include <proc/elf.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

extern "C" {
extern const u8 _binary_user_hello_start[];
extern const u8 _binary_user_hello_end[];
extern const u8 _binary_user_crash_start[];
extern const u8 _binary_user_crash_end[];
}

namespace tests {
using namespace ::proc;

void check_user_exec() {
    // 1. Verify /bin/hello runs cleanly in U-Mode and exits 0
    {
        mm::MmStruct* mm = mm::mm_create();
        usize sz = static_cast<usize>(_binary_user_hello_end - _binary_user_hello_start);
        elf::LoadResult loaded = elf::load(mm, _binary_user_hello_start, sz);
        KASSERT(loaded.ok, "load /bin/hello failed");
        sched::Task* t = sched::spawn_user_task("hello", mm, loaded.entry_pc, loaded.user_sp);
        KASSERT(t, "allocate hello task");
        KASSERT(sched::wait_pid(t->pid) == 0, "/bin/hello exited non-zero");
    }
    // 2. Verify /bin/crash triggers U-Mode SIGSEGV (-11) WITHOUT panicking
    // kernel!
    {
        mm::MmStruct* mm = mm::mm_create();
        usize sz = static_cast<usize>(_binary_user_crash_end - _binary_user_crash_start);
        elf::LoadResult loaded = elf::load(mm, _binary_user_crash_start, sz);
        KASSERT(loaded.ok, "load /bin/crash failed");
        sched::Task* t = sched::spawn_user_task("crash", mm, loaded.entry_pc, loaded.user_sp);
        KASSERT(t, "allocate crash task");
        i32 code = sched::wait_pid(t->pid);
        KASSERT(code == -11, "Expected /bin/crash to terminate with SIGSEGV (-11)!");
    }
    lib::kprintf(
        "[phase9] U-Mode /bin/hello + /bin/crash SIGSEGV hardware "
        "isolation: PASS\n");
}
}  // namespace tests
