#include <arch/address.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/sv39.hpp>
#include <mm/vma.hpp>
#include <proc/elf.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

extern "C" {
extern const u8 _binary_linux_raw_start[];
extern const u8 _binary_linux_raw_end[];
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
extern const u8 _binary_linux_musl_start[];
extern const u8 _binary_linux_musl_end[];
extern const u8 _binary_linux_busybox_start[];
extern const u8 _binary_linux_busybox_end[];
#endif
}

namespace tests {
using namespace ::proc;

namespace {
// 仅用于静态 RV64 教学程序。辅助向量按键值对排列，以 AT_NULL 结束。
constexpr usize MINIOS_TEST_LINUX_ARG_LIMIT = 16;
constexpr usize MINIOS_TEST_LINUX_STACK_WORDS = 64;
constexpr usize MINIOS_TEST_LINUX_STACK_ALIGNMENT = 16;
constexpr usize MINIOS_TEST_LINUX_POINTER_TERMINATORS = 2;
constexpr u64 MINIOS_TEST_AUXV_END_KEY = 0;
constexpr u64 MINIOS_TEST_AUXV_PHDR_KEY = 3;
constexpr u64 MINIOS_TEST_AUXV_PHENT_KEY = 4;
constexpr u64 MINIOS_TEST_AUXV_PHNUM_KEY = 5;
constexpr u64 MINIOS_TEST_AUXV_PAGESZ_KEY = 6;
constexpr u64 MINIOS_TEST_AUXV_ENTRY_KEY = 9;
constexpr u64 MINIOS_TEST_AUXV_UID_KEY = 11;
constexpr u64 MINIOS_TEST_AUXV_EUID_KEY = 12;
constexpr u64 MINIOS_TEST_AUXV_GID_KEY = 13;
constexpr u64 MINIOS_TEST_AUXV_EGID_KEY = 14;
constexpr u64 MINIOS_TEST_AUXV_EXECFN_KEY = 31;

struct AuxEntry {
    u64 key;
    u64 value;
};
static_assert(sizeof(AuxEntry) == 2 * sizeof(u64));
// 当前实验的参数和辅助向量均放在预映射的最顶页，构造过程不切换 satp。
vaddr_t make_stack(mm::MmStruct* space, const elf::LoadResult& image, const char* const* args, usize argc) {
    const auto bottom = mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_PAGE_SIZE_BYTES;
    paddr_t pa = 0;
    if (!image.phdr) {
        return 0;
    }
    if (!mm::sv39::translate(space->page_table, bottom, pa)) {
        return 0;
    }
    auto* const page = arch::direct_ptr<u8>(pa);
    u64 words[MINIOS_TEST_LINUX_STACK_WORDS]{};
    if (!argc || argc > MINIOS_TEST_LINUX_ARG_LIMIT) {
        return 0;
    }
    usize n = 0;
    words[n++] = argc;
    auto offset = mm::MINIOS_MM_PAGE_SIZE_BYTES;
    for (usize i = 0; i < argc; ++i) {
        const auto len = strlen(args[i]) + 1;
        if (len > offset - sizeof(words)) {
            return 0;
        }
        offset -= len;
        memcpy(page + offset, args[i], len);
        words[n++] = bottom + offset;
    }
    n += MINIOS_TEST_LINUX_POINTER_TERMINATORS;  // argv 和空 envp 各自的终止指针。
    const AuxEntry aux[] = {{MINIOS_TEST_AUXV_PHDR_KEY, image.phdr},
                            {MINIOS_TEST_AUXV_PHENT_KEY, image.phent},
                            {MINIOS_TEST_AUXV_PHNUM_KEY, image.phnum},
                            {MINIOS_TEST_AUXV_PAGESZ_KEY, mm::MINIOS_MM_PAGE_SIZE_BYTES},
                            {MINIOS_TEST_AUXV_ENTRY_KEY, image.entry_pc},
                            {MINIOS_TEST_AUXV_UID_KEY, 0},
                            {MINIOS_TEST_AUXV_EUID_KEY, 0},
                            {MINIOS_TEST_AUXV_GID_KEY, 0},
                            {MINIOS_TEST_AUXV_EGID_KEY, 0},
                            {MINIOS_TEST_AUXV_EXECFN_KEY, words[1]},
                            {MINIOS_TEST_AUXV_END_KEY, 0}};
    constexpr usize MINIOS_TEST_LINUX_MAX_POINTER_WORDS =
        1 + MINIOS_TEST_LINUX_ARG_LIMIT + MINIOS_TEST_LINUX_POINTER_TERMINATORS;
    static_assert(MINIOS_TEST_LINUX_MAX_POINTER_WORDS * sizeof(u64) + sizeof(aux) <= sizeof(words));
    memcpy(words + n, aux, sizeof(aux));
    const auto bytes = n * sizeof(u64) + sizeof(aux);
    offset = (offset - bytes) & ~(MINIOS_TEST_LINUX_STACK_ALIGNMENT - 1);
    memcpy(page + offset, words, bytes);
    return bottom + offset;
}

template<usize Count>
void execute(const char* name, const u8* first, const u8* end, const char* const (&args)[Count], i32 expected) {
    auto* const space = mm::mm_create();
    KASSERT(space, "Linux address space");
    const auto image = elf::load(space, first, static_cast<usize>(end - first));
    KASSERT(image.ok, "static ELF load");
    const auto sp = make_stack(space, image, args, Count);
    KASSERT(sp, "Linux initial stack");
    space->linux_abi = true;
    lib::kprintf("[abi] begin %s\n", name);
    auto* const child = sched::spawn_user_task(name, space, image.entry_pc, sp);
    KASSERT(child, "Linux process");
    const auto code = sched::wait_pid(child->pid);
    lib::kprintf("[abi] exit %d\n", code);
    KASSERT(code == expected, "Linux process exit");
}
}  // namespace

void check_linux_abi() {
    const char* const raw[] = {"/raw"};
    execute("raw", _binary_linux_raw_start, _binary_linux_raw_end, raw, 37);
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    auto* const sample = fs::open("/tmp/linux-sample", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(sample, "fd sample");
    fs::close(sample);
    const char* const musl[] = {"/musl"};
    const auto before = sched::total_tasks();
    execute("musl", _binary_linux_musl_start, _binary_linux_musl_end, musl, 0);
    const char* const terminate[] = {"/musl", "exit-group"};
    execute("exit_group", _binary_linux_musl_start, _binary_linux_musl_end, terminate, 23);
    KASSERT(sched::total_tasks() == before, "Linux thread leak");
    KASSERT(fs::mkdir("/tmp/abi"), "ABI sample directory");
    auto* const file = fs::open("/tmp/abi/input", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE);
    constexpr char MINIOS_PROC_LINUX_SAMPLE_TEXT[] = "busybox-cat\n";
    KASSERT(file, "ABI sample data");
    const auto sample_bytes = strlen(MINIOS_PROC_LINUX_SAMPLE_TEXT);
    const auto written = fs::write(file, MINIOS_PROC_LINUX_SAMPLE_TEXT, sample_bytes);
    KASSERT(written == static_cast<isize>(sample_bytes), "ABI sample data");
    fs::close(file);
    const char* const echo[] = {"/busybox", "echo", "busybox-echo"};
    const char* const cat[] = {"/busybox", "cat", "/tmp/abi/input"};
    const char* const ls[] = {"/busybox", "ls", "-1", "--color=never", "/tmp/abi"};
    const char* const sh[] = {"/busybox", "sh", "-c", "echo busybox-shell"};
    execute("echo", _binary_linux_busybox_start, _binary_linux_busybox_end, echo, 0);
    execute("cat", _binary_linux_busybox_start, _binary_linux_busybox_end, cat, 0);
    execute("ls", _binary_linux_busybox_start, _binary_linux_busybox_end, ls, 0);
    execute("sh", _binary_linux_busybox_start, _binary_linux_busybox_end, sh, 0);
#endif
}
}  // namespace tests
