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
// 当前实验的参数和辅助向量均放在预映射的最顶页，构造过程不切换 satp。
vaddr_t make_stack(mm::MmStruct* space, const elf::LoadResult& image, const char* const* args, usize argc) {
    const auto bottom = mm::MINIOS_MM_USER_STACK_TOP - mm::MINIOS_MM_PAGE_SIZE_BYTES;
    paddr_t pa = 0;
    if (!image.phdr || !mm::sv39::translate(space->page_table, bottom, pa)) {
        return 0;
    }
    auto* const page = arch::direct_ptr<u8>(pa);
    u64 words[64]{};
    if (!argc || argc > 16) {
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
    n += 2;  // argv 和空 envp 各自的终止指针。
    const u64 aux[] = {3,  image.phdr,
                       4,  image.phent,
                       5,  image.phnum,
                       6,  mm::MINIOS_MM_PAGE_SIZE_BYTES,
                       9,  image.entry_pc,
                       11, 0,
                       12, 0,
                       13, 0,
                       14, 0,
                       31, words[1],
                       0,  0};
    memcpy(words + n, aux, sizeof(aux));
    const auto bytes = n * sizeof(u64) + sizeof(aux);
    offset = (offset - bytes) & ~15ULL;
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
    execute("musl", _binary_linux_musl_start, _binary_linux_musl_end, musl, 0);
    KASSERT(fs::mkdir("/tmp/abi"), "ABI sample directory");
    auto* const file = fs::open("/tmp/abi/input", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_RDWR_MODE);
    constexpr char MINIOS_PROC_LINUX_SAMPLE_TEXT[] = "busybox-cat\n";
    KASSERT(file, "ABI sample data");
    const auto sample_bytes = strlen(MINIOS_PROC_LINUX_SAMPLE_TEXT);
    KASSERT(fs::write(file, MINIOS_PROC_LINUX_SAMPLE_TEXT, sample_bytes) == sample_bytes, "ABI sample data");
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
