#include <abi/limits.hpp>
#include <arch/csr.hpp>
#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <net/net.hpp>
#include <proc/elf.hpp>
#include <proc/linux_abi.hpp>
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
extern const u8 _binary_linux_sqlite_start[];
extern const u8 _binary_linux_sqlite_end[];
#endif
}

namespace tests {
using namespace ::proc;

namespace {
template<usize Count>
void execute(const char* name, const u8* first, const u8* end, const char* const (&args)[Count], i32 expected) {
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    (void)sched::take_yield_sample();
    (void)net::take_lookup_sample();
    (void)net::take_socket_usage();
    (void)fs::take_pipe_sample();
    (void)linux_abi::take_pipe_usage();
    const auto begin = arch::read_time();
#endif
    auto* const space = mm::mm_create();
    KASSERT(space, "Linux address space");
    const auto image = elf::load(space, first, static_cast<usize>(end - first));
    KASSERT(image.ok, "static ELF load");
    u64 auxv[abi::MINIOS_ABI_EXEC_AUXV_WORDS]{};
    const auto sp = elf::linux_stack(*space, image, args[0], args, Count, Count, auxv, abi::MINIOS_ABI_EXEC_AUXV_WORDS);
    KASSERT(sp, "Linux initial stack");
    space->linux_abi = true;
    lib::kprintf("[abi] begin %s\n", name);
    auto* const child =
        sched::spawn_user_task(name, space, image.entry_pc, sp, args, Count, auxv, abi::MINIOS_ABI_EXEC_AUXV_WORDS);
    KASSERT(child, "Linux process");
    const auto code = sched::wait_pid(child->pid);
    lib::kprintf("[abi] exit %d\n", code);
    KASSERT(code == expected, "Linux process exit");
#ifdef MINIOS_PROC_LINUX_LAB_ENABLED
    const auto elapsed = arch::read_time() - begin;
    const auto distribution = sched::take_yield_sample();
    if (distribution.calls) {
        lib::kprintf("[sched-perf] %s calls=%lu cpus=%lu peak=%lu steals=%lu attempts=%lu\n", name, distribution.calls,
                     distribution.cpus, distribution.peak, distribution.steals, distribution.attempts);
    }
    const auto lookup = net::take_lookup_sample();
    if (lookup.searches) {
        lib::kprintf("[socket-perf] %s searches=%lu probes=%lu contended=%lu buckets=%lu bytes=%lu\n", name,
                     lookup.searches, lookup.probes, lookup.contended, lookup.buckets, lookup.bytes);
    }
    const auto sockets = net::take_socket_usage();
    if (sockets.peak_active) {
        lib::kprintf(
            "[socket-usage] %s active=%lu peak=%lu base=%lu rx_active=%lu rx_peak=%lu rx_base=%lu "
            "socket_bytes=%lu ring_bytes=%lu\n",
            name, sockets.active, sockets.peak_active, sockets.baseline_active, sockets.rx_rings, sockets.peak_rx_rings,
            sockets.baseline_rx_rings, sockets.socket_bytes, sockets.rx_ring_bytes);
    }
    const auto sample = fs::take_pipe_sample();
    const auto ticks = sample.end > sample.begin ? sample.end - sample.begin : 0;
    const auto usage = linux_abi::take_pipe_usage();
    KASSERT(!usage.active, "Linux pipe staging page leak");
    lib::kprintf(
        "[abi-perf] %s total=%lu bytes=%lu writes=%lu reads=%lu blocked=%lu peak=%lu transfer=%lu "
        "wakeups=%lu all_writes=%lu pages=%lu allocations=%lu\n",
        name, elapsed, sample.bytes, sample.writes, sample.reads, sample.blocked, sample.peak, ticks, sample.wakeups,
        sample.total_writes, usage.peak, usage.allocations);
#endif
}
}  // namespace

void print_tail_report() {
    auto* const file = fs::open("/tmp/abi/tail-report", fs::MINIOS_FS_OPEN_RDONLY_MODE);
    if (!file) {
        return;
    }
    char buffer[384]{};
    const auto count = fs::read(file, buffer, sizeof(buffer) - 1);
    fs::close(file);
    if (count > 0) {
        lib::kprintf("%s", buffer);
    }
}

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
    constexpr const char* MINIOS_TEST_LINUX_CASE_NAMES[]{
        "paths",    "mmap",       "symlinks",   "permissions", "timestamps", "capabilities", "xattr",
        "filecaps", "procinfo",   "securebits", "userns",      "sysvipc",    "dynamic",      "compile",
        "tty",      "ipv6",       "pipes",      "faults",      "short",      "bulk",         "records",
        "http",     "tail",       "routes",     "rename",      "signals",    "realtime",     "jobs",
        "orphan",   "execleader", "execworker", "threadfork",  "spread",     "recycle"};
    for (const auto* const name : MINIOS_TEST_LINUX_CASE_NAMES) {
        const char* const args[] = {"/musl", name};
        execute(name, _binary_linux_musl_start, _binary_linux_musl_end, args, 0);
        if (strcmp(name, "tail") == 0) {
            print_tail_report();
        }
        KASSERT(sched::total_tasks() == before, "Linux child leak");
    }
    execute("sh", _binary_linux_busybox_start, _binary_linux_busybox_end, sh, 0);
    auto* const colors = fs::open("/tmp/colors", fs::MINIOS_FS_OPEN_CREATE_MASK | fs::MINIOS_FS_OPEN_WRONLY_MODE);
    KASSERT(colors, "pipeline input");
    constexpr char MINIOS_TEST_PIPELINE_COLOR_TEXT[] = "red\nblue\nred\n";
    const auto bytes = strlen(MINIOS_TEST_PIPELINE_COLOR_TEXT);
    const auto saved = fs::write(colors, MINIOS_TEST_PIPELINE_COLOR_TEXT, bytes);
    fs::close(colors);
    KASSERT(saved == static_cast<isize>(bytes), "save pipeline input");
    constexpr char MINIOS_TEST_PIPELINE_COMMAND_TEXT[] =
        "exec 2>/tmp/err; /bin/cat /tmp/colors | /bin/grep red | /bin/wc -l > /tmp/count "
        "&& test ! -s /tmp/err && /bin/cat /tmp/count";
    const char* const pipeline[] = {"/busybox", "sh", "-c", MINIOS_TEST_PIPELINE_COMMAND_TEXT};
    execute("pipeline", _binary_linux_busybox_start, _binary_linux_busybox_end, pipeline, 0);
    KASSERT(sched::total_tasks() == before, "Linux pipeline child leak");
    const char* const sqlite_args[] = {"/sqlite"};
    execute("sqlite", _binary_linux_sqlite_start, _binary_linux_sqlite_end, sqlite_args, 0);
#endif
}
}  // namespace tests
