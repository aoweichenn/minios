#include <abi/limits.hpp>
#include <arch/csr.hpp>
#include <arch/sbi.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <proc/elf.hpp>
#include <sched/sched.hpp>
#include <tests/boot.hpp>

extern "C" {
extern const u8 _binary_linux_sqlite_start[];
extern const u8 _binary_linux_sqlite_end[];
}

namespace tests {
namespace {
using namespace fs;
using Handle = lib::ScopedOwner<File, close>;

constexpr char MINIOS_TEST_SQLITE_FAULT_CURSOR_PATH[] = "/mnt/sqlite-fault-cursor";
constexpr char MINIOS_TEST_SQLITE_FAULT_DB_PATH[] = "/mnt/sqlite-fault.db";
constexpr char MINIOS_TEST_SQLITE_FAULT_WAL_PATH[] = "/mnt/sqlite-fault.db-wal";
constexpr char MINIOS_TEST_SQLITE_FAULT_SHM_PATH[] = "/mnt/sqlite-fault.db-shm";
constexpr u32 MINIOS_TEST_SQLITE_FAULT_OPEN_FLAGS = MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
constexpr u32 MINIOS_TEST_SQLITE_FAULT_MODE_WRITES = 0;
constexpr u32 MINIOS_TEST_SQLITE_FAULT_MODE_REORDER_FULL = 1;
constexpr u32 MINIOS_TEST_SQLITE_FAULT_MODE_REORDER_TORN = 2;
constexpr u32 MINIOS_TEST_SQLITE_FAULT_MODE_DONE = 3;
constexpr u32 MINIOS_TEST_SQLITE_FAULT_REORDER_CUT_LIMIT = 20;
constexpr usize MINIOS_TEST_SQLITE_FAULT_CURSOR_WORDS = 8;
constexpr usize MINIOS_TEST_SQLITE_FAULT_NUMBER_BYTES = 16;

struct Cursor {
    u32 mode;
    u32 cut;
    u32 verify_value;
    u32 must_equal;
    u32 reserved[MINIOS_TEST_SQLITE_FAULT_CURSOR_WORDS - 4];
};

void format_number(char* out, u32 capacity, i32 value) {
    if (!capacity) {
        return;
    }
    usize used = 0;
    const auto negative = value < 0;
    auto magnitude = negative ? -value : value;
    char digits[MINIOS_TEST_SQLITE_FAULT_NUMBER_BYTES]{};
    usize count = 0;
    do {
        digits[count++] = static_cast<char>('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude && count < sizeof(digits));
    if (negative && used + 1 < capacity) {
        out[used++] = '-';
    }
    while (count && used + 1 < capacity) {
        out[used++] = digits[--count];
    }
    out[used] = '\0';
}

void persist_cursor(File* state, const Cursor& cursor) {
    state->offset = 0;
    const auto written = write(state, &cursor, sizeof(cursor));
    KASSERT(written == static_cast<isize>(sizeof(cursor)), "sqlite-fault cursor write");
    const auto synced = fsync(state);
    KASSERT(synced, "sqlite-fault cursor sync");
}

i32 run_sqlite_task(const char* const* args, usize count) {
    auto* const space = mm::mm_create();
    KASSERT(space, "sqlite-fault address space");
    const auto image = proc::elf::load(space, _binary_linux_sqlite_start,
                                       static_cast<usize>(_binary_linux_sqlite_end - _binary_linux_sqlite_start));
    KASSERT(image.ok, "sqlite-fault ELF load");
    u64 auxv[abi::MINIOS_ABI_EXEC_AUXV_WORDS]{};
    const auto sp =
        proc::elf::linux_stack(*space, image, args[0], args, count, count, auxv, abi::MINIOS_ABI_EXEC_AUXV_WORDS);
    KASSERT(sp, "sqlite-fault initial stack");
    space->linux_abi = true;
    auto* const child =
        sched::spawn_user_task("sqlite", space, image.entry_pc, sp, args, count, auxv, abi::MINIOS_ABI_EXEC_AUXV_WORDS);
    KASSERT(child, "sqlite-fault user task");
    return sched::wait_pid(child->pid);
}

void reset_sqlite_fault_database() {
    (void)fs::unlink(MINIOS_TEST_SQLITE_FAULT_DB_PATH);
    (void)fs::unlink(MINIOS_TEST_SQLITE_FAULT_WAL_PATH);
    (void)fs::unlink(MINIOS_TEST_SQLITE_FAULT_SHM_PATH);
    const char* const args[] = {"/sqlite", "fault", "init"};
    const auto code = run_sqlite_task(args, sizeof(args) / sizeof(args[0]));
    KASSERT(code == 0, "sqlite-fault database init");
}

void verify_previous_transaction(const Cursor& cursor) {
    char max_buffer[MINIOS_TEST_SQLITE_FAULT_NUMBER_BYTES]{};
    char expected_buffer[MINIOS_TEST_SQLITE_FAULT_NUMBER_BYTES]{};
    format_number(max_buffer, sizeof(max_buffer), static_cast<i32>(cursor.verify_value));
    format_number(expected_buffer, sizeof(expected_buffer),
                  cursor.must_equal ? static_cast<i32>(cursor.verify_value) : -1);
    const char* const args[] = {"/sqlite", "fault", "verify", max_buffer, expected_buffer};
    const auto code = run_sqlite_task(args, sizeof(args) / sizeof(args[0]));
    KASSERT(code == 0, "sqlite-fault verification");
    lib::kprintf("[sqlite-fault] verified cut=%u must_equal=%u\n", cursor.verify_value, cursor.must_equal);
}

}  // namespace

[[noreturn]] void check_sqlite_stress() {
    KASSERT(drivers::virtio_blk::is_real_virtio(), "sqlite-stress requires a VirtIO disk");
    constexpr const char* MINIOS_TEST_SQLITE_STRESS_ARGUMENTS[] = {"/sqlite", "stress"};
    const auto code = run_sqlite_task(MINIOS_TEST_SQLITE_STRESS_ARGUMENTS,
                                      sizeof(MINIOS_TEST_SQLITE_STRESS_ARGUMENTS) / sizeof(const char*));
    lib::kprintf("[sqlite-stress] exit=%d\n", code);
    KASSERT(code == 0, "sqlite-stress failed");
    sbi::shutdown();
}

[[noreturn]] void check_sqlite_fault_mount() {
    KASSERT(drivers::virtio_blk::is_real_virtio(), "sqlite-fault needs a persistent VirtIO disk");
    Handle state(open(MINIOS_TEST_SQLITE_FAULT_CURSOR_PATH, MINIOS_TEST_SQLITE_FAULT_OPEN_FLAGS));
    KASSERT(state, "sqlite-fault cursor");
    Cursor cursor{};
    if (state->inode->size) {
        const auto size = read(state.get(), &cursor, sizeof(cursor));
        KASSERT(size == static_cast<isize>(sizeof(cursor)), "sqlite-fault cursor short read");
    }
    bool need_init = false;
    if (cursor.verify_value) {
        verify_previous_transaction(cursor);
        bool advance_mode = cursor.must_equal;
        if (!advance_mode && cursor.mode != MINIOS_TEST_SQLITE_FAULT_MODE_WRITES) {
            advance_mode = cursor.cut >= MINIOS_TEST_SQLITE_FAULT_REORDER_CUT_LIMIT;
        }
        if (advance_mode) {
            if (cursor.mode == MINIOS_TEST_SQLITE_FAULT_MODE_REORDER_TORN) {
                cursor.mode = MINIOS_TEST_SQLITE_FAULT_MODE_DONE;
            } else {
                ++cursor.mode;
                cursor.cut = 1;
                need_init = true;
            }
        } else {
            ++cursor.cut;
        }
    } else {
        cursor.mode = MINIOS_TEST_SQLITE_FAULT_MODE_WRITES;
        cursor.cut = 1;
        need_init = true;
    }
    if (cursor.mode == MINIOS_TEST_SQLITE_FAULT_MODE_DONE) {
        lib::kprintf("[sqlite-fault] PASS\n");
        sbi::shutdown();
    }
    if (need_init) {
        reset_sqlite_fault_database();
        cursor.cut = 1;
        cursor.reserved[0] = 0;
    }
    cursor.verify_value = cursor.cut;
    cursor.must_equal = 0;
    persist_cursor(state.get(), cursor);
    char value_buffer[MINIOS_TEST_SQLITE_FAULT_NUMBER_BYTES]{};
    format_number(value_buffer, sizeof(value_buffer), static_cast<i32>(cursor.cut));
    if (cursor.mode == MINIOS_TEST_SQLITE_FAULT_MODE_WRITES) {
        drivers::virtio_blk::set_crash_after_writes(cursor.cut);
    } else if (cursor.mode == MINIOS_TEST_SQLITE_FAULT_MODE_REORDER_FULL) {
        drivers::virtio_blk::enable_reordered_write_cache();
        drivers::virtio_blk::arm_reordered_cache_fault(cursor.cut - 1, false);
    } else {
        drivers::virtio_blk::enable_reordered_write_cache();
        drivers::virtio_blk::arm_reordered_cache_fault(cursor.cut - 1, true);
    }
    const char* const args[] = {"/sqlite", "fault", "commit", value_buffer};
    const auto code = run_sqlite_task(args, sizeof(args) / sizeof(args[0]));
    const auto triggered = drivers::virtio_blk::fault_triggered();
    if (cursor.mode != MINIOS_TEST_SQLITE_FAULT_MODE_WRITES) {
        drivers::virtio_blk::disable_reordered_write_cache();
    }
    drivers::virtio_blk::clear_crash_injection();
    if (!triggered) {
        KASSERT(code == 0, "sqlite-fault commit failed without injected fault");
        cursor.must_equal = 1;
        persist_cursor(state.get(), cursor);
    }
    lib::kprintf("[sqlite-fault] interrupt mode=%u cut=%u triggered=%u exit=%d\n", cursor.mode, cursor.cut,
                 triggered ? 1U : 0U, code);
    arch::disable_irq();
    for (;;) {
        arch::cpu_relax();
    }
}
}  // namespace tests
