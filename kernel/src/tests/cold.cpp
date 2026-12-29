#include <arch/csr.hpp>
#include <arch/sbi.hpp>
#include <drivers/virtio_blk.hpp>
#include <fs/journal.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <lib/panic.hpp>
#include <tests/boot.hpp>

namespace tests {
namespace {
using namespace fs;
using Handle = lib::ScopedOwner<File, close>;
constexpr char MINIOS_TEST_COLD_SOURCE_PATH[] = "/mnt/source";
constexpr char MINIOS_TEST_COLD_TARGET_PATH[] = "/mnt/dir/target";
constexpr char MINIOS_TEST_COLD_CURSOR_PATH[] = "/mnt/step";
constexpr u32 MINIOS_TEST_COLD_OPEN_FLAGS = MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
constexpr u32 MINIOS_TEST_COLD_SOURCE_VALUE = 0x1234;
constexpr u32 MINIOS_TEST_COLD_TARGET_VALUE = 0x5678;
// 两个目录块和被覆盖的打开 inode 占三个日志块。先写头、数据、提交，随后写回、推进序号并清头。
constexpr u32 MINIOS_TEST_COLD_LOG_BLOCKS = 3;
constexpr u32 MINIOS_TEST_COLD_COMMIT_WRITES = MINIOS_TEST_COLD_LOG_BLOCKS + 2;
constexpr u32 MINIOS_TEST_COLD_TOTAL_WRITES = MINIOS_TEST_COLD_COMMIT_WRITES + MINIOS_TEST_COLD_LOG_BLOCKS + 2;

struct Cursor {
    u64 blocks;
    u64 inodes;
    u32 cut;
    u32 reserved;
};

template<typename T>
void persist(File* file, const T& data) {
    file->offset = 0;
    const auto written = write(file, &data, sizeof(data));
    KASSERT(written == sizeof(data), "cold fixture write");
    const auto saved = fsync(file);
    KASSERT(saved, "cold fixture sync");
}

void expect(File* file, u32 value) {
    KASSERT(file, "missing name after reboot");
    u32 word = 0;
    const auto bytes = read(file, &word, sizeof(word));
    KASSERT(bytes == sizeof(word) && word == value, "wrong content after reboot");
    KASSERT(file->inode->size == sizeof(word), "wrong size after reboot");
}

void verify(const Cursor& previous) {
    const auto committed = previous.cut > MINIOS_TEST_COLD_COMMIT_WRITES;
    Handle src(open(MINIOS_TEST_COLD_SOURCE_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    Handle dst(open(MINIOS_TEST_COLD_TARGET_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    if (committed) {
        KASSERT(!src, "old name still present");
        expect(dst.get(), MINIOS_TEST_COLD_SOURCE_VALUE);
    } else {
        expect(src.get(), MINIOS_TEST_COLD_SOURCE_VALUE);
        expect(dst.get(), MINIOS_TEST_COLD_TARGET_VALUE);
    }
    MiniFsStats stats{};
    const auto sampled = get_minifs_stats(stats);
    KASSERT(sampled, "mount statistics");
    KASSERT(stats.free_blocks == previous.blocks + committed, "cold block leak");
    KASSERT(stats.free_inodes == previous.inodes + committed, "cold inode leak");
    const auto repeated = journal::replay();
    KASSERT(repeated == 0, "cold replay not idempotent");
    lib::kprintf("[cold] recovered cut=%u committed=%u\n", previous.cut, static_cast<u32>(committed));
}

void interrupt_rename(Cursor& next, File* state) {
    Handle src(open(MINIOS_TEST_COLD_SOURCE_PATH, MINIOS_TEST_COLD_OPEN_FLAGS));
    Handle dst(open(MINIOS_TEST_COLD_TARGET_PATH, MINIOS_TEST_COLD_OPEN_FLAGS));
    KASSERT(src && dst, "prepare rename");
    persist(src.get(), MINIOS_TEST_COLD_SOURCE_VALUE);
    persist(dst.get(), MINIOS_TEST_COLD_TARGET_VALUE);
    MiniFsStats stats{};
    const auto measured = get_minifs_stats(stats);
    KASSERT(measured, "fixture statistics");
    next.blocks = stats.free_blocks;
    next.inodes = stats.free_inodes;
    ++next.cut;
    persist(state, next);
    drivers::virtio_blk::set_crash_after_writes(next.cut);
    const auto moved = rename(MINIOS_TEST_COLD_SOURCE_PATH, MINIOS_TEST_COLD_TARGET_PATH);
    const auto success = moved == FileError::MINIOS_FS_ERROR_NONE_CODE;
    KASSERT(success == (next.cut > MINIOS_TEST_COLD_COMMIT_WRITES), "unexpected commit boundary");
    // 文件仍然打开。宿主看到标记后直接杀掉该 QEMU 进程，不执行 close、卸载或关机。
    lib::kprintf("[cold] interrupt cut=%u\n", next.cut);
    arch::disable_irq();
    for (;;) {
        arch::cpu_relax();
    }
}
}  // namespace

[[noreturn]] void check_cold_mount() {
    const auto disk = drivers::virtio_blk::is_real_virtio();
    KASSERT(disk, "cold test needs a persistent VirtIO disk");
    Cursor step{};
    Handle state(open(MINIOS_TEST_COLD_CURSOR_PATH, MINIOS_TEST_COLD_OPEN_FLAGS));
    KASSERT(state, "cold cursor");
    if (state->inode->size) {
        const auto size = read(state.get(), &step, sizeof(step));
        KASSERT(size == sizeof(step), "cold cursor short read");
        verify(step);
    } else {
        const auto made = mkdir("/mnt/dir");
        KASSERT(made, "cold parent");
        persist(state.get(), step);
    }
    if (step.cut > MINIOS_TEST_COLD_TOTAL_WRITES) {
        lib::kprintf("[cold] PASS\n");
        sbi::shutdown();
    }
    interrupt_rename(step, state.get());
    KPANIC("cold test returned");
}
}  // namespace tests
