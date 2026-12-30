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
constexpr char MINIOS_TEST_COLD_CACHE_SOURCE_PATH[] = "/mnt/source";
constexpr char MINIOS_TEST_COLD_CACHE_TARGET_PATH[] = "/mnt/dir/target";
constexpr char MINIOS_TEST_COLD_CACHE_CURSOR_PATH[] = "/mnt/step";
constexpr u32 MINIOS_TEST_COLD_CACHE_OPEN_FLAGS = MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_RDWR_MODE;
constexpr u32 MINIOS_TEST_COLD_CACHE_SOURCE_VALUE = 0x1234;
constexpr u32 MINIOS_TEST_COLD_CACHE_TARGET_VALUE = 0x5678;
// 本事务按顺序写入日志头、3 个日志数据块、提交标记、3 个原位块、
// 新日志超级块和清空日志头，共 10 次块提交。每次提交都可能被掉电截断。
constexpr u32 MINIOS_TEST_COLD_CACHE_WRITE_POSITIONS = 10;
constexpr u32 MINIOS_TEST_COLD_CACHE_REORDER_CUTS = 10;
constexpr u32 MINIOS_TEST_COLD_CACHE_FAULT_CUTS = 20;
// 非撕裂位置 6 才完整落盘第 5 次提交（提交标记）；位置 5 只有撕裂的前半块落盘，
// 提交标记的魔数、序号与 CRC 都在前 2 KiB 内，因此事务已提交。
constexpr u32 MINIOS_TEST_COLD_CACHE_FULL_COMMIT_POSITION = 6;
constexpr u32 MINIOS_TEST_COLD_CACHE_TORN_COMMIT_POSITION = 5;

struct Cursor {
    u64 blocks;
    u64 inodes;
    u32 cut;
    u32 reserved;
};

u32 cut_position(u32 cut) {
    return ((cut - 1) % MINIOS_TEST_COLD_CACHE_WRITE_POSITIONS) + 1;
}

bool cut_is_torn(u32 cut) {
    return cut > MINIOS_TEST_COLD_CACHE_REORDER_CUTS;
}

bool expected_committed(u32 cut) {
    if (cut > MINIOS_TEST_COLD_CACHE_FAULT_CUTS) {
        return true;
    }
    const auto position = cut_position(cut);
    if (cut_is_torn(cut)) {
        return position >= MINIOS_TEST_COLD_CACHE_TORN_COMMIT_POSITION;
    }
    return position >= MINIOS_TEST_COLD_CACHE_FULL_COMMIT_POSITION;
}

template<typename T>
void persist(File* file, const T& data) {
    file->offset = 0;
    const auto written = write(file, &data, sizeof(data));
    KASSERT(written == sizeof(data), "cold-cache fixture write");
    const auto saved = fsync(file);
    KASSERT(saved, "cold-cache fixture sync");
}

void expect(File* file, u32 value) {
    KASSERT(file, "missing name after reboot");
    u32 word = 0;
    const auto bytes = read(file, &word, sizeof(word));
    KASSERT(bytes == sizeof(word) && word == value, "wrong content after reboot");
    KASSERT(file->inode->size == sizeof(word), "wrong size after reboot");
}

void verify(const Cursor& previous) {
    const auto committed = expected_committed(previous.cut);
    Handle src(open(MINIOS_TEST_COLD_CACHE_SOURCE_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    Handle dst(open(MINIOS_TEST_COLD_CACHE_TARGET_PATH, MINIOS_FS_OPEN_RDONLY_MODE));
    if (committed) {
        KASSERT(!src, "old name still present");
        expect(dst.get(), MINIOS_TEST_COLD_CACHE_SOURCE_VALUE);
    } else {
        expect(src.get(), MINIOS_TEST_COLD_CACHE_SOURCE_VALUE);
        expect(dst.get(), MINIOS_TEST_COLD_CACHE_TARGET_VALUE);
    }
    MiniFsStats stats{};
    const auto sampled = get_minifs_stats(stats);
    KASSERT(sampled, "mount statistics");
    KASSERT(stats.free_blocks == previous.blocks + committed, "cold-cache block leak");
    KASSERT(stats.free_inodes == previous.inodes + committed, "cold-cache inode leak");
    const auto repeated = journal::replay();
    KASSERT(repeated == 0, "cold-cache replay not idempotent");
    lib::kprintf("[cold-cache] recovered cut=%u committed=%u\n", previous.cut, static_cast<u32>(committed));
}

void interrupt_rename(Cursor& next, File* state) {
    Handle src(open(MINIOS_TEST_COLD_CACHE_SOURCE_PATH, MINIOS_TEST_COLD_CACHE_OPEN_FLAGS));
    Handle dst(open(MINIOS_TEST_COLD_CACHE_TARGET_PATH, MINIOS_TEST_COLD_CACHE_OPEN_FLAGS));
    KASSERT(src && dst, "prepare rename");
    persist(src.get(), MINIOS_TEST_COLD_CACHE_SOURCE_VALUE);
    persist(dst.get(), MINIOS_TEST_COLD_CACHE_TARGET_VALUE);
    MiniFsStats stats{};
    const auto measured = get_minifs_stats(stats);
    KASSERT(measured, "fixture statistics");
    next.blocks = stats.free_blocks;
    next.inodes = stats.free_inodes;
    ++next.cut;
    persist(state, next);
    drivers::virtio_blk::enable_reordered_write_cache();
    if (next.cut <= MINIOS_TEST_COLD_CACHE_FAULT_CUTS) {
        const auto position = cut_position(next.cut);
        drivers::virtio_blk::arm_reordered_cache_fault(position - 1, cut_is_torn(next.cut));
    }
    const auto moved = rename(MINIOS_TEST_COLD_CACHE_SOURCE_PATH, MINIOS_TEST_COLD_CACHE_TARGET_PATH);
    if (next.cut > MINIOS_TEST_COLD_CACHE_FAULT_CUTS) {
        const auto success = moved == FileError::MINIOS_FS_ERROR_NONE_CODE;
        KASSERT(success, "unfaulted reordered rename failed");
    }
    // 宿主看到标记后直接杀掉该 QEMU 进程；掉电前设备缓存中的剩余块随之丢失。
    lib::kprintf("[cold-cache] cut=%u\n", next.cut);
    arch::disable_irq();
    for (;;) {
        arch::cpu_relax();
    }
}
}  // namespace

[[noreturn]] void check_cold_mount() {
    const auto disk = drivers::virtio_blk::is_real_virtio();
    KASSERT(disk, "cold-cache test needs a persistent VirtIO disk");
    Cursor step{};
    Handle state(open(MINIOS_TEST_COLD_CACHE_CURSOR_PATH, MINIOS_TEST_COLD_CACHE_OPEN_FLAGS));
    KASSERT(state, "cold-cache cursor");
    if (state->inode->size) {
        const auto size = read(state.get(), &step, sizeof(step));
        KASSERT(size == sizeof(step), "cold-cache cursor short read");
        verify(step);
    } else {
        const auto made = mkdir("/mnt/dir");
        KASSERT(made, "cold-cache parent");
        persist(state.get(), step);
    }
    if (step.cut > MINIOS_TEST_COLD_CACHE_FAULT_CUTS) {
        lib::kprintf("[cold-cache] PASS\n");
        sbi::shutdown();
    }
    interrupt_rename(step, state.get());
    KPANIC("cold-cache test returned");
}
}  // namespace tests
