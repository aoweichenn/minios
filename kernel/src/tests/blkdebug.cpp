#include <arch/sbi.hpp>
#include <drivers/virtio_blk.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <tests/boot.hpp>

namespace tests {
namespace {
constexpr u8 MINIOS_TEST_BLKDEBUG_ORIGINAL_BYTE = 0xa5;
constexpr u8 MINIOS_TEST_BLKDEBUG_REPLACEMENT_BYTE = 0x5a;
constexpr u8 MINIOS_TEST_BLKDEBUG_SENTINEL_BYTE = 0x3c;
u8 g_block[drivers::virtio_blk::MINIOS_DRIVERS_VIRTIO_BLOCK_BYTES]{};

void check_contents(u8 expected) {
    for (const auto byte : g_block) {
        KASSERT(byte == expected, "blkdebug: unexpected block contents");
    }
}
}  // namespace

// The host seeds the last block reserved by MiniFS. No guest fault injection:
// the same kernel runs unchanged for the control and all failure cases.
[[noreturn]] void check_cold_mount() {
    using namespace drivers::virtio_blk;
    KASSERT(is_real_virtio(), "blkdebug requires VirtIO");
    const auto block = total_blocks() - 1;
    memset(g_block, MINIOS_TEST_BLKDEBUG_SENTINEL_BYTE, sizeof(g_block));
    const auto read_ok = read_block(block, g_block);
    if (!read_ok) {
        check_contents(MINIOS_TEST_BLKDEBUG_SENTINEL_BYTE);
        lib::kprintf("[blkdebug] read failed, buffer unchanged\n");
        sbi::shutdown();
    }
    check_contents(MINIOS_TEST_BLKDEBUG_ORIGINAL_BYTE);
    memset(g_block, MINIOS_TEST_BLKDEBUG_REPLACEMENT_BYTE, sizeof(g_block));
    const auto write_ok = write_block(block, g_block);
    if (!write_ok) {
        const auto read_old = read_block(block, g_block);
        KASSERT(read_old, "blkdebug: read after failed write");
        check_contents(MINIOS_TEST_BLKDEBUG_ORIGINAL_BYTE);
        lib::kprintf("[blkdebug] write failed, original intact\n");
        sbi::shutdown();
    }
    const auto synced = flush();
    KASSERT(synced, "blkdebug: flush failed");
    memset(g_block, MINIOS_TEST_BLKDEBUG_SENTINEL_BYTE, sizeof(g_block));
    const auto read_new = read_block(block, g_block);
    KASSERT(read_new, "blkdebug: readback failed");
    check_contents(MINIOS_TEST_BLKDEBUG_REPLACEMENT_BYTE);
    lib::kprintf("[blkdebug] read and write succeeded\n");
    sbi::shutdown();
}
}  // namespace tests
