#include <fs/cowfs.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>
#include <mm/page.hpp>
#include <tests/boot.hpp>

namespace tests {
using namespace ::fs;
using namespace ::fs::cowfs;

void check_snapshots() {
    // 1. Write 2 blocks (8 KiB) to /cow/data.bin
    File* f =
        open("/cow/data.bin", MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(f != nullptr, "cowfs: create /cow/data.bin failed");
    auto* wbuf = new char[8192];
    memset(wbuf, 'A', 4096);
    memset(wbuf + 4096, 'B', 4096);
    KASSERT(write(f, wbuf, 8192) == 8192, "cowfs: write 8 KiB failed");
    close(f);

    CowStats s1 = stats();
    KASSERT(s1.allocated_blocks == 2, "cowfs: expected 2 allocated blocks");

    // 2. O(1) Instantaneous Snapshot -> 0 extra blocks allocated!
    KASSERT(create_snapshot("snap1"), "cowfs: create_snapshot failed");
    CowStats s2 = stats();
    KASSERT(s2.allocated_blocks == s1.allocated_blocks, "cowfs: O(1) snapshot must allocate 0 extra blocks!");

    // 3. Overwrite ONLY block 0 -> CoW allocates +1 delta block (block 1 stays
    // shared!)
    File* f2 = open("/cow/data.bin", MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(f2 != nullptr, "cowfs: reopen /cow/data.bin failed");
    const char* patch = "COW_MODIFIED_BLOCK0";
    KASSERT(write(f2, patch, strlen(patch)) == static_cast<isize>(strlen(patch)), "cowfs: CoW overwrite failed");
    close(f2);

    CowStats s3 = stats();
    KASSERT(s3.allocated_blocks == 3 && s3.cow_splits >= 1,
            "cowfs: CoW overwrite should allocate exactly +1 delta block!");

    // 4. Verify snapshot "snap1" still has untouched 'A's!
    char snap_buf[32]{};
    KASSERT(read_snapshot_file("snap1", "data.bin", snap_buf, 19, 0) == 19, "cowfs: read_snapshot_file failed");
    KASSERT(snap_buf[0] == 'A' && snap_buf[18] == 'A', "cowfs: snapshot was corrupted by live CoW write!");

    // 5. Zero-copy reflink clone -> 0 extra blocks until written!
    KASSERT(reflink("data.bin", "clone.bin"), "cowfs: reflink failed");
    CowStats s4 = stats();
    KASSERT(s4.allocated_blocks == s3.allocated_blocks, "cowfs: reflink must allocate 0 extra blocks!");

    File* fc = open("/cow/clone.bin", MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(fc != nullptr, "cowfs: open reflink clone failed");
    const char* cl_patch = "CLONE_ONLY_WRITE___";
    KASSERT(write(fc, cl_patch, strlen(cl_patch)) == static_cast<isize>(strlen(cl_patch)),
            "cowfs: clone CoW write failed");

    // Live data.bin must still start with "COW_MODIFIED_BLOCK0"
    File* f3 = open("/cow/data.bin", MINIOS_FS_OPEN_RDONLY_MODE);
    char check[32]{};
    read(f3, check, 19);
    close(f3);
    KASSERT(strncmp(check, patch, 19) == 0, "cowfs: reflink write mutated original file!");

    // 6. Atomic 1-click rollback to "snap1" -> restores original 'A's!
    KASSERT(rollback_snapshot("snap1"), "cowfs: rollback_snapshot failed");
    const auto* const entry = path_lookup("/cow/clone.bin");
    KASSERT(!entry, "rollback retained clone name");
    auto* const replacement = open("/cow/clone.bin", MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_RDWR_MODE);
    KASSERT(replacement, "recreate rolled back clone");
    KASSERT(replacement->inode->ino != fc->inode->ino, "rollback reused a live inode number");
    const auto stale_read = read(fc, check, 1);
    KASSERT(stale_read < 0, "stale snapshot handle reported EOF");
    const auto stale_write = write(fc, patch, 1);
    KASSERT(stale_write < 0 && replacement->inode->size == 0, "stale snapshot handle wrote to replacement");
    close(fc);
    close(replacement);
    File* f4 = open("/cow/data.bin", MINIOS_FS_OPEN_RDONLY_MODE);
    memset(check, 0, sizeof(check));
    read(f4, check, 19);
    close(f4);
    KASSERT(check[0] == 'A' && check[18] == 'A', "cowfs: rollback did not restore snapshot data!");

    constexpr u64 MINIOS_FS_COWFS_TEST_OFFSET = (1ULL << 30) - 1;
    constexpr u8 MINIOS_FS_COWFS_INITIAL_BYTE = 0x55;
    constexpr u8 MINIOS_FS_COWFS_MODIFIED_BYTE = 0xAA;
    auto* file =
        open("/cow/large", MINIOS_FS_OPEN_RDWR_MODE | MINIOS_FS_OPEN_CREATE_MASK | MINIOS_FS_OPEN_TRUNCATE_MASK);
    KASSERT(file, "创建稀疏文件失败");
    file->offset = MINIOS_FS_COWFS_TEST_OFFSET;
    KASSERT(write(file, &MINIOS_FS_COWFS_INITIAL_BYTE, 1) == 1, "最后一页写入失败");
    KASSERT(write(file, &MINIOS_FS_COWFS_INITIAL_BYTE, 1) < 0, "越过逻辑文件上限");
    KASSERT(create_snapshot("large-before"), "创建快照失败");
    file->offset = MINIOS_FS_COWFS_TEST_OFFSET;
    KASSERT(write(file, &MINIOS_FS_COWFS_MODIFIED_BYTE, 1) == 1, "末页写时复制失败");
    u8 old = 0;
    const auto copied = read_snapshot_file("large-before", "large", &old, 1, MINIOS_FS_COWFS_TEST_OFFSET);
    KASSERT(copied == 1 && old == MINIOS_FS_COWFS_INITIAL_BYTE, "快照内容错误");
    constexpr u64 MINIOS_TEST_SNAPSHOT_HOLE_OFFSET = mm::MINIOS_MM_PAGE_SIZE_BYTES - 1;
    u8 hole[2]{1, 1};
    const auto from_snapshot =
        read_snapshot_file("large-before", "large", hole, sizeof(hole), MINIOS_TEST_SNAPSHOT_HOLE_OFFSET);
    KASSERT(from_snapshot == sizeof(hole), "跨页空洞短读");
    KASSERT(!hole[0] && !hole[1], "快照空洞未补零");
    file->offset = MINIOS_TEST_SNAPSHOT_HOLE_OFFSET;
    hole[0] = 1;
    hole[1] = 1;
    const auto from_live = read(file, hole, sizeof(hole));
    KASSERT(from_live == sizeof(hole), "当前根空洞短读");
    KASSERT(!hole[0] && !hole[1], "当前根空洞未补零");
    KASSERT(file->offset == MINIOS_TEST_SNAPSHOT_HOLE_OFFSET + sizeof(hole), "文件偏移未更新");
    close(file);
    lib::kprintf("[limits] cowfs sparse 1 GiB + snapshot: PASS\n");
    delete[] wbuf;
    CowStats sf = stats();
    lib::kprintf(
        "[topic-a] A3 CoW FS (B-Tree dual-slot gen=%lu, O(1) snap=%lu, "
        "reflink=%lu, rollback=%lu, cow_splits=%lu): PASS\n",
        sf.generation, sf.snapshots, sf.reflinks, sf.rollbacks, sf.cow_splits);
}
}  // namespace tests
