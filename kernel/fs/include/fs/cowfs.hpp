#pragma once

#include <fs/vfs.hpp>
#include <lib/types.hpp>

namespace fs::cowfs {

struct CowStats {
    u64 generation;
    u32 active_slot; // Dual-slot alternating superblock root (0 or 1)
    u64 allocated_blocks;
    u64 shared_blocks;
    u64 cow_splits;
    u64 snapshots;
    u64 reflinks;
    u64 rollbacks;
};

// Create and mount a Btrfs/ZFS-inspired Copy-on-Write filesystem (mounted at
// "/cow"). Never overwrites committed data blocks in-place; atomically flips
// dual-slot Superblock root pointers on every transaction!
Superblock *create_cowfs();

// O(1) zero-copy instantaneous snapshot of the entire /cow tree
bool create_snapshot(const char *snap_name);

// O(1) zero-copy file clone (shares physical data blocks via refcounts; CoW on
// first write)
bool reflink(const char *src_name, const char *dst_name);

// Atomic 1-click rollback of /cow live root to a previously taken snapshot
bool rollback_snapshot(const char *snap_name);

// Read a file directly from a read-only snapshot (without mutating live root)
isize read_snapshot_file(const char *snap_name, const char *file_name,
                         void *buf, usize len, u64 offset = 0);

CowStats stats();

// Topic A3 verification suite: CoW tree, O(1) snapshot, delta block check,
// reflink zero-copy clone, and atomic rollback
void run_selftests();

} // namespace fs::cowfs
