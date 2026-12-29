#pragma once
#include <stddef.h>
#include <stdint.h>

namespace abi {
// RV64 用户可见布局，只存值，不得传入内核指针。两侧共享声明和尺寸断言。
struct UserStat {
    uint64_t ino;
    uint64_t size;
    uint32_t nlink;
    uint32_t type;
    char fs_type[16];
};
static_assert(sizeof(UserStat) == 40);

struct UserUptime {
    uint64_t ticks;
    uint32_t cpus;
    uint32_t pad;
    uint64_t tasks;
};
static_assert(sizeof(UserUptime) == 24);

struct UserMiniFsStats {
    uint32_t version;
    uint32_t num_groups;
    uint32_t inodes_per_group;
    uint32_t reserved = 0;  // 显式占用原有对齐空隙。
    uint64_t total_blocks;
    uint64_t free_blocks;
    uint64_t total_inodes;
    uint64_t free_inodes;
    uint64_t ext_coalesces;
    uint64_t ext_tree_splits;
};
static_assert(sizeof(UserMiniFsStats) == 64);

static_assert(offsetof(UserStat, fs_type) == 24);
static_assert(offsetof(UserMiniFsStats, total_blocks) == 16);
}  // namespace abi
