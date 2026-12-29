#pragma once
#include <abi/limits.hpp>

namespace abi {
// 内核与用户态通过 readdir 交换此记录，名称始终包含结尾零字节。
struct DirEntry {
    uint64_t ino;
    uint64_t size;
    uint32_t type;
    uint32_t pad;
    char name[MINIOS_ABI_FILE_NAME_BYTES];
};
static_assert(sizeof(DirEntry) == 280);
}  // namespace abi
