#pragma once
#include <abi/command.hpp>

namespace command {
constexpr uint64_t MINIOS_ABI_SHELL_COPY_BYTES = 512;
inline constexpr char MINIOS_ABI_SHELL_COPY_PENDING_MESSAGE[] =
    "cp/mv: destination updated, sync pending. Source kept. Retry fsync only.\n";
inline constexpr char MINIOS_ABI_SHELL_REDIRECT_PENDING_MESSAGE[] =
    "redirection: destination updated, sync pending. Retry fsync only.\n";

// 可注入宿主机短写或失败的测试替身。write 返回本次进度，不能超过请求长度。
// 只借用输入与回调，遇到错误或零进度返回 false，不会忙等。时间与已写入字节数成正比。
template<class Write>
[[nodiscard]] bool write_all(const char* data, uint64_t bytes, Write write) {
    uint64_t offset = 0;
    while (offset < bytes) {
        const auto remaining = bytes - offset;
        const auto count = write(data + offset, remaining);
        if (count <= 0) {
            return false;
        }
        if (static_cast<uint64_t>(count) > remaining) {
            return false;
        }
        offset += static_cast<uint64_t>(count);
    }
    return true;
}

// 只在读到 EOF 后同步。读、写或同步失败均不能报告复制成功，mv 必须保留源文件。
template<class Read, class Write, class Sync>
[[nodiscard]] bool copy_stream(Read read, Write write, Sync sync) {
    char buffer[MINIOS_ABI_SHELL_COPY_BYTES];
    for (;;) {
        const auto count = read(buffer, sizeof(buffer));
        if (count < 0) {
            return false;
        }
        if (!count) {
            return sync();
        }
        const auto bytes = static_cast<uint64_t>(count);
        if (bytes > sizeof(buffer)) {
            return false;
        }
        if (!write_all(buffer, bytes, write)) {
            return false;
        }
    }
}

// echo 和 write 共用同一套空格规则。调用者决定是否追加换行，始终为终止符留一字节。
// 缓冲区不足时返回 false，调用者不能用截断结果打开目标文件。
template<uint64_t Capacity>
    requires(Capacity > 0)
[[nodiscard]] bool join_arguments(const ParsedCmd& pc, int32_t first, bool newline, char (&out)[Capacity],
                                  uint64_t& length) {
    if (first < 0 || first > pc.argc) {
        return false;
    }
    uint64_t used = 0;
    for (auto i = first; i < pc.argc; ++i) {
        if (i > first) {
            if (used + 1 >= Capacity) {
                return false;
            }
            out[used++] = ' ';
        }
        for (const auto* cursor = pc.argv[i]; *cursor; ++cursor) {
            if (used + 1 >= Capacity) {
                return false;
            }
            out[used++] = *cursor;
        }
    }
    if (newline) {
        if (used + 1 >= Capacity) {
            return false;
        }
        out[used++] = '\n';
    }
    out[used] = '\0';
    length = used;
    return true;
}
}  // namespace command
