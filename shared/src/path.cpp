#include <abi/limits.hpp>
#include <abi/path.hpp>

namespace paths {
namespace {
bool append_raw(const char* text, char* out, uint64_t& used) {
    uint64_t length = 0;
    for (const auto* p = text; *p; ++p) {
        length = *p == '/' ? 0 : length + 1;
        if (length > abi::MINIOS_ABI_FILE_NAME_LIMIT || used + 1 >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
            out[0] = '\0';
            return false;
        }
        out[used++] = *p;
    }
    return true;
}

// 始终保留根斜杠。遇到 .. 时直接从输出末尾撤销一个分量。
bool append_component(const char* start, uint64_t length, char* out, uint64_t& used) {
    if (length == 1 && start[0] == '.') {
        return true;
    }
    if (length == 2 && start[0] == '.') {
        if (start[1] == '.') {
            while (used > 1 && out[used - 1] != '/') {
                --used;
            }
            if (used > 1) {
                --used;
            }
            return true;
        }
    }
    if (length > abi::MINIOS_ABI_FILE_NAME_LIMIT || used + length + (used > 1) >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    if (used > 1) {
        out[used++] = '/';
    }
    for (uint64_t i = 0; i < length; ++i) {
        out[used++] = start[i];
    }
    return true;
}
}  // namespace

bool absolute(const char* cwd, const char* input, char* out, uint64_t capacity) {
    if (!out || capacity == 0) {
        return false;
    }
    out[0] = '\0';
    if (capacity < abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    uint64_t used = 0;
    const auto* const path = input ? input : "";
    if (*path != '/') {
        if (!cwd || *cwd != '/') {
            return false;
        }
        const auto copied = append_raw(cwd, out, used);
        if (!copied) {
            return false;
        }
        if (*path && used > 1) {
            const auto separated = append_raw("/", out, used);
            if (!separated) {
                return false;
            }
        }
    }
    const auto copied = append_raw(path, out, used);
    if (!copied) {
        return false;
    }
    out[used] = '\0';
    return true;
}

bool normalize(const char* cwd, const char* input, char* out, uint64_t capacity) {
    if (!out || capacity == 0) {
        return false;
    }
    out[0] = '\0';
    if (capacity < abi::MINIOS_ABI_FILE_PATH_BYTES) {
        return false;
    }
    uint64_t used = 1;
    out[0] = '/';
    const char* p = input ? input : "";
    if (*p != '/') {
        if (!cwd || cwd[0] != '/') {
            out[0] = '\0';
            return false;
        }
        for (; cwd[used] != '\0'; ++used) {
            if (used + 1 >= abi::MINIOS_ABI_FILE_PATH_BYTES) {
                out[0] = '\0';
                return false;
            }
            out[used] = cwd[used];
        }
    }
    while (*p) {
        if (*p == '/') {
            ++p;
            continue;
        }
        const auto* start = p;
        while (*p && *p != '/') {
            ++p;
        }
        if (!append_component(start, static_cast<uint64_t>(p - start), out, used)) {
            out[0] = '\0';
            return false;
        }
    }
    out[used] = '\0';
    return true;
}
}  // namespace paths
