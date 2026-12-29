#include <stdarg.h>

#include <abi/shell_io.hpp>
#include <syscall_user.hpp>

extern "C" [[gnu::weak, gnu::used]] void* memset(void* dst, int32_t v, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) {
        d[i] = static_cast<uint8_t>(v);
    }
    return dst;
}

extern "C" [[gnu::weak, gnu::used]] void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

namespace user {
namespace {
constexpr int32_t MINIOS_USER_RUNTIME_STDOUT_FD = 1;
bool write_stream(int32_t fd, const char* data, size_t bytes) {
    return command::write_all(data, bytes, [fd](const char* chunk, uint64_t size) { return write(fd, chunk, size); });
}
}  // namespace

bool write_stdout(const char* data, size_t bytes) {
    return write_stream(MINIOS_USER_RUNTIME_STDOUT_FD, data, bytes);
}

size_t ustrlen(const char* s) {
    size_t n = 0;
    while (s && s[n] != '\0') {
        ++n;
    }
    return n;
}

int32_t ustrcmp(const char* a, const char* b) {
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return static_cast<uint8_t>(*a) - static_cast<uint8_t>(*b);
}

int32_t ustrncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i] || a[i] == '\0') {
            return static_cast<uint8_t>(a[i]) - static_cast<uint8_t>(b[i]);
        }
    }
    return 0;
}

void ustrncpy(char* dst, const char* src, size_t n) {
    size_t i = 0;
    for (; i < n && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    for (; i < n; ++i) {
        dst[i] = '\0';
    }
}

void umemcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

void umemset(void* dst, int32_t v, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) {
        d[i] = static_cast<uint8_t>(v);
    }
}

namespace {
struct PrintBuf {
    int32_t fd;
    char buf[512]{};
    size_t pos = 0;
    bool ok = true;

    void flush() {
        if (this->pos > 0) {
            this->ok = write_stream(this->fd, this->buf, this->pos);
            this->pos = 0;
        }
    }
    void emit(char c) {
        if (this->pos >= sizeof(this->buf)) {
            this->flush();
        }
        if (this->ok) {
            this->buf[this->pos++] = c;
        }
    }
};

void uprint_uint(PrintBuf& pb, uint64_t val, uint32_t base, int32_t width, char pad, bool upper, bool left) {
    const char* digs = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[32];
    int32_t len = 0;
    if (val == 0) {
        tmp[len++] = '0';
    } else {
        while (val > 0) {
            tmp[len++] = digs[val % base];
            val /= base;
        }
    }
    if (!left) {
        for (int32_t i = len; i < width; ++i) {
            pb.emit(pad);
        }
    }
    int32_t orig = len;
    while (len > 0) {
        pb.emit(tmp[--len]);
    }
    if (left) {
        for (int32_t i = orig; i < width; ++i) {
            pb.emit(' ');
        }
    }
}

void uprint_int(PrintBuf& pb, int64_t val, int32_t width, char pad, bool left) {
    if (val < 0) {
        pb.emit('-');
        uint64_t mag = static_cast<uint64_t>(-(val + 1)) + 1ULL;
        uprint_uint(pb, mag, 10, width > 0 ? width - 1 : 0, pad, false, left);
    } else {
        uprint_uint(pb, static_cast<uint64_t>(val), 10, width, pad, false, left);
    }
}

}  // namespace

bool vprint_fd(int32_t fd, const char* fmt, va_list args) {
    constexpr int32_t MINIOS_USER_FORMAT_WIDTH_LIMIT = 4096;
    PrintBuf pb{.fd = fd};
    for (const char* p = fmt; *p != '\0'; ++p) {
        if (*p != '%') {
            pb.emit(*p);
            continue;
        }
        ++p;
        if (*p == '\0') {
            break;
        }
        bool left = false;
        char pad = ' ';
        while (*p == '-' || *p == '0') {
            if (*p == '-') {
                left = true;
            } else {
                pad = '0';
            }
            ++p;
        }
        if (left) {
            pad = ' ';
        }
        int32_t width = 0;
        while (*p >= '0' && *p <= '9') {
            const auto next = width * 10 + (*p - '0');
            width = next < MINIOS_USER_FORMAT_WIDTH_LIMIT ? next : MINIOS_USER_FORMAT_WIDTH_LIMIT;
            ++p;
        }
        bool is_long = false;
        while (*p == 'l') {
            is_long = true;
            ++p;
        }
        if (!*p) {
            break;
        }
        switch (*p) {
            case 'c': {
                pb.emit(static_cast<char>(va_arg(args, int32_t)));
                break;
            }
            case 's': {
                const char* s = va_arg(args, const char*);
                if (!s) {
                    s = "(null)";
                }
                int32_t slen = static_cast<int32_t>(ustrlen(s));
                if (!left) {
                    for (int32_t i = slen; i < width; ++i) {
                        pb.emit(' ');
                    }
                }
                while (*s) {
                    pb.emit(*s++);
                }
                if (left) {
                    for (int32_t i = slen; i < width; ++i) {
                        pb.emit(' ');
                    }
                }
                break;
            }
            case 'd': {
                [[fallthrough]];
            }
            case 'i': {
                int64_t v = is_long ? va_arg(args, int64_t) : static_cast<int64_t>(va_arg(args, int32_t));
                uprint_int(pb, v, width, pad, left);
                break;
            }
            case 'u': {
                uint64_t v = is_long ? va_arg(args, uint64_t) : static_cast<uint64_t>(va_arg(args, uint32_t));
                uprint_uint(pb, v, 10, width, pad, false, left);
                break;
            }
            case 'x': {
                [[fallthrough]];
            }
            case 'X': {
                uint64_t v = is_long ? va_arg(args, uint64_t) : static_cast<uint64_t>(va_arg(args, uint32_t));
                uprint_uint(pb, v, 16, width, pad, *p == 'X', left);
                break;
            }
            case '%': {
                pb.emit('%');
                break;
            }
            default: {
                pb.emit('%');
                pb.emit(*p);
                break;
            }
        }
    }
    pb.flush();
    return pb.ok;
}

bool uprintf(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    const auto ok = vprint_fd(MINIOS_USER_RUNTIME_STDOUT_FD, fmt, args);
    va_end(args);
    return ok;
}

}  // namespace user
