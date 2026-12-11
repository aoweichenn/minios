#include <lib/string.hpp>

extern "C" {

void *memset(void *dst, int value, usize count) {
    auto *p = static_cast<u8 *>(dst);
    u8 byte = static_cast<u8>(value);

    // Align up to 8-byte boundary
    while (count > 0 && (reinterpret_cast<usize>(p) & 7ULL) != 0) {
        *p++ = byte;
        --count;
    }

    // 64-bit word-wide bulk fill (8x faster for multi-GiB struct Page[]
    // zeroing)
    if (count >= 8) {
        u64 word = static_cast<u64>(byte);
        word |= word << 8;
        word |= word << 16;
        word |= word << 32;
        auto *p64 = reinterpret_cast<u64 *>(p);
        usize words = count >> 3;
        for (usize i = 0; i < words; ++i) {
            p64[i] = word;
        }
        p += words << 3;
        count &= 7ULL;
    }

    while (count > 0) {
        *p++ = byte;
        --count;
    }
    return dst;
}

void *memcpy(void *dst, const void *src, usize count) {
    auto *d = static_cast<u8 *>(dst);
    const auto *s = static_cast<const u8 *>(src);

    // Fast path when both pointers share 8-byte alignment
    if (((reinterpret_cast<usize>(d) ^ reinterpret_cast<usize>(s)) & 7ULL) ==
        0) {
        while (count > 0 && (reinterpret_cast<usize>(d) & 7ULL) != 0) {
            *d++ = *s++;
            --count;
        }
        auto *d64 = reinterpret_cast<u64 *>(d);
        const auto *s64 = reinterpret_cast<const u64 *>(s);
        usize words = count >> 3;
        for (usize i = 0; i < words; ++i) {
            d64[i] = s64[i];
        }
        d += words << 3;
        s += words << 3;
        count &= 7ULL;
    }

    while (count > 0) {
        *d++ = *s++;
        --count;
    }
    return dst;
}

void *memmove(void *dst, const void *src, usize count) {
    auto *d = static_cast<u8 *>(dst);
    const auto *s = static_cast<const u8 *>(src);
    if (d < s) {
        return memcpy(dst, src, count);
    } else if (d > s) {
        for (usize i = count; i > 0; --i) {
            d[i - 1] = s[i - 1];
        }
    }
    return dst;
}

int memcmp(const void *lhs, const void *rhs, usize count) {
    const auto *a = static_cast<const u8 *>(lhs);
    const auto *b = static_cast<const u8 *>(rhs);
    for (usize i = 0; i < count; ++i) {
        if (a[i] != b[i]) {
            return static_cast<int>(a[i]) - static_cast<int>(b[i]);
        }
    }
    return 0;
}

usize strlen(const char *s) {
    usize len = 0;
    while (s[len] != '\0') {
        ++len;
    }
    return len;
}

int strcmp(const char *a, const char *b) {
    while (*a && (*a == *b)) {
        ++a;
        ++b;
    }
    return static_cast<unsigned char>(*a) - static_cast<unsigned char>(*b);
}

int strncmp(const char *a, const char *b, usize n) {
    for (usize i = 0; i < n; ++i) {
        if (a[i] != b[i] || a[i] == '\0') {
            return static_cast<unsigned char>(a[i]) -
                   static_cast<unsigned char>(b[i]);
        }
    }
    return 0;
}

char *strncpy(char *dst, const char *src, usize n) {
    usize i = 0;
    for (; i < n && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    for (; i < n; ++i) {
        dst[i] = '\0';
    }
    return dst;
}

} // extern "C"
