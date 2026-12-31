#include <arch/timer.hpp>
#include <lib/atomic.hpp>
#include <lib/crypto.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <net/ipsec.hpp>
#include <net/net.hpp>
#include <sync/spinlock.hpp>

namespace net {
namespace {

constexpr usize MINIOS_NET_IPSEC_MAX_SA_ENTRIES = 8;
constexpr usize MINIOS_NET_IPSEC_ADDRESS_BYTES = 16;
constexpr usize MINIOS_NET_IPSEC_AUTH_KEY_MAX_BYTES = 64;
constexpr usize MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES = 16;
constexpr usize MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES = 12;
constexpr usize MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES = 32;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_MIN = 96;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_MAX = 256;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_STEP = 32;
constexpr usize MINIOS_NET_IPSEC_AUTH_BITS_DEFAULT = 128;
constexpr usize MINIOS_NET_IPSEC_AH_FIXED_BYTES = 12;
constexpr usize MINIOS_NET_IPSEC_ESP_HEADER_BYTES = 8;
constexpr usize MINIOS_NET_IPSEC_ESP_IV_BYTES = 16;
constexpr usize MINIOS_NET_IPSEC_ESP_TRAILER_BYTES = 2;
constexpr usize MINIOS_NET_IPSEC_ESP_BLOCK_BYTES = 16;
constexpr usize MINIOS_NET_IPSEC_IPV6_HEADER_BYTES = 40;
constexpr usize MINIOS_NET_IPSEC_AH_ICV_OFFSET = 12;
constexpr usize MINIOS_NET_IPSEC_AH_SPI_OFFSET = 4;
constexpr usize MINIOS_NET_IPSEC_AH_SEQUENCE_OFFSET = 8;
constexpr usize MINIOS_NET_IPSEC_ESP_SPI_OFFSET = 0;
constexpr usize MINIOS_NET_IPSEC_ESP_SEQUENCE_OFFSET = 4;
constexpr usize MINIOS_NET_IPSEC_MAX_TOKENS = 8;
constexpr usize MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS = 32;
constexpr usize MINIOS_NET_IPSEC_HEX_SPI_DIGITS = 8;
constexpr u32 MINIOS_NET_IPSEC_DECIMAL_RADIX = 10;
constexpr u32 MINIOS_NET_IPSEC_NIBBLE_BITS = 4;
constexpr u32 MINIOS_NET_IPSEC_BYTE_MASK = 0xff;
constexpr u8 MINIOS_NET_IPSEC_PROTOCOL_AH = 51;
constexpr u8 MINIOS_NET_IPSEC_PROTOCOL_ESP = 50;
constexpr u8 MINIOS_NET_IPSEC_SEQUENCE_INITIAL = 1;
constexpr u8 MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS = 64;
constexpr u32 MINIOS_NET_IPSEC_REPLAY_ZERO_SEQUENCE = 0;
constexpr u64 MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT = 0x1ULL;
constexpr u8 MINIOS_NET_IPSEC_AH_LENGTH_OFFSET = 2;
constexpr u8 MINIOS_NET_IPSEC_AH_LENGTH_WORD = 4;
constexpr u32 MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET = 24;
constexpr u8 MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX = 0x60;
constexpr u64 MINIOS_NET_IPSEC_XORSHIFT_A = 13;
constexpr u64 MINIOS_NET_IPSEC_XORSHIFT_B = 7;
constexpr u64 MINIOS_NET_IPSEC_XORSHIFT_C = 17;
constexpr u64 MINIOS_NET_IPSEC_XORSHIFT_MULTIPLIER = 0x2545f4914f6cdd1dULL;
constexpr i64 MINIOS_NET_IPSEC_ERR_EINVAL = -22;
constexpr i64 MINIOS_NET_IPSEC_ERR_ENOSPC = -28;
constexpr i64 MINIOS_NET_IPSEC_ERR_ENOENT = -2;
constexpr char MINIOS_NET_IPSEC_ALG_AH[] = "ah";
constexpr char MINIOS_NET_IPSEC_ALG_ESP[] = "esp";
constexpr char MINIOS_NET_IPSEC_ABSENT_CRYPT_KEY[] = "-";
constexpr char MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[] = "0123456789abcdef";

struct IpsecSaEntry {
    bool used = false;
    u8 protocol = 0;
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    u32 spi = 0;
    u8 auth_key[MINIOS_NET_IPSEC_AUTH_KEY_MAX_BYTES]{};
    u8 auth_key_length = 0;
    u8 auth_trunc_length = 0;
    u8 crypt_key[MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES]{};
    u8 crypt_key_length = 0;
    u32 next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
    u32 replay_max_sequence = 0;
    u64 replay_bitmap = 0;
};

struct ConfigToken {
    const char* data = nullptr;
    usize length = 0;
};

sync::IrqSpinLock g_ipsec_lock;
IpsecSaEntry g_ipsec_entries[MINIOS_NET_IPSEC_MAX_SA_ENTRIES]{};
lib::Atomic<u64> g_ipsec_ah_ok{0};
lib::Atomic<u64> g_ipsec_ah_bad{0};
lib::Atomic<u64> g_ipsec_esp_ok{0};
lib::Atomic<u64> g_ipsec_esp_bad{0};
lib::Atomic<u64> g_ipsec_ah_replay{0};
lib::Atomic<u64> g_ipsec_esp_replay{0};

u32 read_be32(const u8* data) {
    return (static_cast<u32>(data[0]) << 24) | (static_cast<u32>(data[1]) << 16) | (static_cast<u32>(data[2]) << 8) |
           static_cast<u32>(data[3]);
}

void write_be32(u8* data, u32 value) {
    data[0] = static_cast<u8>(value >> 24);
    data[1] = static_cast<u8>(value >> 16);
    data[2] = static_cast<u8>(value >> 8);
    data[3] = static_cast<u8>(value);
}

bool token_equals(const ConfigToken& token, const char* text) {
    const auto length = strlen(text);
    if (token.length != length) {
        return false;
    }
    return memcmp(token.data, text, length) == 0;
}

bool is_token_space(char value) {
    return value == ' ' || value == '\t' || value == '\r' || value == '\n';
}

usize tokenize_line(const char* line, usize length, ConfigToken* tokens, usize capacity) {
    usize count = 0;
    usize index = 0;
    while (index < length && count < capacity) {
        while (index < length && is_token_space(line[index])) {
            ++index;
        }
        if (index >= length) {
            break;
        }
        const auto start = index;
        while (index < length && !is_token_space(line[index])) {
            ++index;
        }
        tokens[count].data = line + start;
        tokens[count].length = index - start;
        ++count;
    }
    return count;
}

u8 hex_digit(char value) {
    if (value >= '0' && value <= '9') {
        return static_cast<u8>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<u8>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<u8>(value - 'A' + 10);
    }
    return static_cast<u8>(0xff);
}

bool parse_hex(const ConfigToken& token, u8* output, usize output_capacity, usize& output_length) {
    if (!token.length || (token.length % 2) != 0) {
        return false;
    }
    const auto length = token.length / 2;
    if (length > output_capacity) {
        return false;
    }
    for (usize i = 0; i < length; ++i) {
        const auto high = hex_digit(token.data[i * 2]);
        const auto low = hex_digit(token.data[i * 2 + 1]);
        if (high == 0xff || low == 0xff) {
            return false;
        }
        output[i] = static_cast<u8>((high << MINIOS_NET_IPSEC_NIBBLE_BITS) | low);
    }
    output_length = length;
    return true;
}

bool parse_hex_number(const ConfigToken& token, u32& value) {
    if (!token.length || token.length > MINIOS_NET_IPSEC_HEX_SPI_DIGITS) {
        return false;
    }
    u32 result = 0;
    for (usize i = 0; i < token.length; ++i) {
        const auto digit = hex_digit(token.data[i]);
        if (digit == 0xff) {
            return false;
        }
        result = (result << MINIOS_NET_IPSEC_NIBBLE_BITS) | digit;
    }
    value = result;
    return true;
}

bool parse_decimal(const ConfigToken& token, usize& value) {
    if (!token.length) {
        return false;
    }
    usize result = 0;
    for (usize i = 0; i < token.length; ++i) {
        if (token.data[i] < '0' || token.data[i] > '9') {
            return false;
        }
        result = result * MINIOS_NET_IPSEC_DECIMAL_RADIX + static_cast<usize>(token.data[i] - '0');
        if (result > MINIOS_NET_IPSEC_AUTH_BITS_MAX) {
            return false;
        }
    }
    value = result;
    return true;
}

bool parse_protocol(const ConfigToken& token, u8& protocol) {
    if (token_equals(token, MINIOS_NET_IPSEC_ALG_AH)) {
        protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
        return true;
    }
    if (token_equals(token, MINIOS_NET_IPSEC_ALG_ESP)) {
        protocol = MINIOS_NET_IPSEC_PROTOCOL_ESP;
        return true;
    }
    return false;
}

bool parse_address(const ConfigToken& token, u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]) {
    u8 parsed[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    usize length = 0;
    if (!parse_hex(token, parsed, sizeof(parsed), length)) {
        return false;
    }
    if (length != MINIOS_NET_IPSEC_ADDRESS_BYTES) {
        return false;
    }
    memcpy(destination, parsed, sizeof(parsed));
    return true;
}

bool parse_auth_truncation(const ConfigToken* token, usize& trunc_bytes) {
    usize bits = MINIOS_NET_IPSEC_AUTH_BITS_DEFAULT;
    if (token) {
        if (!parse_decimal(*token, bits)) {
            return false;
        }
    }
    if (bits < MINIOS_NET_IPSEC_AUTH_BITS_MIN || bits > MINIOS_NET_IPSEC_AUTH_BITS_MAX) {
        return false;
    }
    if ((bits % MINIOS_NET_IPSEC_AUTH_BITS_STEP) != 0) {
        return false;
    }
    trunc_bytes = bits / 8;
    if (trunc_bytes < MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES || trunc_bytes > MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES) {
        return false;
    }
    return true;
}

usize find_matching_locked(u8 protocol, const u8* destination, u32 spi, usize polarity) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        const auto& entry = g_ipsec_entries[i];
        if (!entry.used) {
            continue;
        }
        if (entry.protocol != protocol) {
            continue;
        }
        if (entry.spi != spi) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        if (polarity == 0) {
            return i;
        }
        return i;
    }
    return MINIOS_NET_IPSEC_MAX_SA_ENTRIES;
}

bool lookup_locked(u8 protocol, const u8* destination, u32 spi, IpsecSaEntry& out) {
    const auto index = find_matching_locked(protocol, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return false;
    }
    out = g_ipsec_entries[index];
    return true;
}

bool lookup_index_locked(u8 protocol, const u8* destination, u32 spi, usize& index) {
    index = find_matching_locked(protocol, destination, spi, 0);
    return index != MINIOS_NET_IPSEC_MAX_SA_ENTRIES;
}

bool accept_replay_locked(u8 protocol, const u8* destination, u32 spi, u32 sequence) {
    usize index = 0;
    if (!lookup_index_locked(protocol, destination, spi, index)) {
        return false;
    }
    auto& entry = g_ipsec_entries[index];
    if (sequence == MINIOS_NET_IPSEC_REPLAY_ZERO_SEQUENCE) {
        return false;
    }
    if (entry.replay_max_sequence == 0) {
        entry.replay_max_sequence = sequence;
        entry.replay_bitmap = MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT;
        return true;
    }
    if (sequence > entry.replay_max_sequence) {
        const auto shift = sequence - entry.replay_max_sequence;
        if (shift >= MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS) {
            entry.replay_bitmap = MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT;
        } else {
            entry.replay_bitmap = (entry.replay_bitmap << shift) | MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT;
        }
        entry.replay_max_sequence = sequence;
        return true;
    }
    const auto age = entry.replay_max_sequence - sequence;
    if (age >= MINIOS_NET_IPSEC_REPLAY_WINDOW_BITS) {
        return false;
    }
    const auto mask = MINIOS_NET_IPSEC_REPLAY_LOWEST_BIT << age;
    if ((entry.replay_bitmap & mask) != 0) {
        return false;
    }
    entry.replay_bitmap |= mask;
    return true;
}

bool lookup_outbound_locked(const u8* destination, IpsecSaEntry& out, u32& sequence) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        auto& entry = g_ipsec_entries[i];
        if (!entry.used) {
            continue;
        }
        if (memcmp(entry.destination, destination, MINIOS_NET_IPSEC_ADDRESS_BYTES) != 0) {
            continue;
        }
        sequence = entry.next_sequence;
        ++entry.next_sequence;
        if (entry.next_sequence == 0) {
            entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
        }
        out = entry;
        return true;
    }
    return false;
}

i64 apply_add_command(const ConfigToken* tokens, usize count) {
    if (count != 6 && count != 7) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    IpsecSaEntry entry{};
    if (!parse_protocol(tokens[1], entry.protocol)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_address(tokens[2], entry.destination)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (!parse_hex_number(tokens[3], entry.spi)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    usize auth_length = 0;
    if (!parse_hex(tokens[4], entry.auth_key, sizeof(entry.auth_key), auth_length)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    if (auth_length < MINIOS_NET_IPSEC_AUTH_TRUNC_MIN_BYTES) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    entry.auth_key_length = static_cast<u8>(auth_length);
    if (entry.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        if (!token_equals(tokens[5], MINIOS_NET_IPSEC_ABSENT_CRYPT_KEY)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
    } else {
        usize crypt_length = 0;
        if (!parse_hex(tokens[5], entry.crypt_key, sizeof(entry.crypt_key), crypt_length)) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        if (crypt_length != MINIOS_NET_IPSEC_CRYPT_KEY_MAX_BYTES) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        entry.crypt_key_length = static_cast<u8>(crypt_length);
    }
    usize trunc_length = 0;
    if (!parse_auth_truncation(count == 7 ? &tokens[6] : nullptr, trunc_length)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    entry.auth_trunc_length = static_cast<u8>(trunc_length);
    entry.used = true;
    entry.next_sequence = MINIOS_NET_IPSEC_SEQUENCE_INITIAL;
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto existing = find_matching_locked(entry.protocol, entry.destination, entry.spi, 0);
    if (existing != MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        g_ipsec_entries[existing] = entry;
        return 0;
    }
    for (usize i = 0; i < MINIOS_NET_IPSEC_MAX_SA_ENTRIES; ++i) {
        if (!g_ipsec_entries[i].used) {
            g_ipsec_entries[i] = entry;
            return 0;
        }
    }
    return MINIOS_NET_IPSEC_ERR_ENOSPC;
}

i64 apply_del_command(const ConfigToken* tokens, usize count) {
    if (count != 4) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    u8 protocol = 0;
    if (!parse_protocol(tokens[1], protocol)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    u8 destination[MINIOS_NET_IPSEC_ADDRESS_BYTES]{};
    if (!parse_address(tokens[2], destination)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    u32 spi = 0;
    if (!parse_hex_number(tokens[3], spi)) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    sync::IrqLockGuard guard(g_ipsec_lock);
    const auto index = find_matching_locked(protocol, destination, spi, 0);
    if (index == MINIOS_NET_IPSEC_MAX_SA_ENTRIES) {
        return MINIOS_NET_IPSEC_ERR_ENOENT;
    }
    g_ipsec_entries[index] = {};
    return 0;
}

i64 apply_line(const char* line, usize length) {
    ConfigToken tokens[MINIOS_NET_IPSEC_MAX_TOKENS]{};
    const auto count = tokenize_line(line, length, tokens, MINIOS_NET_IPSEC_MAX_TOKENS);
    if (!count || count >= MINIOS_NET_IPSEC_MAX_TOKENS) {
        return 0;
    }
    if (token_equals(tokens[0], "flush")) {
        if (count != 1) {
            return MINIOS_NET_IPSEC_ERR_EINVAL;
        }
        sync::IrqLockGuard guard(g_ipsec_lock);
        for (auto& entry : g_ipsec_entries) {
            entry = {};
        }
        return 0;
    }
    if (token_equals(tokens[0], "add")) {
        return apply_add_command(tokens, count);
    }
    if (token_equals(tokens[0], "del")) {
        return apply_del_command(tokens, count);
    }
    return MINIOS_NET_IPSEC_ERR_EINVAL;
}

bool verify_icv(const u8* digest, const u8* received, usize length) {
    u8 difference = 0;
    for (usize i = 0; i < length; ++i) {
        difference = static_cast<u8>(difference | (digest[i] ^ received[i]));
    }
    return difference == 0;
}

void record_result(bool ah, bool ok) {
    if (ah) {
        if (ok) {
            (void)g_ipsec_ah_ok.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        } else {
            (void)g_ipsec_ah_bad.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        }
        return;
    }
    if (ok) {
        (void)g_ipsec_esp_ok.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    } else {
        (void)g_ipsec_esp_bad.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void record_replay(bool ah) {
    if (ah) {
        (void)g_ipsec_ah_replay.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
        return;
    }
    (void)g_ipsec_esp_replay.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

bool replay_accept(u8 protocol, const u8* destination, u32 spi, u32 sequence) {
    sync::IrqLockGuard guard(g_ipsec_lock);
    return accept_replay_locked(protocol, destination, spi, sequence);
}

void generate_iv(u8 iv[MINIOS_NET_IPSEC_ESP_IV_BYTES], u32 spi, u32 sequence) {
    u64 seed =
        arch::timer::ticks() ^ static_cast<u64>(spi) ^ (static_cast<u64>(sequence) << 32) ^ reinterpret_cast<u64>(iv);
    if (!seed) {
        seed = 1;
    }
    for (usize i = 0; i < MINIOS_NET_IPSEC_ESP_IV_BYTES; ++i) {
        seed ^= seed >> MINIOS_NET_IPSEC_XORSHIFT_A;
        seed ^= seed << MINIOS_NET_IPSEC_XORSHIFT_B;
        seed ^= seed >> MINIOS_NET_IPSEC_XORSHIFT_C;
        seed *= MINIOS_NET_IPSEC_XORSHIFT_MULTIPLIER;
        iv[i] = static_cast<u8>(seed & MINIOS_NET_IPSEC_BYTE_MASK);
    }
}

void format_hex_address(const u8 address[MINIOS_NET_IPSEC_ADDRESS_BYTES], char* out) {
    for (usize i = 0; i < MINIOS_NET_IPSEC_ADDRESS_BYTES; ++i) {
        out[i * 2] = MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[address[i] >> MINIOS_NET_IPSEC_NIBBLE_BITS];
        out[i * 2 + 1] = MINIOS_NET_IPSEC_HEX_DIGITS_LOWER[address[i] & 0x0f];
    }
    out[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS] = '\0';
}

}  // namespace

i64 ipsec_apply_config_text(const char* text, usize length) {
    if (!text) {
        return MINIOS_NET_IPSEC_ERR_EINVAL;
    }
    usize start = 0;
    while (start < length) {
        usize end = start;
        while (end < length && text[end] != '\n') {
            ++end;
        }
        const auto result = apply_line(text + start, end - start);
        if (result < 0) {
            return result;
        }
        start = end < length ? end + 1 : end;
    }
    return 0;
}

void ipsec_reset_all() {
    sync::IrqLockGuard guard(g_ipsec_lock);
    for (auto& entry : g_ipsec_entries) {
        entry = {};
    }
}

usize ipsec_sa_count() {
    sync::IrqLockGuard guard(g_ipsec_lock);
    usize count = 0;
    for (const auto& entry : g_ipsec_entries) {
        if (entry.used) {
            ++count;
        }
    }
    return count;
}

usize ipsec_format_status(char* out, usize capacity) {
    if (!out || !capacity) {
        return 0;
    }
    usize used = 0;
    sync::IrqLockGuard guard(g_ipsec_lock);
    for (const auto& entry : g_ipsec_entries) {
        if (!entry.used) {
            continue;
        }
        char address[MINIOS_NET_IPSEC_HEX_ADDRESS_DIGITS + 1]{};
        format_hex_address(entry.destination, address);
        const auto* const protocol_name =
            entry.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH ? MINIOS_NET_IPSEC_ALG_AH : MINIOS_NET_IPSEC_ALG_ESP;
        const auto written =
            lib::ksnprintf(out + used, capacity - used, "sa %s %s %08x auth_bits %u crypt_bits %u\n", protocol_name,
                           address, entry.spi, static_cast<u32>(entry.auth_trunc_length) * 8U,
                           static_cast<u32>(entry.crypt_key_length) * 8U);
        if (written <= 0 || static_cast<usize>(written) >= capacity - used) {
            return used;
        }
        used += static_cast<usize>(written);
    }
    const auto written =
        lib::ksnprintf(out + used, capacity - used,
                       "stats ah_ok %lu ah_bad %lu esp_ok %lu esp_bad %lu ah_replay %lu esp_replay %lu\n",
                       g_ipsec_ah_ok.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
                       g_ipsec_ah_bad.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
                       g_ipsec_esp_ok.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
                       g_ipsec_esp_bad.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
                       g_ipsec_ah_replay.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER),
                       g_ipsec_esp_replay.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER));
    if (written > 0 && static_cast<usize>(written) < capacity - used) {
        used += static_cast<usize>(written);
    }
    return used;
}

bool ipsec_outbound_prepare(const u8 dst[16], u8 upper_protocol, SkBuff* skb, u8& wire_protocol) {
    wire_protocol = upper_protocol;
    if (!skb || !dst) {
        return false;
    }
    IpsecSaEntry sa{};
    u32 sequence = 0;
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        found = lookup_outbound_locked(dst, sa, sequence);
    }
    if (!found) {
        return true;
    }
    if (sa.protocol == MINIOS_NET_IPSEC_PROTOCOL_AH) {
        const auto header_bytes = MINIOS_NET_IPSEC_AH_FIXED_BYTES + static_cast<usize>(sa.auth_trunc_length);
        if (skb->headroom() < header_bytes + MINIOS_NET_IPSEC_IPV6_HEADER_BYTES) {
            return false;
        }
        auto* const ah = skb->push(header_bytes);
        if (!ah) {
            return false;
        }
        memset(ah, 0, header_bytes);
        ah[0] = upper_protocol;
        ah[1] = static_cast<u8>(header_bytes / MINIOS_NET_IPSEC_AH_LENGTH_WORD - MINIOS_NET_IPSEC_AH_LENGTH_OFFSET);
        write_be32(ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET, sa.spi);
        write_be32(ah + MINIOS_NET_IPSEC_AH_SEQUENCE_OFFSET, sequence);
        wire_protocol = MINIOS_NET_IPSEC_PROTOCOL_AH;
        return true;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto payload_length = skb->len();
    const auto unpadded = payload_length + MINIOS_NET_IPSEC_ESP_TRAILER_BYTES;
    const auto padding = (MINIOS_NET_IPSEC_ESP_BLOCK_BYTES - (unpadded % MINIOS_NET_IPSEC_ESP_BLOCK_BYTES)) %
                         MINIOS_NET_IPSEC_ESP_BLOCK_BYTES;
    const auto cipher_length = unpadded + padding;
    if (skb->headroom() <
        MINIOS_NET_IPSEC_ESP_HEADER_BYTES + MINIOS_NET_IPSEC_ESP_IV_BYTES + MINIOS_NET_IPSEC_IPV6_HEADER_BYTES) {
        return false;
    }
    if (skb->tailroom() < padding + MINIOS_NET_IPSEC_ESP_TRAILER_BYTES + icv_length) {
        return false;
    }
    auto* const padding_bytes = skb->put(padding);
    if (padding && !padding_bytes) {
        return false;
    }
    if (padding) {
        memset(padding_bytes, 0, padding);
    }
    auto* const trailer = skb->put(MINIOS_NET_IPSEC_ESP_TRAILER_BYTES);
    if (!trailer) {
        return false;
    }
    trailer[0] = static_cast<u8>(padding);
    trailer[1] = upper_protocol;
    const auto prefix_length = MINIOS_NET_IPSEC_ESP_HEADER_BYTES + MINIOS_NET_IPSEC_ESP_IV_BYTES;
    auto* const header = skb->push(prefix_length);
    if (!header) {
        return false;
    }
    write_be32(header + MINIOS_NET_IPSEC_ESP_SPI_OFFSET, sa.spi);
    write_be32(header + MINIOS_NET_IPSEC_ESP_SEQUENCE_OFFSET, sequence);
    auto* const iv = header + MINIOS_NET_IPSEC_ESP_HEADER_BYTES;
    generate_iv(iv, sa.spi, sequence);
    if (!lib::aes128_cbc_encrypt(sa.crypt_key, iv, header + prefix_length, cipher_length)) {
        return false;
    }
    u8 digest[lib::MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]{};
    lib::hmac_sha256(sa.auth_key, sa.auth_key_length, header, prefix_length + cipher_length, digest);
    auto* const icv = skb->put(icv_length);
    if (!icv) {
        return false;
    }
    memcpy(icv, digest, icv_length);
    wire_protocol = MINIOS_NET_IPSEC_PROTOCOL_ESP;
    return true;
}

bool ipsec_outbound_finish_ah(const void* ipv6_header, SkBuff* skb) {
    if (!ipv6_header || !skb) {
        return false;
    }
    const auto* const header = static_cast<const u8*>(ipv6_header);
    if (skb->len() < MINIOS_NET_IPSEC_IPV6_HEADER_BYTES + MINIOS_NET_IPSEC_AH_FIXED_BYTES) {
        return false;
    }
    const auto* const ah = header + MINIOS_NET_IPSEC_IPV6_HEADER_BYTES;
    if (header[6] != MINIOS_NET_IPSEC_PROTOCOL_AH) {
        return false;
    }
    const auto spi = read_be32(ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET);
    IpsecSaEntry sa{};
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        found = lookup_locked(MINIOS_NET_IPSEC_PROTOCOL_AH, header + MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET, spi, sa);
    }
    if (!found) {
        return false;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto ah_length = MINIOS_NET_IPSEC_AH_FIXED_BYTES + icv_length;
    if (skb->len() < MINIOS_NET_IPSEC_IPV6_HEADER_BYTES + ah_length) {
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV6_HEADER_BYTES]{};
    memcpy(header_copy, header, sizeof(header_copy));
    header_copy[0] = MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX;
    header_copy[1] = 0;
    header_copy[2] = 0;
    header_copy[3] = 0;
    header_copy[7] = 0;
    const auto* const mutable_ah = skb->data + MINIOS_NET_IPSEC_IPV6_HEADER_BYTES;
    auto* const icv = skb->data + MINIOS_NET_IPSEC_IPV6_HEADER_BYTES + MINIOS_NET_IPSEC_AH_ICV_OFFSET;
    memset(icv, 0, icv_length);
    lib::HmacSha256Context hmac{};
    lib::hmac_sha256_init(hmac, sa.auth_key, sa.auth_key_length);
    lib::hmac_sha256_update(hmac, header_copy, sizeof(header_copy));
    lib::hmac_sha256_update(hmac, mutable_ah, skb->len() - MINIOS_NET_IPSEC_IPV6_HEADER_BYTES);
    u8 digest[lib::MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]{};
    lib::hmac_sha256_final(hmac, digest);
    memcpy(icv, digest, icv_length);
    return true;
}

bool ipsec_inbound_ah(SkBuff*& skb, u8& next_header, const u8* ipv6_header) {
    if (!skb || !ipv6_header) {
        record_result(true, false);
        return false;
    }
    if (skb->len() < MINIOS_NET_IPSEC_AH_FIXED_BYTES) {
        record_result(true, false);
        return false;
    }
    const auto* const ah = skb->data;
    const auto following = ah[0];
    const auto length_words = static_cast<usize>(ah[1]);
    const auto ah_length = (length_words + MINIOS_NET_IPSEC_AH_LENGTH_OFFSET) * MINIOS_NET_IPSEC_AH_LENGTH_WORD;
    if (!length_words || ah_length > skb->len()) {
        record_result(true, false);
        return false;
    }
    const auto spi = read_be32(ah + MINIOS_NET_IPSEC_AH_SPI_OFFSET);
    const auto sequence = read_be32(ah + MINIOS_NET_IPSEC_AH_SEQUENCE_OFFSET);
    IpsecSaEntry sa{};
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        found = lookup_locked(MINIOS_NET_IPSEC_PROTOCOL_AH, ipv6_header + MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET, spi, sa);
    }
    if (!found) {
        record_result(true, false);
        return false;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    if (ah_length != MINIOS_NET_IPSEC_AH_FIXED_BYTES + icv_length) {
        record_result(true, false);
        return false;
    }
    u8 header_copy[MINIOS_NET_IPSEC_IPV6_HEADER_BYTES]{};
    memcpy(header_copy, ipv6_header, sizeof(header_copy));
    header_copy[0] = MINIOS_NET_IPSEC_IPV6_VERSION_PREFIX;
    header_copy[1] = 0;
    header_copy[2] = 0;
    header_copy[3] = 0;
    header_copy[7] = 0;
    lib::HmacSha256Context hmac{};
    lib::hmac_sha256_init(hmac, sa.auth_key, sa.auth_key_length);
    lib::hmac_sha256_update(hmac, header_copy, sizeof(header_copy));
    lib::hmac_sha256_update(hmac, ah, MINIOS_NET_IPSEC_AH_FIXED_BYTES);
    const u8 zeros[MINIOS_NET_IPSEC_AUTH_TRUNC_MAX_BYTES]{};
    lib::hmac_sha256_update(hmac, zeros, icv_length);
    lib::hmac_sha256_update(hmac, ah + ah_length, skb->len() - ah_length);
    u8 digest[lib::MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]{};
    lib::hmac_sha256_final(hmac, digest);
    if (!verify_icv(digest, ah + MINIOS_NET_IPSEC_AH_ICV_OFFSET, icv_length)) {
        record_result(true, false);
        return false;
    }
    if (!replay_accept(sa.protocol, ipv6_header + MINIOS_NET_IPSEC_ADDRESS_DST_OFFSET, sa.spi, sequence)) {
        record_replay(true);
        return false;
    }
    skb->pull(ah_length);
    next_header = following;
    record_result(true, true);
    return true;
}

bool ipsec_inbound_esp(SkBuff*& skb, u8& next_header) {
    if (!skb) {
        record_result(false, false);
        return false;
    }
    const auto* const esp = skb->data;
    if (skb->len() <
        MINIOS_NET_IPSEC_ESP_HEADER_BYTES + MINIOS_NET_IPSEC_ESP_IV_BYTES + MINIOS_NET_IPSEC_ESP_BLOCK_BYTES) {
        record_result(false, false);
        return false;
    }
    const auto spi = read_be32(esp + MINIOS_NET_IPSEC_ESP_SPI_OFFSET);
    const auto sequence = read_be32(esp + MINIOS_NET_IPSEC_ESP_SEQUENCE_OFFSET);
    IpsecSaEntry sa{};
    bool found = false;
    {
        sync::IrqLockGuard guard(g_ipsec_lock);
        found = lookup_locked(MINIOS_NET_IPSEC_PROTOCOL_ESP, skb->dst_ip6, spi, sa);
    }
    if (!found) {
        record_result(false, false);
        return false;
    }
    const auto icv_length = static_cast<usize>(sa.auth_trunc_length);
    const auto prefix_length = MINIOS_NET_IPSEC_ESP_HEADER_BYTES + MINIOS_NET_IPSEC_ESP_IV_BYTES;
    if (skb->len() < prefix_length + icv_length) {
        record_result(false, false);
        return false;
    }
    const auto authenticated_length = skb->len() - icv_length;
    const auto cipher_length = authenticated_length - prefix_length;
    if (cipher_length < MINIOS_NET_IPSEC_ESP_BLOCK_BYTES || (cipher_length % MINIOS_NET_IPSEC_ESP_BLOCK_BYTES) != 0) {
        record_result(false, false);
        return false;
    }
    u8 digest[lib::MINIOS_LIB_CRYPTO_HMAC_SHA256_BYTES]{};
    lib::hmac_sha256(sa.auth_key, sa.auth_key_length, esp, authenticated_length, digest);
    if (!verify_icv(digest, esp + authenticated_length, icv_length)) {
        record_result(false, false);
        return false;
    }
    auto* const ciphertext = skb->data + prefix_length;
    const auto* const iv = esp + MINIOS_NET_IPSEC_ESP_HEADER_BYTES;
    if (!lib::aes128_cbc_decrypt(sa.crypt_key, iv, ciphertext, cipher_length)) {
        record_result(false, false);
        return false;
    }
    const auto padding = static_cast<usize>(ciphertext[cipher_length - 2]);
    const auto inner_protocol = ciphertext[cipher_length - 1];
    if (padding > cipher_length - MINIOS_NET_IPSEC_ESP_TRAILER_BYTES) {
        record_result(false, false);
        return false;
    }
    const auto payload_length = cipher_length - padding - MINIOS_NET_IPSEC_ESP_TRAILER_BYTES;
    if (!replay_accept(sa.protocol, skb->dst_ip6, sa.spi, sequence)) {
        record_replay(false);
        return false;
    }
    memmove(skb->data, ciphertext, payload_length);
    skb->tail = skb->data + payload_length;
    next_header = inner_protocol;
    record_result(false, true);
    return true;
}

}  // namespace net
