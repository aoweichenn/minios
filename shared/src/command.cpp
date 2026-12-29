#include <abi/command.hpp>
namespace command {
namespace {
constexpr uint32_t MINIOS_ABI_DECIMAL_RADIX_VALUE = 10;
constexpr uint32_t MINIOS_ABI_NETWORK_OCTET_LIMIT = 255;
constexpr uint32_t MINIOS_ABI_NETWORK_OCTET_BITS = 8;
constexpr uint32_t MINIOS_ABI_NETWORK_OCTET_COUNT = 4;

// 只推进数字部分。乘法前检查剩余容量，后续分隔符由各协议自行解释。
bool read_decimal(const char*& cursor, uint32_t limit, uint32_t& value) {
    const auto* const start = cursor;
    value = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        const auto digit = static_cast<uint32_t>(*cursor - '0');
        if (value > (limit - digit) / MINIOS_ABI_DECIMAL_RADIX_VALUE) {
            return false;
        }
        value = value * MINIOS_ABI_DECIMAL_RADIX_VALUE + digit;
        ++cursor;
    }
    return cursor != start;
}

bool is_boundary(char ch) {
    if (ch == ';' || ch == '>') {
        return true;
    }
    return ch == '\0' || is_space(ch);
}
}  // namespace

bool is_space(char ch) {
    switch (ch) {
        case ' ': {
            [[fallthrough]];
        }
        case '\t': {
            [[fallthrough]];
        }
        case '\r': {
            [[fallthrough]];
        }
        case '\n': {
            return true;
        }
        default: {
            return false;
        }
    }
}

bool Reader::read_word(char*& word, char& delimiter) {
    word = this->cursor_;
    auto* dst = word;
    while (!is_boundary(*this->cursor_)) {
        const auto ch = *this->cursor_++;
        if (ch != '"' && ch != '\'') {
            *dst++ = ch;
            continue;
        }
        while (*this->cursor_ != ch) {
            if (*this->cursor_ == '\0') {
                return false;
            }
            *dst++ = *this->cursor_++;
        }
        ++this->cursor_;
    }
    // 紧贴参数的 > 或 ; 可能和 dst 重合，必须先保存和消费再写终止符。
    delimiter = *this->cursor_;
    if (delimiter != '\0') {
        ++this->cursor_;
    }
    *dst = '\0';
    return true;
}

bool Reader::read_redirect(ParsedCmd& output) {
    if (output.redirect != Redirect::MINIOS_ABI_COMMAND_REDIRECT_NONE) {
        return false;
    }
    output.redirect = Redirect::MINIOS_ABI_COMMAND_REDIRECT_REPLACE;
    if (*this->cursor_ == '>') {
        output.redirect = Redirect::MINIOS_ABI_COMMAND_REDIRECT_APPEND;
        ++this->cursor_;
    }
    return true;
}

ReadStatus Reader::next(ParsedCmd& output) {
    using enum ReadStatus;
    output.argc = 0;
    output.redir_path = nullptr;
    output.redirect = Redirect::MINIOS_ABI_COMMAND_REDIRECT_NONE;
    bool need_path = false;
    while (*this->cursor_) {
        while (is_space(*this->cursor_)) {
            ++this->cursor_;
        }
        auto delimiter = *this->cursor_;
        if (delimiter == '\0') {
            break;
        }
        if (is_boundary(delimiter)) {
            ++this->cursor_;
        } else {
            char* word = nullptr;
            if (!this->read_word(word, delimiter)) {
                return MINIOS_ABI_COMMAND_INPUT_INVALID;
            }
            if (need_path) {
                if (word[0] == '\0') {
                    return MINIOS_ABI_COMMAND_INPUT_INVALID;
                }
                output.redir_path = word;
                need_path = false;
            } else {
                if (output.argc >= static_cast<int32_t>(abi::MINIOS_ABI_EXEC_ARG_LIMIT)) {
                    return MINIOS_ABI_COMMAND_INPUT_INVALID;
                }
                output.argv[output.argc++] = word;
            }
        }
        if (delimiter == '>') {
            need_path = this->read_redirect(output);
            if (!need_path) {
                return MINIOS_ABI_COMMAND_INPUT_INVALID;
            }
        }
        if (delimiter == ';') {
            if (need_path || output.redir_path) {
                break;
            }
            if (output.argc != 0) {
                break;
            }
        }
    }
    if (need_path) {
        return MINIOS_ABI_COMMAND_INPUT_INVALID;
    }
    if (output.argc != 0) {
        return MINIOS_ABI_COMMAND_INPUT_READY;
    }
    return output.redir_path ? MINIOS_ABI_COMMAND_INPUT_INVALID : MINIOS_ABI_COMMAND_INPUT_END;
}

bool parse_ipv4(const char* text, uint32_t& address) {
    if (!text) {
        return false;
    }
    uint32_t value = 0;
    for (uint32_t i = 0; i < MINIOS_ABI_NETWORK_OCTET_COUNT; ++i) {
        if (i != 0) {
            if (*text != '.') {
                return false;
            }
            ++text;
        }
        uint32_t octet = 0;
        const auto parsed = read_decimal(text, MINIOS_ABI_NETWORK_OCTET_LIMIT, octet);
        if (!parsed) {
            return false;
        }
        value = (value << MINIOS_ABI_NETWORK_OCTET_BITS) | octet;
    }
    if (*text != '\0') {
        return false;
    }
    address = value;
    return true;
}

int32_t parse_uint(const char* text, int32_t fallback) {
    if (!text) {
        return fallback;
    }
    uint32_t value = 0;
    const auto parsed = read_decimal(text, INT32_MAX, value);
    if (!parsed || *text != '\0') {
        return fallback;
    }
    return value > 0 ? static_cast<int32_t>(value) : fallback;
}
}  // namespace command
