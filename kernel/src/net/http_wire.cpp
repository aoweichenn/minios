#include <net/detail/http_wire.hpp>

namespace net::http {
namespace {
constexpr usize MINIOS_NET_HTTP_DELIMITER_BYTES = 4;
constexpr u32 MINIOS_NET_HTTP_SIZE_DECIMAL = 10;
constexpr u32 MINIOS_NET_HTTP_SIZE_HEX = 16;

constexpr char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

struct Field {
    const char* text;
    usize length;
    [[nodiscard]] bool equals(const char* expected) const {
        for (usize i = 0; i < this->length; ++i) {
            if (!expected[i] || ascii_lower(this->text[i]) != expected[i]) {
                return false;
            }
        }
        return !expected[this->length];
    }
    [[nodiscard]] Field trim() const {
        auto begin = usize{0};
        auto end = this->length;
        while (begin < end) {
            if (this->text[begin] != ' ' && this->text[begin] != '\t') {
                break;
            }
            ++begin;
        }
        while (end > begin) {
            if (this->text[end - 1] != ' ' && this->text[end - 1] != '\t') {
                break;
            }
            --end;
        }
        return {this->text + begin, end - begin};
    }
};

bool parse_size(Field input, u32 radix, u64& out) {
    if (!input.length) {
        return false;
    }
    u64 result = 0;
    for (usize i = 0; i < input.length; ++i) {
        const auto c = ascii_lower(input.text[i]);
        u32 digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<u32>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<u32>(c - 'a') + MINIOS_NET_HTTP_SIZE_DECIMAL;
        } else {
            return false;
        }
        if (digit >= radix) {
            return false;
        }
        if (result > (UINT64_MAX - digit) / radix) {
            return false;
        }
        result = result * radix + digit;
    }
    out = result;
    return true;
}

bool read_field(Field line, BodyPlan& plan) {
    using enum Framing;
    usize colon = 0;
    for (; colon < line.length; ++colon) {
        const auto c = line.text[colon];
        if (c == ':') {
            break;
        }
        if (c <= ' ' || c == '\x7f') {
            return false;
        }
    }
    if (!colon || colon == line.length) {
        return false;
    }
    const Field key{line.text, colon};
    const auto value = Field{line.text + colon + 1, line.length - colon - 1}.trim();
    const auto transfer = key.equals("transfer-encoding");
    if (!transfer && !key.equals("content-length")) {
        return true;
    }
    // 课程客户端拒绝重复或相互冲突的消息长度，避免选择错误的正文边界。
    if (plan.framing != MINIOS_NET_HTTP_BODY_UNTIL_CLOSE) {
        return false;
    }
    if (transfer) {
        if (!value.equals("chunked")) {
            return false;
        }
        plan.framing = MINIOS_NET_HTTP_BODY_CHUNKED;
        return true;
    }
    if (!parse_size(value, MINIOS_NET_HTTP_SIZE_DECIMAL, plan.length)) {
        return false;
    }
    plan.framing = MINIOS_NET_HTTP_BODY_SIZED;
    return true;
}

bool valid_status(Field line) {
    constexpr usize MINIOS_NET_HTTP_VERSION_BYTES = 8;
    constexpr usize MINIOS_NET_HTTP_STATUS_DIGITS = 3;
    constexpr usize MINIOS_NET_HTTP_STATUS_BEGIN = MINIOS_NET_HTTP_VERSION_BYTES + 1;
    constexpr usize MINIOS_NET_HTTP_STATUS_END = MINIOS_NET_HTTP_STATUS_BEGIN + MINIOS_NET_HTTP_STATUS_DIGITS;
    if (line.length < MINIOS_NET_HTTP_STATUS_END) {
        return false;
    }
    const Field version{line.text, MINIOS_NET_HTTP_VERSION_BYTES};
    if (!version.equals("http/1.1") && !version.equals("http/1.0")) {
        return false;
    }
    if (line.text[MINIOS_NET_HTTP_VERSION_BYTES] != ' ') {
        return false;
    }
    // 不实现 1xx 后续响应的拼接，拒绝把它当成最终响应。
    if (line.text[MINIOS_NET_HTTP_STATUS_BEGIN] < '2' || line.text[MINIOS_NET_HTTP_STATUS_BEGIN] > '5') {
        return false;
    }
    for (auto i = MINIOS_NET_HTTP_STATUS_BEGIN + 1; i < MINIOS_NET_HTTP_STATUS_END; ++i) {
        if (line.text[i] < '0' || line.text[i] > '9') {
            return false;
        }
    }
    return line.length == MINIOS_NET_HTTP_STATUS_END || line.text[MINIOS_NET_HTTP_STATUS_END] == ' ';
}

bool end_of_head(const char* bytes, usize length) {
    if (length < MINIOS_NET_HTTP_DELIMITER_BYTES) {
        return false;
    }
    const auto* end = bytes + length - MINIOS_NET_HTTP_DELIMITER_BYTES;
    if (end[0] != '\r' || end[1] != '\n') {
        return false;
    }
    return end[2] == '\r' && end[3] == '\n';
}
}  // namespace

Progress ResponseHead::consume(const char* data, usize size, usize& consumed) {
    using enum Progress;
    consumed = 0;
    for (usize i = 0; i < size; ++i) {
        if (this->used_ == sizeof(this->bytes_)) {
            return MINIOS_NET_HTTP_INPUT_INVALID;
        }
        this->bytes_[this->used_++] = data[i];
        consumed = i + 1;
        if (end_of_head(this->bytes_, this->used_)) {
            return MINIOS_NET_HTTP_INPUT_DONE;
        }
    }
    return this->used_ < sizeof(this->bytes_) ? MINIOS_NET_HTTP_INPUT_MORE : MINIOS_NET_HTTP_INPUT_INVALID;
}

bool ResponseHead::body_plan(BodyPlan& plan) const {
    BodyPlan result{};
    usize start = 0;
    for (usize i = 0; i + 1 < this->used_; ++i) {
        const auto c = this->bytes_[i];
        if (c != '\r') {
            if (c < ' ' && c != '\t') {
                return false;
            }
            continue;
        }
        if (this->bytes_[i + 1] != '\n') {
            return false;
        }
        const Field line{this->bytes_ + start, i - start};
        if (start == 0) {
            if (!valid_status(line)) {
                return false;
            }
        } else if (!line.length) {
            plan = result;
            return true;
        } else if (!read_field(line, result)) {
            return false;
        }
        ++i;
        start = i + 1;
    }
    return false;
}

BodyReader::BodyReader(BodyPlan plan) : remaining_(plan.length) {
    using enum State;
    switch (plan.framing) {
        case Framing::MINIOS_NET_HTTP_BODY_SIZED: {
            this->state_ = plan.length ? MINIOS_NET_HTTP_FIXED_DATA_STATE : MINIOS_NET_HTTP_DONE_STATE;
            break;
        }
        case Framing::MINIOS_NET_HTTP_BODY_CHUNKED: {
            this->state_ = MINIOS_NET_HTTP_SIZE_LINE_STATE;
            break;
        }
        case Framing::MINIOS_NET_HTTP_BODY_UNTIL_CLOSE: {
            break;
        }
    }
}

bool BodyReader::complete_line() {
    using enum State;
    if (this->state_ == MINIOS_NET_HTTP_TRAILER_LINE_STATE) {
        if (!this->line_.size) {
            this->state_ = MINIOS_NET_HTTP_DONE_STATE;
        }
        return true;
    }
    // 分号后为扩展参数。只把参数前的十六进制数字解释为块长。
    usize digits = 0;
    for (; digits < this->line_.size; ++digits) {
        if (this->line_.bytes[digits] == ';') {
            break;
        }
    }
    if (!parse_size({this->line_.bytes, digits}, MINIOS_NET_HTTP_SIZE_HEX, this->remaining_)) {
        return false;
    }
    this->state_ = this->remaining_ ? MINIOS_NET_HTTP_CHUNK_DATA_STATE : MINIOS_NET_HTTP_TRAILER_LINE_STATE;
    return true;
}

bool BodyReader::consume_control(char byte) {
    using enum State;
    if (this->state_ == MINIOS_NET_HTTP_DATA_CR_STATE) {
        this->state_ = MINIOS_NET_HTTP_DATA_LF_STATE;
        return byte == '\r';
    }
    if (this->state_ == MINIOS_NET_HTTP_DATA_LF_STATE) {
        this->state_ = MINIOS_NET_HTTP_SIZE_LINE_STATE;
        return byte == '\n';
    }
    if (this->line_.cr) {
        if (byte != '\n') {
            return false;
        }
        const auto valid = this->complete_line();
        this->line_.size = 0;
        this->line_.cr = false;
        return valid;
    }
    if (byte == '\r') {
        this->line_.cr = true;
        return true;
    }
    if (byte == '\n' || this->line_.size == sizeof(this->line_.bytes)) {
        return false;
    }
    this->line_.bytes[this->line_.size++] = byte;
    return true;
}

Progress BodyReader::decode(char* data, usize length, usize& written) {
    using enum State;
    using enum Progress;
    written = 0;
    if (this->state_ == MINIOS_NET_HTTP_UNTIL_CLOSE_STATE) {
        written = length;
        return MINIOS_NET_HTTP_INPUT_MORE;
    }
    for (usize i = 0; i < length; ++i) {
        if (this->state_ == MINIOS_NET_HTTP_DONE_STATE) {
            break;
        }
        const auto fixed = this->state_ == MINIOS_NET_HTTP_FIXED_DATA_STATE;
        if (fixed || this->state_ == MINIOS_NET_HTTP_CHUNK_DATA_STATE) {
            data[written++] = data[i];
            --this->remaining_;
            if (!this->remaining_) {
                this->state_ = fixed ? MINIOS_NET_HTTP_DONE_STATE : MINIOS_NET_HTTP_DATA_CR_STATE;
            }
        } else if (!this->consume_control(data[i])) {
            return MINIOS_NET_HTTP_INPUT_INVALID;
        }
    }
    return this->state_ == MINIOS_NET_HTTP_DONE_STATE ? MINIOS_NET_HTTP_INPUT_DONE : MINIOS_NET_HTTP_INPUT_MORE;
}

bool BodyReader::finish() const {
    using enum State;
    return this->state_ == MINIOS_NET_HTTP_DONE_STATE || this->state_ == MINIOS_NET_HTTP_UNTIL_CLOSE_STATE;
}
}  // namespace net::http
