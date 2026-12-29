#pragma once
#include <lib/types.hpp>

namespace net::http {
constexpr usize MINIOS_NET_HTTP_HEADER_BYTES = 2048;
constexpr usize MINIOS_NET_HTTP_CHUNK_LINE_BYTES = 128;

enum class Progress : u8 {
    MINIOS_NET_HTTP_INPUT_MORE,
    MINIOS_NET_HTTP_INPUT_DONE,
    MINIOS_NET_HTTP_INPUT_INVALID,
};

enum class Framing : u8 {
    MINIOS_NET_HTTP_BODY_UNTIL_CLOSE,
    MINIOS_NET_HTTP_BODY_SIZED,
    MINIOS_NET_HTTP_BODY_CHUNKED,
};

struct BodyPlan {
    Framing framing = Framing::MINIOS_NET_HTTP_BODY_UNTIL_CLOSE;
    u64 length = 0;
};

// 一次请求独占一个解析器。只借用当前输入，返回消费长度，不消费首个正文字节。
// 头部上限包括空行。只支持 HTTP/1.x 的定长、关闭连接和 chunked 三种边界。
class ResponseHead {
public:
    [[nodiscard]] Progress consume(const char* data, usize size, usize& consumed);
    [[nodiscard]] bool body_plan(BodyPlan& plan) const;
    [[nodiscard]] const char* data() const { return this->bytes_; }
    [[nodiscard]] usize size() const { return this->used_; }

private:
    char bytes_[MINIOS_NET_HTTP_HEADER_BYTES];
    usize used_ = 0;
};

// 借用可写接收区，将正文就地压到前部，写出长度不大于本次输入长度。
// 仅在未完成时继续调用。finish 只在对端正常关闭时调用，超时不能视为 EOF。
// 两个解析器均按实际输入线性处理，不持锁、无动态分配。出错后丢弃该次响应。
class BodyReader {
public:
    explicit BodyReader(BodyPlan plan);
    [[nodiscard]] Progress decode(char* data, usize length, usize& written);
    [[nodiscard]] bool finish() const;

private:
    enum class State : u8 {
        MINIOS_NET_HTTP_UNTIL_CLOSE_STATE,
        MINIOS_NET_HTTP_FIXED_DATA_STATE,
        MINIOS_NET_HTTP_SIZE_LINE_STATE,
        MINIOS_NET_HTTP_CHUNK_DATA_STATE,
        MINIOS_NET_HTTP_DATA_CR_STATE,
        MINIOS_NET_HTTP_DATA_LF_STATE,
        MINIOS_NET_HTTP_TRAILER_LINE_STATE,
        MINIOS_NET_HTTP_DONE_STATE
    };

    struct Line {
        char bytes[MINIOS_NET_HTTP_CHUNK_LINE_BYTES];
        usize size = 0;
        bool cr = false;
    };

    bool consume_control(char byte);
    bool complete_line();
    State state_ = State::MINIOS_NET_HTTP_UNTIL_CLOSE_STATE;
    u64 remaining_ = 0;
    Line line_{};
};
}  // namespace net::http
