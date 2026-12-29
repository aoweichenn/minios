#pragma once
#include <abi/limits.hpp>

namespace command {
enum class ReadStatus : uint8_t {
    MINIOS_ABI_COMMAND_INPUT_END,
    MINIOS_ABI_COMMAND_INPUT_READY,
    MINIOS_ABI_COMMAND_INPUT_INVALID,
};

enum class Redirect : uint8_t {
    MINIOS_ABI_COMMAND_REDIRECT_NONE,
    MINIOS_ABI_COMMAND_REDIRECT_REPLACE,
    MINIOS_ABI_COMMAND_REDIRECT_APPEND,
};

struct ParsedCmd {
    char* argv[abi::MINIOS_ABI_EXEC_ARG_LIMIT];
    int32_t argc = 0;
    const char* redir_path = nullptr;
    Redirect redirect = Redirect::MINIOS_ABI_COMMAND_REDIRECT_NONE;
};

// 借用可写且以零结尾的行，移除引号并就地分词。只访问 argv[0..argc)。
// 一次返回一条命令，指针有效至行被复用。错误后丢弃剩余行。线性时间，无堆和全局状态。
class Reader {
public:
    explicit Reader(char* line) : cursor_(line) {}
    [[nodiscard]] ReadStatus next(ParsedCmd& output);

private:
    char* cursor_;
    bool read_word(char*& word, char& delimiter);
    bool read_redirect(ParsedCmd& output);
};

// 借用完整 C 字符串。IPv4 失败保留原值，正整数非法或溢出时返回调用方默认值。
[[nodiscard]] bool parse_ipv4(const char* text, uint32_t& address);
[[nodiscard]] int32_t parse_uint(const char* text, int32_t fallback);
[[nodiscard]] bool is_space(char ch);
}  // namespace command
