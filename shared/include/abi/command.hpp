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

[[nodiscard]] bool is_space(char ch);

// 两端 Shell 接受相同的 ASCII 字符与命令选项。参数借用已终止的字符串。
[[nodiscard]] constexpr bool is_printable(int32_t ch) {
    return ch >= ' ' && ch < '\x7f';
}
[[nodiscard]] constexpr bool is_home_path(const char* path) {
    if (!path || !*path) {
        return true;
    }
    return path[0] == '~' && !path[1];
}

[[nodiscard]] constexpr bool is_long_listing(const char* option) {
    if (!option || *option != '-') {
        return false;
    }
    if (option[1] == 'l') {
        if (!option[2]) {
            return true;
        }
        return option[2] == 'a' && !option[3];
    }
    if (option[1] != 'a') {
        return false;
    }
    return option[2] == 'l' && !option[3];
}
static_assert(is_long_listing("-al") && is_long_listing("-la"));
static_assert(is_long_listing("-l") && !is_long_listing("-last"));
static_assert(is_home_path("~") && !is_home_path("~/x"));
}  // namespace command
