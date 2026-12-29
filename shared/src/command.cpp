#include <abi/command.hpp>
namespace command {
namespace {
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

}  // namespace command
