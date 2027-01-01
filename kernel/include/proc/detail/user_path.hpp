#pragma once
#include <abi/limits.hpp>
#include <proc/syscall.hpp>

namespace proc::syscall::detail {
// 每个调用独立持有一个路径页。包括提前退出在内的所有分支都会释放它。
class UserPath {
public:
    UserPath() = default;
    UserPath(const UserPath&) = delete;
    UserPath& operator=(const UserPath&) = delete;
    ~UserPath() { delete[] this->data_; }
    bool load(vaddr_t source, bool* truncated = nullptr) {
        if (!this->data_) {
            if (truncated) {
                *truncated = false;
            }
            return false;
        }
        return copy_str_from_user(this->data_, source, abi::MINIOS_ABI_FILE_PATH_BYTES, truncated);
    }
    const char* data() const { return this->data_; }

private:
    char* data_ = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
};

}  // namespace proc::syscall::detail
