#include <fs/vfs.hpp>
#include <lib/string.hpp>

namespace fs {
FdTable::~FdTable() {
    this->close_all();
    delete[] this->files_;
}

usize FdTable::limit() {
    sync::IrqLockGuard guard(this->lock_);
    return this->limit_;
}

bool FdTable::set_limit(usize limit) {
    if (limit > MINIOS_FS_FD_HARD_LIMIT) {
        return false;
    }
    sync::IrqLockGuard guard(this->lock_);
    this->limit_ = limit;
    return true;
}

bool FdTable::grow_locked(usize fd) {
    if (fd < this->capacity_) {
        return true;
    }
    if (fd >= MINIOS_FS_FD_HARD_LIMIT) {
        return false;
    }
    constexpr usize MINIOS_FS_FD_INITIAL_SLOTS = 32;
    auto capacity = MINIOS_FS_FD_INITIAL_SLOTS;
    while (capacity <= fd) {
        capacity *= 2;
    }
    auto** const files = new File*[capacity];
    if (!files) {
        return false;
    }
    if (this->capacity_) {
        memcpy(files, this->files_, this->capacity_ * sizeof(*files));
    }
    memset(files + this->capacity_, 0, (capacity - this->capacity_) * sizeof(*files));
    delete[] this->files_;
    this->files_ = files;
    this->capacity_ = capacity;
    return true;
}

i32 FdTable::alloc_fd(File* file) {
    return this->alloc_fd_from(file, 0);
}

i32 FdTable::alloc_fd_from(File* file, i32 min_fd) {
    if (!file || min_fd < 0) {
        return -1;
    }
    sync::IrqLockGuard guard(this->lock_);
    const auto slot = this->find_slot_locked(static_cast<usize>(min_fd));
    if (slot < 0) {
        return -1;
    }
    this->files_[slot] = file;
    return slot;
}

i32 FdTable::find_slot_locked(usize minimum) {
    const auto start = minimum > this->next_fd_ ? minimum : this->next_fd_;
    for (auto i = start; i < this->limit_; ++i) {
        const auto ready = this->grow_locked(i);
        if (!ready) {
            return static_cast<i32>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        if (!this->files_[i]) {
            return static_cast<i32>(i);
        }
        if (i == this->next_fd_) {
            ++this->next_fd_;
        }
    }
    return static_cast<i32>(FileError::MINIOS_FS_ERROR_FD_LIMIT_CODE);
}

i32 FdTable::open_fd(const char* path, u32 flags, i32 minimum, OpenPolicy policy) {
    if (minimum < 0) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(this->lock_);
    const auto slot = this->find_slot_locked(static_cast<usize>(minimum));
    if (slot < 0) {
        return slot;
    }
    FileError error{};
    auto* const file = open_checked(path, flags, error, policy);
    if (!file) {
        return static_cast<i32>(error);
    }
    this->files_[slot] = file;
    return slot;
}

// 进程退出时独占此表，关闭回调在表锁外执行。
void FdTable::close_all() {
    for (usize i = 0; i < this->capacity_; ++i) {
        this->close(static_cast<i32>(i));
    }
}

FdTable* FdTable::clone() {
    auto* copy = new FdTable();
    if (!copy) {
        return nullptr;
    }
    sync::IrqLockGuard guard(this->lock_);
    if (this->capacity_) {
        if (!copy->grow_locked(this->capacity_ - 1)) {
            delete copy;
            return nullptr;
        }
    }
    copy->limit_ = this->limit_;
    copy->next_fd_ = this->next_fd_;
    for (usize i = 0; i < this->capacity_; ++i) {
        if (this->files_[i]) {
            file_get(this->files_[i]);
            copy->files_[i] = this->files_[i];
        }
    }
    return copy;
}

File* FdTable::get(i32 fd) {
    sync::IrqLockGuard guard(this->lock_);
    return static_cast<usize>(fd) < this->capacity_ ? this->files_[fd] : nullptr;
}

File* FdTable::acquire(i32 fd) {
    sync::IrqLockGuard guard(this->lock_);
    if (static_cast<usize>(fd) >= this->capacity_) {
        return nullptr;
    }
    auto* const file = this->files_[fd];
    file_get(file);
    return file;
}

bool FdTable::close(i32 fd) {
    File* file = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        const auto idx = static_cast<usize>(fd);
        if (idx >= this->capacity_ || !this->files_[idx]) {
            return false;
        }
        file = this->files_[idx];
        this->files_[idx] = nullptr;
        if (idx < this->next_fd_) {
            this->next_fd_ = idx;
        }
    }
    file_put(file);
    return true;
}

i32 FdTable::dup(i32 old_fd) {
    File* file = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        if (static_cast<usize>(old_fd) >= this->capacity_) {
            return -1;
        }
        file = this->files_[old_fd];
        if (!file) {
            return -1;
        }
        file_get(file);
    }
    const auto result = this->alloc_fd(file);
    if (result < 0) {
        file_put(file);
    }
    return result;
}

i32 FdTable::dup2(i32 old_fd, i32 new_fd) {
    File* replaced = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        if (static_cast<usize>(old_fd) >= this->capacity_ || !this->files_[old_fd]) {
            return -1;
        }
        if (old_fd == new_fd) {
            return new_fd;
        }
        const auto dest = static_cast<usize>(new_fd);
        if (dest >= this->limit_) {
            return -1;
        }
        if (!this->grow_locked(dest)) {
            return -1;
        }
        file_get(this->files_[old_fd]);
        replaced = this->files_[new_fd];
        this->files_[new_fd] = this->files_[old_fd];
    }
    if (replaced) {
        file_put(replaced);
    }
    return new_fd;
}

}  // namespace fs
