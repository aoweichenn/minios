#include <fs/vfs.hpp>
#include <lib/panic.hpp>
#include <lib/string.hpp>

namespace fs {
FdTable::~FdTable() {
    this->close_all();
    delete[] this->files_;
}

void FdTable::retain() {
    this->refs_.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
}

void FdTable::release() {
    const auto previous = this->refs_.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        delete this;
    }
}

bool FdTable::shared() const {
    return this->refs_.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1;
}

void fd_table_get(FdTable* table) {
    if (table) {
        table->retain();
    }
}

void fd_table_put(FdTable* table) {
    if (table) {
        table->release();
    }
}

usize FdTable::limit() {
    sync::IrqLockGuard guard(this->lock_);
    return this->limit_;
}

usize FdTable::capacity() const {
    sync::IrqLockGuard guard(this->lock_);
    return this->capacity_;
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
    auto* const files = new Slot[capacity];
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
    const auto slot = this->alloc_fd_from(file, 0);
    return slot < 0 ? -1 : slot;
}

i32 FdTable::alloc_fd_from(File* file, i32 min_fd, bool close_exec) {
    if (!file || min_fd < 0) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(this->lock_);
    const auto slot = this->find_slot_locked(static_cast<usize>(min_fd));
    if (slot < 0) {
        return slot;
    }
    this->files_[slot] = {file, close_exec, false};
    return slot;
}

i32 FdTable::install_pair(File& reader, File& writer, bool close_exec, vaddr_t dst, PublishPair publish) {
    constexpr i32 MINIOS_FS_FD_ADDRESS_ERROR = -14;
    sync::IrqLockGuard guard(this->lock_);
    const auto first = this->find_slot_locked(0);
    if (first < 0) {
        return first;
    }
    const auto second = this->find_slot_locked(static_cast<usize>(first) + 1);
    if (second < 0) {
        return second;
    }
    const i32 pair[]{first, second};
    const auto copied = publish(dst, pair, sizeof(pair));
    if (!copied) {
        return MINIOS_FS_FD_ADDRESS_ERROR;
    }
    this->files_[first] = {&reader, close_exec, false};
    this->files_[second] = {&writer, close_exec, false};
    return 0;
}

i32 FdTable::get_close_exec(i32 fd) {
    sync::IrqLockGuard guard(this->lock_);
    if (static_cast<usize>(fd) >= this->capacity_ || !this->files_[fd].file) {
        return -1;
    }
    return this->files_[fd].close_exec ? 1 : 0;
}

i32 FdTable::set_close_exec(i32 fd, bool value) {
    sync::IrqLockGuard guard(this->lock_);
    if (static_cast<usize>(fd) >= this->capacity_ || !this->files_[fd].file) {
        return -1;
    }
    this->files_[fd].close_exec = value;
    return 0;
}

void FdTable::close_on_exec() {
    for (usize i = 0; i < this->capacity_; ++i) {
        if (this->files_[i].close_exec) {
            this->close(static_cast<i32>(i));
        }
    }
}

void FdTable::close_on_exec(void (*before_close)(void*, File*), void* context) {
    for (usize i = 0; i < this->capacity_; ++i) {
        if (!this->files_[i].close_exec) {
            continue;
        }
        if (before_close) {
            auto* const file = this->acquire(static_cast<i32>(i));
            if (file) {
                before_close(context, file);
                file_put(file);
            }
        }
        this->close(static_cast<i32>(i));
    }
}

i32 FdTable::find_slot_locked(usize minimum) {
    const auto start = minimum > this->next_fd_ ? minimum : this->next_fd_;
    for (auto i = start; i < this->limit_; ++i) {
        const auto ready = this->grow_locked(i);
        if (!ready) {
            return static_cast<i32>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        if (!this->files_[i].file && !this->files_[i].reserved) {
            return static_cast<i32>(i);
        }
        if (i == this->next_fd_) {
            ++this->next_fd_;
        }
    }
    return static_cast<i32>(FileError::MINIOS_FS_ERROR_FD_LIMIT_CODE);
}

i32 FdTable::reserve_fd(i32 minimum) {
    if (minimum < 0) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(this->lock_);
    const auto slot = this->find_slot_locked(static_cast<usize>(minimum));
    if (slot >= 0) {
        this->files_[slot].reserved = true;
    }
    return slot;
}

void FdTable::finish_fd(i32 slot, File* file, bool close_exec) {
    sync::IrqLockGuard guard(this->lock_);
    const auto index = static_cast<usize>(slot);
    KASSERT(index < this->capacity_ && this->files_[index].reserved, "missing descriptor reservation");
    this->files_[index] = {file, file && close_exec, false};
    if (!file && index < this->next_fd_) {
        this->next_fd_ = index;
    }
}

i32 FdTable::open_fd(const char* path, u32 flags, i32 minimum, OpenPolicy policy, bool close_exec, u32 create_mode) {
    const auto slot = this->reserve_fd(minimum);
    if (slot < 0) {
        return slot;
    }
    FileError error{};
    auto* const file = open_checked(path, flags, error, policy, create_mode);
    this->finish_fd(slot, file, close_exec);
    return file ? slot : static_cast<i32>(error);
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
        const auto ready = copy->grow_locked(this->capacity_ - 1);
        if (!ready) {
            delete copy;
            return nullptr;
        }
    }
    copy->limit_ = this->limit_;
    copy->next_fd_ = this->next_fd_;
    for (usize i = 0; i < this->capacity_; ++i) {
        if (this->files_[i].file) {
            file_get(this->files_[i].file);
            copy->files_[i] = this->files_[i];
        } else if (i < copy->next_fd_) {
            copy->next_fd_ = i;
        }
    }
    return copy;
}

File* FdTable::get(i32 fd) {
    sync::IrqLockGuard guard(this->lock_);
    return static_cast<usize>(fd) < this->capacity_ ? this->files_[fd].file : nullptr;
}

usize FdTable::snapshot_fds(i32* out, usize capacity) {
    return this->visit_fds(0, out ? capacity : 0, [out](usize index, i32 fd) { out[index] = fd; });
}

File* FdTable::acquire(i32 fd, bool* close_exec) {
    sync::IrqLockGuard guard(this->lock_);
    if (static_cast<usize>(fd) >= this->capacity_) {
        return nullptr;
    }
    auto* const file = this->files_[fd].file;
    if (file && close_exec) {
        *close_exec = this->files_[fd].close_exec;
    }
    file_get(file);
    return file;
}

bool FdTable::close(i32 fd) {
    File* file = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        const auto idx = static_cast<usize>(fd);
        if (idx >= this->capacity_ || !this->files_[idx].file) {
            return false;
        }
        file = this->files_[idx].file;
        this->files_[idx] = {};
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
        file = this->files_[old_fd].file;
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

i32 FdTable::install_fixed(File* file, i32 new_fd, bool close_exec, File*& replaced) {
    replaced = nullptr;
    if (!file || new_fd < 0) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_INVALID_CODE);
    }
    sync::IrqLockGuard guard(this->lock_);
    const auto dest = static_cast<usize>(new_fd);
    if (dest >= this->limit_) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_FD_LIMIT_CODE);
    }
    if (!this->grow_locked(dest)) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
    }
    if (this->files_[dest].reserved) {
        return static_cast<i32>(FileError::MINIOS_FS_ERROR_BUSY_CODE);
    }
    file_get(file);
    replaced = this->files_[dest].file;
    this->files_[dest] = {file, close_exec, false};
    if (dest == this->next_fd_) {
        ++this->next_fd_;
    }
    return 0;
}

i32 FdTable::dup2(i32 old_fd, i32 new_fd, bool close_exec) {
    File* replaced = nullptr;
    {
        sync::IrqLockGuard guard(this->lock_);
        if (static_cast<usize>(old_fd) >= this->capacity_ || !this->files_[old_fd].file) {
            return -1;
        }
        if (old_fd == new_fd) {
            return new_fd;
        }
        const auto dest = static_cast<usize>(new_fd);
        if (dest >= this->limit_) {
            return -1;
        }
        const auto grown = this->grow_locked(dest);
        if (!grown) {
            return static_cast<i32>(FileError::MINIOS_FS_ERROR_MEMORY_CODE);
        }
        if (this->files_[new_fd].reserved) {
            return -1;
        }
        file_get(this->files_[old_fd].file);
        replaced = this->files_[new_fd].file;
        this->files_[new_fd] = {this->files_[old_fd].file, close_exec, false};
    }
    if (replaced) {
        file_put(replaced);
    }
    return new_fd;
}

}  // namespace fs
