#include <abi/limits.hpp>
#include <fs/detail/proc_maps.hpp>
#include <fs/vfs.hpp>
#include <lib/kprintf.hpp>
#include <lib/string.hpp>
#include <mm/vma.hpp>
#include <sync/spinlock.hpp>

namespace fs::detail {
namespace {
constexpr usize MINIOS_FS_MAPS_INITIAL_BYTES = 4096;
constexpr usize MINIOS_FS_MAPS_LIMIT_BYTES = 1ULL << 20;
constexpr usize MINIOS_FS_MAPS_RETRY_LIMIT = 3;
constexpr usize MINIOS_FS_MAPS_HEADER_BYTES = 128;
constexpr char MINIOS_FS_MAPS_LINE_END = '\n';
constexpr char MINIOS_FS_MAPS_NAME_SEPARATOR[] = " ";
constexpr char MINIOS_FS_MAPS_ESCAPE_NEWLINE[] = "\\012";
constexpr char MINIOS_FS_MAPS_DELETED_SUFFIX[] = " (deleted)";

// Count the missing suffix after an overflow. The next attempt can
// allocate the measured size without retaining a pointer into any VMA.
class Output {
public:
    Output(char* text, usize capacity) : text_(text), capacity_(capacity) {}
    void append(const char* text, usize bytes) {
        if (this->size_ > MINIOS_FS_MAPS_LIMIT_BYTES) {
            return;
        }
        if (this->size_ + bytes <= this->capacity_) {
            memcpy(this->text_ + this->size_, text, bytes);
        }
        this->size_ += bytes;
    }
    void append(const char* text) { this->append(text, strlen(text)); }
    void path(const char* name) {
        this->append(MINIOS_FS_MAPS_NAME_SEPARATOR);
        const auto* part = name;
        for (const auto* p = name; *p; ++p) {
            if (*p == MINIOS_FS_MAPS_LINE_END) {
                this->append(part, static_cast<usize>(p - part));
                this->append(MINIOS_FS_MAPS_ESCAPE_NEWLINE);
                part = p + 1;
            }
        }
        this->append(part);
    }
    [[nodiscard]] usize size() const { return this->size_; }

private:
    char* text_;
    usize capacity_;
    usize size_ = 0;
};

struct ImagePath {
    char text[abi::MINIOS_ABI_FILE_PATH_BYTES]{};
};

void emit_name(Output& output, const mm::VmArea& area, const mm::ImageLayout& layout, const Inode* inode,
               const char* path) {
    constexpr char MINIOS_FS_MAPS_STACK_NAME[] = " [stack]";
    constexpr char MINIOS_FS_MAPS_HEAP_NAME[] = " [heap]";
    constexpr char MINIOS_FS_MAPS_ANON_PREFIX[] = " [anon:";
    constexpr char MINIOS_FS_MAPS_ANON_SUFFIX[] = "]";
    if (inode) {
        if (path && *path) {
            output.path(path);
            if (!inode->nlink) {
                output.append(MINIOS_FS_MAPS_DELETED_SUFFIX);
            }
        }
    } else if (area.flags & mm::MINIOS_MM_VMA_STACK_MASK) {
        output.append(MINIOS_FS_MAPS_STACK_NAME);
    } else if (area.anon_name_set) {
        output.append(MINIOS_FS_MAPS_ANON_PREFIX);
        output.append(area.anon_name);
        output.append(MINIOS_FS_MAPS_ANON_SUFFIX);
    } else if (layout.brk > layout.start_brk) {
        if (area.start < layout.brk && area.end > layout.start_brk) {
            output.append(MINIOS_FS_MAPS_HEAP_NAME);
        }
    }
}

void emit_area(Output& output, const mm::VmArea& area, const mm::MmStruct& space, const ImagePath* image) {
    constexpr char MINIOS_FS_MAPS_HEADER_FORMAT[] = "%08lx-%08lx %c%c%c%c %08lx 00:%02x %lu";
    constexpr char MINIOS_FS_MAPS_READ_FLAG = 'r';
    constexpr char MINIOS_FS_MAPS_WRITE_FLAG = 'w';
    constexpr char MINIOS_FS_MAPS_EXECUTE_FLAG = 'x';
    constexpr char MINIOS_FS_MAPS_SHARED_FLAG = 's';
    constexpr char MINIOS_FS_MAPS_PRIVATE_FLAG = 'p';
    constexpr char MINIOS_FS_MAPS_MISSING_FLAG = '-';
    const auto flags = area.flags;
    const auto read = flags & mm::MINIOS_MM_VMA_READ_MASK ? MINIOS_FS_MAPS_READ_FLAG : MINIOS_FS_MAPS_MISSING_FLAG;
    const auto write = flags & mm::MINIOS_MM_VMA_WRITE_MASK ? MINIOS_FS_MAPS_WRITE_FLAG : MINIOS_FS_MAPS_MISSING_FLAG;
    const auto exec = flags & mm::MINIOS_MM_VMA_EXEC_MASK ? MINIOS_FS_MAPS_EXECUTE_FLAG : MINIOS_FS_MAPS_MISSING_FLAG;
    const auto share = flags & mm::MINIOS_MM_VMA_SHARED_MASK ? MINIOS_FS_MAPS_SHARED_FLAG : MINIOS_FS_MAPS_PRIVATE_FLAG;
    const auto primary = image && (flags & mm::MINIOS_MM_VMA_IMAGE_MASK);
    const auto* const inode = primary ? space.executable->inode : area.vm_inode.get();
    const auto minor = inode && inode->sb ? inode->sb->device_minor : 0U;
    const auto ino = inode ? inode->ino : 0;
    const auto offset = area.vm_pgoff * mm::MINIOS_MM_PAGE_SIZE_BYTES;
    char header[MINIOS_FS_MAPS_HEADER_BYTES]{};
    const auto bytes = lib::ksnprintf(header, sizeof(header), MINIOS_FS_MAPS_HEADER_FORMAT, area.start, area.end, read,
                                      write, exec, share, offset, minor, ino);
    output.append(header, bytes);
    emit_name(output, area, space.layout, inode, primary ? image->text : area.vm_inode.path());
    output.append(&MINIOS_FS_MAPS_LINE_END, 1);
}
}  // namespace

i64 MapSnapshot::refresh(mm::MmStruct& space) {
    using enum FileError;
    this->size_ = 0;
    lib::ScopedOwner<File, file_put> file(nullptr);
    {
        sync::IrqLockGuard guard(space.lock);
        file_get(space.executable.get());
        file.reset(space.executable.get());
    }
    lib::ScopedOwner<ImagePath> image(nullptr);
    if (file) {
        image.reset(new ImagePath{});
        if (!image) {
            return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
        }
        if (!get_dentry_path(file->dentry.get(), image->text, sizeof(image->text), file->mount.id)) {
            image->text[0] = 0;
        }
    }
    auto needed = MINIOS_FS_MAPS_INITIAL_BYTES;
    for (usize attempt = 0; attempt < MINIOS_FS_MAPS_RETRY_LIMIT; ++attempt) {
        if (needed > this->capacity_) {
            this->text_.reset(new char[needed]);
            this->capacity_ = this->text_ ? needed : 0;
            if (!this->text_) {
                return static_cast<i64>(MINIOS_FS_ERROR_MEMORY_CODE);
            }
        }
        Output output(this->text_.get(), this->capacity_);
        {
            sync::IrqLockGuard guard(space.lock);
            if (file.get() != space.executable.get()) {
                return static_cast<i64>(MINIOS_FS_ERROR_AGAIN_CODE);
            }
            for (auto* node = space.vmas.next; node != &space.vmas; node = node->next) {
                emit_area(output, *lib::container_of(node, &mm::VmArea::link), space, image.get());
                if (output.size() > MINIOS_FS_MAPS_LIMIT_BYTES) {
                    return static_cast<i64>(MINIOS_FS_ERROR_OVERFLOW_CODE);
                }
            }
        }
        needed = output.size();
        if (needed <= this->capacity_) {
            this->size_ = needed;
            return 0;
        }
    }
    return static_cast<i64>(MINIOS_FS_ERROR_AGAIN_CODE);
}
}  // namespace fs::detail
