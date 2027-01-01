#include <fs/detail/build_id.hpp>
#include <fs/vfs.hpp>
#include <lib/string.hpp>
#include <proc/detail/elf_image.hpp>

namespace fs::detail {
namespace {
constexpr u8 MINIOS_FS_ELF_CLASS32 = 1;
constexpr u32 MINIOS_FS_ELF_NOTE_SEGMENT = 4;
constexpr u32 MINIOS_FS_ELF_NOTE_BUILD_ID = 3;
constexpr u64 MINIOS_FS_ELF_NOTE_ALIGNMENT = 4;
constexpr u32 MINIOS_FS_ELF_PROGRAM_LIMIT = 256;
constexpr u32 MINIOS_FS_ELF_NOTE_LIMIT = 256;
constexpr char MINIOS_FS_ELF_NOTE_OWNER[] = "GNU";
constexpr usize MINIOS_FS_ELF_HEADER32_BYTES = 52;
constexpr usize MINIOS_FS_ELF_IDENT_REMAINDER_BYTES = 10;
constexpr usize MINIOS_FS_ELF_PROGRAM32_BYTES = 32;

// Only the fields needed to locate PT_NOTE differ from the RV64 loader.
struct Header32 {
    u32 e_ident_magic;
    u8 e_ident_class;
    u8 e_ident_data;
    u8 remainder[MINIOS_FS_ELF_IDENT_REMAINDER_BYTES];
    u16 e_type;
    u16 machine;
    u32 version;
    u32 entry;
    u32 e_phoff;
    u32 shoff;
    u32 flags;
    u16 ehsize;
    u16 phentsize;
    u16 e_phnum;
    u16 shentsize;
    u16 shnum;
    u16 shstrndx;
};
struct Program32 {
    u32 p_type;
    u32 p_offset;
    u32 vaddr;
    u32 paddr;
    u32 p_filesz;
    u32 memsz;
    u32 flags;
    u32 align;
};
struct Note {
    u32 name_bytes;
    u32 value_bytes;
    u32 type;
};
static_assert(sizeof(Header32) == MINIOS_FS_ELF_HEADER32_BYTES);
static_assert(sizeof(Program32) == MINIOS_FS_ELF_PROGRAM32_BYTES);

// A private cursor borrows the pinned inode. The regular cache reader
// handles page boundaries and fs-verity without changing any user offset.
class Reader {
public:
    explicit Reader(Inode& inode) : limit_(file_size(inode)) { this->cursor_.inode = &inode; }
    [[nodiscard]] bool contains(u64 offset, u64 size) const {
        return offset <= this->limit_ && size <= this->limit_ - offset;
    }
    [[nodiscard]] bool read(u64 offset, void* out, usize size) {
        if (!this->contains(offset, size)) {
            return false;
        }
        this->cursor_.offset = offset;
        return MINIOS_FS_CACHE_FILE_OPS.read(&this->cursor_, out, size) == static_cast<isize>(size);
    }

private:
    File cursor_{};
    u64 limit_;
};

constexpr u64 padded(u32 bytes) {
    constexpr auto MINIOS_FS_ELF_NOTE_MASK = MINIOS_FS_ELF_NOTE_ALIGNMENT - 1;
    return (static_cast<u64>(bytes) + MINIOS_FS_ELF_NOTE_MASK) & ~MINIOS_FS_ELF_NOTE_MASK;
}

BuildId notes(Reader& reader, u64 position, u64 size, u32& remaining) {
    if (!reader.contains(position, size)) {
        return {};
    }
    const auto end = position + size;
    while (remaining && end - position >= sizeof(Note)) {
        --remaining;
        Note note{};
        if (!reader.read(position, &note, sizeof(note))) {
            break;
        }
        position += sizeof(note);
        const auto payload = padded(note.name_bytes) + padded(note.value_bytes);
        if (payload > end - position) {
            break;
        }
        const auto owner = note.name_bytes == sizeof(MINIOS_FS_ELF_NOTE_OWNER);
        const auto candidate = note.type == MINIOS_FS_ELF_NOTE_BUILD_ID && owner;
        const auto fits = note.value_bytes && note.value_bytes <= MINIOS_FS_ELF_BUILD_ID_BYTES;
        if (candidate && fits) {
            char name[sizeof(MINIOS_FS_ELF_NOTE_OWNER)]{};
            if (!reader.read(position, name, sizeof(name))) {
                break;
            }
            if (!memcmp(name, MINIOS_FS_ELF_NOTE_OWNER, sizeof(name))) {
                BuildId id{};
                if (!reader.read(position + padded(note.name_bytes), id.bytes, note.value_bytes)) {
                    break;
                }
                id.size = note.value_bytes;
                return id;
            }
        }
        position += payload;
    }
    return {};
}

template<typename Header, typename Program>
BuildId read_programs(Reader& reader, u8 expected_class) {
    namespace elf = proc::elf::detail;
    Header header{};
    if (!reader.read(0, &header, sizeof(header))) {
        return {};
    }
    const auto valid =
        header.e_ident_magic == elf::MINIOS_PROC_ELF_HEADER_MAGIC && header.e_ident_class == expected_class;
    if (!valid || header.e_ident_data != elf::MINIOS_PROC_ELF_LITTLE_ENDIAN) {
        return {};
    }
    if (header.e_type != elf::MINIOS_PROC_ELF_EXECUTABLE_TYPE && header.e_type != elf::MINIOS_PROC_ELF_SHARED_TYPE) {
        return {};
    }
    const auto count = header.e_phnum < MINIOS_FS_ELF_PROGRAM_LIMIT ? header.e_phnum : MINIOS_FS_ELF_PROGRAM_LIMIT;
    if (!reader.contains(header.e_phoff, count * sizeof(Program))) {
        return {};
    }
    auto remaining = MINIOS_FS_ELF_NOTE_LIMIT;
    for (u32 i = 0; i < count && remaining; ++i) {
        Program program{};
        if (!reader.read(header.e_phoff + i * sizeof(Program), &program, sizeof(program))) {
            break;
        }
        if (program.p_type == MINIOS_FS_ELF_NOTE_SEGMENT) {
            const auto id = notes(reader, program.p_offset, program.p_filesz, remaining);
            if (id.size) {
                return id;
            }
        }
    }
    return {};
}
}  // namespace

BuildId mapped_build_id(Inode& inode) {
    namespace elf = proc::elf::detail;
    if (!inode.iops || !inode.iops->read_page) {
        return {};
    }
    Reader reader(inode);
    u8 type = 0;
    if (!reader.read(offsetof(Header32, e_ident_class), &type, sizeof(type))) {
        return {};
    }
    if (type == MINIOS_FS_ELF_CLASS32) {
        return read_programs<Header32, Program32>(reader, type);
    }
    if (type == elf::MINIOS_PROC_ELF_CLASS64_ID) {
        return read_programs<elf::Elf64Ehdr, elf::Elf64Phdr>(reader, type);
    }
    return {};
}
}  // namespace fs::detail
