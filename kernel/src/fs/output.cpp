#include <abi/shell_io.hpp>
#include <fs/output.hpp>
#include <fs/vfs.hpp>
#include <lib/detail/format.hpp>
#include <lib/kprintf.hpp>
#include <lib/owner.hpp>
#include <sched/sched.hpp>

namespace fs::output {
using enum abi::PublishResult;

namespace {
using Handle = lib::ScopedOwner<File, close>;

struct Batch {
    char bytes[256];
    usize used = 0;
    void flush() {
        if (this->used) {
            const auto sent = output::write(this->bytes, this->used);
            this->used = 0;
            if (!sent) {
                fail();
            }
        }
    }
    static void emit(void* context, char byte) {
        auto& batch = *static_cast<Batch*>(context);
        batch.bytes[batch.used++] = byte;
        if (batch.used == sizeof(batch.bytes)) {
            batch.flush();
        }
    }
};
}  // namespace

bool active() {
    return sched::current()->command_output != nullptr;
}

bool begin() {
    auto* const task = sched::current();
    if (task->command_output) {
        return false;
    }
    task->command_output = open_temporary();
    return task->command_output != nullptr;
}

void fail() {
    auto* const task = sched::current();
    if (task->command_output) {
        task->command_output->output_failed.store(true);
    }
}

abi::PublishResult finish(const char* path, bool append) {
    auto* const task = sched::current();
    if (task->inherited_output) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    Handle stage(task->command_output);
    task->command_output = nullptr;
    if (!stage || stage->output_failed.load()) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    if (!path || stage->refcount.load() != 1) {
        return MINIOS_ABI_FILE_NOT_PUBLISHED;
    }
    return copy_to_path(stage.get(), path, append);
}

bool write(const char* data, usize bytes) {
    auto* const task = sched::current();
    if (!task->command_output) {
        lib::console_write(data, bytes);
        return true;
    }
    if (task->command_output->output_failed.load()) {
        return false;
    }
    const auto sent = command::write_all(data, bytes, [&](const char* chunk, usize size) {
        return fs::write(task->command_output, chunk, size);
    });
    if (!sent) {
        fail();
    }
    return sent;
}

void print(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    if (active()) {
        Batch batch{};
        lib::detail::vformat({Batch::emit, &batch}, fmt, args);
        batch.flush();
    } else {
        lib::vkprintf(fmt, args);
    }
    va_end(args);
}
}  // namespace fs::output
