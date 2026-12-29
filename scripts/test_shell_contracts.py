import unittest

from host_cpp import run_cpp


class ShellContracts(unittest.TestCase):
    def test_copy_file_requires_complete_write_and_sync(self):
        run_cpp(r"""
#include <abi/shell_io.hpp>
#include <assert.h>
#include <string.h>
int main() {
    char dest[5]{};
    uint64_t total = 0;
    const auto short_write = [&](const char* bytes, uint64_t length) -> int64_t {
        const auto size = length < 2 ? length : 2;
        memcpy(dest + total, bytes, size);
        total += size;
        return size;
    };
    const auto no_progress = [](const char*, uint64_t) { return 0; };
    const auto failure = [](char*, uint64_t) { return -1; };
    const auto eof = [](char*, uint64_t) { return 0; };
    bool synced = false;
    const auto sync = [&]() { synced = true; return true; };
    assert(!command::write_all("word", 4, no_progress));
    assert(!command::copy_stream(failure, short_write, sync));
    assert(!synced);
    assert(!command::copy_stream(eof, short_write, []() { return false; }));
    const auto read = [&](char* out, uint64_t) {
        if (total) { return 0; }
        memcpy(out, "a\0bcd", 5);
        return 5;
    };
    assert(command::copy_stream(read, short_write, sync));
    assert(synced && total == 5);
    assert(memcmp(dest, "a\0bcd", 5) == 0);
}
""")

    def test_options_and_argument_capacity(self):
        run_cpp(r"""
#include <abi/options.hpp>
#include <abi/shell_io.hpp>
#include <assert.h>
#include <string.h>
int main() {
    char input[] = "head -n 7 file; head -n; ls -al /tmp; echo a b; ping lo 100";
    command::Reader reader(input);
    command::ParsedCmd pc;
    const auto read = [&]() { assert(reader.next(pc) == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_READY); };
    read();
    const auto head = command::head_options(pc);
    assert(head.lines == 7 && !strcmp(head.path, "file"));
    read();
    assert(!command::head_options(pc).path);
    read();
    const auto listing = command::listing_options(pc);
    assert(listing.long_format && !strcmp(listing.path, "/tmp"));
    read();
    char tiny[4]{};
    char full[5]{};
    uint64_t length = 0;
    assert(!command::join_arguments(pc, 1, true, tiny, length));
    assert(command::join_arguments(pc, 1, true, full, length));
    assert(length == 4 && !strcmp(full, "a b\n"));
    read();
    command::Ping ping{};
    assert(command::ping_options(pc, ping));
    assert(ping.count == 10 && ping.address == 0x7f000001);
}
""", "shared/src/command.cpp")

    def test_download_flags_and_missing_value(self):
        run_cpp(r"""
#include <abi/options.hpp>
#include <assert.h>
#include <string.h>
int main() {
    char input[] = "curl -i -I -o local http://host; curl http://host -o; curl -o x -o y host";
    command::Reader reader(input);
    command::ParsedCmd pc;
    const auto next = [&]() {
        assert(reader.next(pc) == command::ReadStatus::MINIOS_ABI_COMMAND_INPUT_READY);
        return command::download_options(pc);
    };
    const auto download = next();
    assert(download.flags() == 3);
    assert(!strcmp(download.output, "local"));
    assert(!strcmp(download.url, "http://host"));
    assert(!next().url);
    assert(!next().url);
}
""", "shared/src/command.cpp")
