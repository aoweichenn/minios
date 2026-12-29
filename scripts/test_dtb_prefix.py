import unittest

from host_cpp import run_cpp


class PrefixTests(unittest.TestCase):
    def test_firmware_prefix(self):
        run_cpp(r"""
#include <assert.h>
#include <init/dtb_probe.hpp>
int main() {
    alignas(u32) u8 wire[] = {
        0xff, 0xd0, 0x0d, 0xfe, 0xed, 0, 0, 1, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 17
    };
    init::DtbSummary result{1, 2, 3};
    auto* input = wire + 1;
    const auto count = init::MINIOS_INIT_DTB_PREFIX_BYTES;
    assert(!init::read_dtb_prefix(nullptr, count, result));
    for (usize size = 0; size < count; ++size) {
        assert(!init::read_dtb_prefix(input, size, result));
        assert(result.magic == 1 && result.size_bytes == 2);
        assert(result.version == 3);
    }
    assert(init::read_dtb_prefix(input, count, result));
    assert(result.valid_prefix());
    assert(result.size_bytes == 256 && result.version == 17);
    input[6] = 0;
    assert(init::read_dtb_prefix(input, count, result));
    assert(!result.valid_prefix());
    input[6] = 1;
    input[0] = 0;
    assert(init::read_dtb_prefix(input, count, result));
    assert(!result.valid_prefix());
}
""", "kernel/src/lib/string.cpp")
