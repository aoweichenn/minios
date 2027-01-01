import unittest

from host_cpp import run_cpp


class StreamTests(unittest.TestCase):
    def test_scatter_wrap_and_retry(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/receive_copy.hpp>
#include <net/detail/receive.hpp>
#include <string.h>

bool publish(vaddr_t destination, const void* data, usize bytes) {
    if (!destination) {
        return false;
    }
    memcpy(reinterpret_cast<void*>(destination), data, bytes);
    return true;
}

int main() {
    constexpr usize MINIOS_TEST_RECEIVE_RING_CAPACITY = 5;
    constexpr usize MINIOS_TEST_RECEIVE_PREFIX_BYTES = 3;
    constexpr usize MINIOS_TEST_RECEIVE_TAIL_BYTES = MINIOS_TEST_RECEIVE_RING_CAPACITY - MINIOS_TEST_RECEIVE_PREFIX_BYTES;
    net::detail::ReceiveRing<MINIOS_TEST_RECEIVE_RING_CAPACITY> ring;
    const u8 input[]{0, 1, 0, 1, 1};
    u8 prefix[MINIOS_TEST_RECEIVE_PREFIX_BYTES]{};
    u8 tail[MINIOS_TEST_RECEIVE_TAIL_BYTES]{};
    assert(ring.write(input, sizeof(input)) == sizeof(input));
    assert(ring.read(prefix, sizeof(prefix)) == sizeof(prefix));
    assert(ring.write(input, sizeof(prefix)) == sizeof(prefix));
    lib::IoVec parts[]{{reinterpret_cast<vaddr_t>(prefix), sizeof(prefix)}, {0, 0}, {0, sizeof(tail)}};
    constexpr usize MINIOS_TEST_RECEIVE_PART_COUNT = sizeof(parts) / sizeof(parts[0]);
    const lib::IoBuffers buffers{parts, MINIOS_TEST_RECEIVE_PART_COUNT, sizeof(input)};
    usize copied = 0;
    assert(!ring.consume(0, buffers.bytes, lib::ReceiveCopy(publish, buffers), copied));
    assert(ring.size() == buffers.bytes);
    parts[MINIOS_TEST_RECEIVE_PART_COUNT - 1].base = reinterpret_cast<vaddr_t>(tail);
    assert(ring.consume(0, buffers.bytes, lib::ReceiveCopy(publish, buffers), copied));
    assert(!ring.size() && copied == buffers.bytes);
    assert(!memcmp(prefix, input + sizeof(prefix), sizeof(tail)));
    assert(prefix[sizeof(tail)] == input[0]);
    assert(!memcmp(tail, input + 1, sizeof(tail)));
}
""")

    def test_short_write_and_wrap(self):
        run_cpp(r"""
#include <assert.h>
#include <net/detail/receive.hpp>
#include <net/detail/transport.hpp>
int main() {
    net::detail::ReceiveRing<5> ring;
    const u8 bytes[]{0, 1, 2, 3, 4, 5};
    u8 out[6]{};
    assert(ring.read(out, 1) == 0);
    for (usize trial = 0; trial < 20; ++trial) {
        assert(ring.write(bytes, 6) == 5);
        assert(ring.space() == 0);
        assert(ring.write(bytes, 1) == 0);
        assert(ring.read(out, 3) == 3);
        assert(ring.write(bytes + 5, 1) == 1);
        assert(ring.read(out + 3, 6) == 3);
        assert(ring.size() == 0);
        for (usize i = 0; i < sizeof(bytes); ++i) {
            assert(out[i] == bytes[i]);
        }
    }
    static_assert(net::transport::header_bytes(0x50) == 20);
    static_assert(net::transport::header_bytes(0xff) == 60);
    static_assert(net::transport::data_offset(24) == 0x60);
}
""")
