import unittest

from host_cpp import run_cpp


class StreamTests(unittest.TestCase):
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
