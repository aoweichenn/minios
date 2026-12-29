"""把收包顺序与分片方式分开验证，无需 TCP 或 QEMU。"""
import unittest

from host_cpp import run_cpp


MINIOS_TEST_HTTP_DRIVER_HEADER = r"""
#include <assert.h>
#include <string.h>
#include <net/detail/http_wire.hpp>
using namespace net::http;
using enum Progress;
using enum Framing;
"""


class HttpWireTests(unittest.TestCase):
    def probe(self, source):
        run_cpp(MINIOS_TEST_HTTP_DRIVER_HEADER + source, "kernel/src/net/http_wire.cpp")

    def test_head_preserves_body_even_at_split_delimiter(self):
        self.probe(r"""
int main() {
    const char response[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    const auto header = strlen(response) - strlen("abc");
    for (usize split = 0; split < header; ++split) {
        ResponseHead head;
        usize used = 0;
        assert(head.consume(response, split, used) == MINIOS_NET_HTTP_INPUT_MORE);
        assert(used == split);
        assert(head.consume(response + split, strlen(response) - split, used) == MINIOS_NET_HTTP_INPUT_DONE);
        assert(used == header - split);
        assert(head.size() == header);
        BodyPlan plan;
        assert(head.body_plan(plan));
        assert(plan.framing == MINIOS_NET_HTTP_BODY_SIZED);
        assert(plan.length == 3);
    }
}
""")

    def test_invalid_framing_keeps_caller_plan(self):
        self.probe(r"""
int main() {
    const char* cases[] = {
        "HTTP/1.1 BAD\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: -3\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: other\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\ncontent-length: 3\r\n\r\n",
        "HTTP/1.1 200 OK\r\nBad: value\nContent-Length: 3\r\n\r\n",
    };
    for (const auto* input : cases) {
        ResponseHead head;
        usize used = 0;
        const auto status = head.consume(input, strlen(input), used);
        BodyPlan plan{MINIOS_NET_HTTP_BODY_SIZED, 9};
        if (status == MINIOS_NET_HTTP_INPUT_DONE) {
            assert(!head.body_plan(plan));
        } else {
            assert(status == MINIOS_NET_HTTP_INPUT_INVALID);
        }
        assert(plan.length == 9);
    }
}
""")

    def test_chunked_with_extension_trailer_and_binary_body(self):
        self.probe(r"""
int main() {
    char encoded[] = "2;note=a\r\na\0\r\n1\r\nb\r\n0\r\nX-T: z\r\n\r\n";
    // 数组包含内嵌的零，只有编译器追加的最后一个终止符不属于报文。
    const auto length = sizeof(encoded) - 1;
    for (usize batch = 1; batch <= length; ++batch) {
        BodyReader reader({MINIOS_NET_HTTP_BODY_CHUNKED, 0});
        usize count = 0;
        char result[3]{};
        for (usize start = 0; start < length; start += batch) {
            char input[sizeof(encoded)];
            const auto size = batch < length - start ? batch : length - start;
            memcpy(input, encoded + start, size);
            assert(!reader.finish());
            usize written = 0;
            const auto status = reader.decode(input, size, written);
            const auto final = start + size == length;
            assert(status == (final ? MINIOS_NET_HTTP_INPUT_DONE : MINIOS_NET_HTTP_INPUT_MORE));
            assert(written <= size && count + written <= sizeof(result));
            memcpy(result + count, input, written);
            count += written;
        }
        assert(reader.finish());
        assert(count == sizeof(result));
        assert(memcmp(result, "a\0b", count) == 0);
    }
}
""")

    def test_truncated_invalid_and_zero_length(self):
        self.probe(r"""
int main() {
    const char* cases[] = {"x\r\n", "10000000000000000\r\n", "1\r\naX", "1\n", "0\r\n", "2\r\na"};
    usize written = 0;
    for (const auto* input : cases) {
        BodyReader reader({MINIOS_NET_HTTP_BODY_CHUNKED, 0});
        char data[64];
        memcpy(data, input, strlen(input));
        const auto result = reader.decode(data, strlen(input), written);
        assert(result == MINIOS_NET_HTTP_INPUT_INVALID || !reader.finish());
    }
    char input[] = "abc";
    BodyReader short_body({MINIOS_NET_HTTP_BODY_SIZED, 4});
    assert(short_body.decode(input, 3, written) == MINIOS_NET_HTTP_INPUT_MORE);
    assert(!short_body.finish());
    BodyReader empty({MINIOS_NET_HTTP_BODY_SIZED, 0});
    assert(empty.decode(input, 3, written) == MINIOS_NET_HTTP_INPUT_DONE);
    assert(written == 0);
    BodyReader until_close({});
    assert(until_close.decode(input, 3, written) == MINIOS_NET_HTTP_INPUT_MORE);
    assert(written == 3);
    assert(until_close.finish());
}
""")
