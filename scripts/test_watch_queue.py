"""Host tests for whole notification records and ordered loss reporting."""

import unittest

from host_cpp import run_cpp


class WatchQueueTests(unittest.TestCase):
    def test_filter_wraparound_and_loss_order(self):
        run_cpp(r"""
#include <assert.h>
#include <fs/detail/watch_queue.hpp>

int main() {
    using namespace fs::detail;
    constexpr u8 MINIOS_TEST_WATCH_QUEUE_TAG = 255;
    constexpr u8 MINIOS_TEST_WATCH_QUEUE_SUBTYPE = 7;
    constexpr u32 MINIOS_TEST_WATCH_QUEUE_SERIAL = 41;
    constexpr u32 MINIOS_TEST_WATCH_QUEUE_TAG_MASK = 0xff00;
    WatchBuffer buffer{};
    const auto event = key_record(MINIOS_TEST_WATCH_QUEUE_TAG, MINIOS_TEST_WATCH_QUEUE_SUBTYPE,
                                  MINIOS_TEST_WATCH_QUEUE_SERIAL, 0);
    assert(!buffer.post(event));
    assert(!buffer.resize(0));
    assert(!buffer.resize(MINIOS_FS_WATCH_RECORD_LIMIT + 1));
    assert(buffer.resize(1) && buffer.capacity() == MINIOS_FS_WATCH_PAGE_RECORDS);
    assert(!buffer.resize(1));
    WatchFilter filter{};
    filter.count = 1;
    auto& rule = filter.rules[0];
    rule.type = MINIOS_FS_WATCH_KEY_TYPE;
    rule.mask = MINIOS_TEST_WATCH_QUEUE_TAG_MASK;
    rule.value = rule.mask;
    rule.subtypes[0] = 1U << MINIOS_TEST_WATCH_QUEUE_SUBTYPE;
    assert(buffer.set_filter(filter));
    rule.mask = 0;
    assert(!buffer.set_filter(filter));
    assert(!buffer.post(removal_record(1)));
    assert(!buffer.post(key_record(0, MINIOS_TEST_WATCH_QUEUE_SUBTYPE, 1, 0)));
    assert(!buffer.post(key_record(MINIOS_TEST_WATCH_QUEUE_TAG, 0, 1, 0)));
    assert(!buffer.readable());
    for (u32 i = 0; i < buffer.capacity(); ++i) {
        assert(buffer.post(key_record(MINIOS_TEST_WATCH_QUEUE_TAG, MINIOS_TEST_WATCH_QUEUE_SUBTYPE,
                                      MINIOS_TEST_WATCH_QUEUE_SERIAL, i)));
    }
    assert(!buffer.post(event) && !buffer.post(event));
    assert(buffer.front().auxiliary == 0);
    buffer.consume();
    assert(buffer.set_filter({}));
    assert(buffer.post(removal_record(1)));
    for (u32 i = 1; i < buffer.capacity(); ++i) {
        const auto record = buffer.front();
        assert(record.size() == sizeof(WatchRecord));
        assert(record.serial == MINIOS_TEST_WATCH_QUEUE_SERIAL && record.auxiliary == i);
        buffer.consume();
    }
    assert(buffer.front().kind == (MINIOS_FS_WATCH_LOSS_SUBTYPE << MINIOS_FS_WATCH_SUBTYPE_SHIFT));
    assert(buffer.front().size() == MINIOS_FS_WATCH_HEADER_BYTES);
    buffer.consume();
    assert(buffer.front().kind == 0 && buffer.front().info == removal_record(1).info);
    buffer.consume();
    assert(!buffer.readable());
}
""")
