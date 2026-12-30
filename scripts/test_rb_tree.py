import unittest

from host_cpp import run_cpp


class RedBlackTreePlugin(unittest.TestCase):
    def test_ordering_duplicates_and_erase(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/rb_tree.hpp>

struct Item {
    u64 key = 0;
    lib::RbNode node{};
};

struct Policy {
    using Key = u64;
    static u64 key(const Item& item) { return item.key; }
};

int main() {
    lib::RbTree<Item, &Item::node, Policy> tree;
    assert(tree.empty());
    assert(tree.valid());

    Item items[128]{};
    for (usize i = 0; i < 128; ++i) {
        items[i].key = static_cast<u64>(i * 3);
        assert(tree.insert(items[i]));
        assert(!tree.insert(items[i]));
        assert(tree.valid());
    }
    assert(tree.size() == 128);
    assert(tree.minimum() == &items[0]);
    assert(tree.maximum() == &items[127]);
    for (usize i = 0; i < 128; ++i) {
        assert(tree.find(items[i].key) == &items[i]);
        assert(tree.floor(items[i].key) == &items[i]);
    }
    assert(tree.floor(1) == &items[0]);
    assert(tree.floor(2) == &items[0]);
    assert(tree.upper_bound(0) == &items[1]);
    assert(tree.upper_bound(2) == &items[1]);
    assert(tree.upper_bound(items[127].key) == nullptr);
    assert(tree.successor(items[0]) == &items[1]);
    assert(tree.successor(items[63]) == &items[64]);
    assert(tree.successor(items[127]) == nullptr);

    for (usize i = 0; i < 128; i += 2) {
        auto* const removed = tree.erase(items[i].key);
        assert(removed == &items[i]);
        assert(tree.erase(items[i].key) == nullptr);
        assert(tree.valid());
        assert(tree.size() == 128 - (i / 2 + 1));
    }
    tree.clear();
    assert(tree.empty() && tree.size() == 0 && tree.valid());
}
""")

    def test_randomized_operations_match_reference(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/rb_tree.hpp>

struct Item {
    u64 key = 0;
    lib::RbNode node{};
};

struct Policy {
    using Key = u64;
    static u64 key(const Item& item) { return item.key; }
};

int main() {
    constexpr usize MINIOS_TEST_RB_KEY_COUNT = 128;
    constexpr usize MINIOS_TEST_RB_OPERATIONS = 5000;
    Item items[MINIOS_TEST_RB_KEY_COUNT]{};
    bool present[MINIOS_TEST_RB_KEY_COUNT]{};
    for (usize i = 0; i < MINIOS_TEST_RB_KEY_COUNT; ++i) {
        items[i].key = static_cast<u64>(i * 5 + 1);
    }
    lib::RbTree<Item, &Item::node, Policy> tree;
    u64 state = 0x9e3779b97f4a7c15ULL;
    usize count = 0;
    for (usize round = 0; round < MINIOS_TEST_RB_OPERATIONS; ++round) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        const auto index = static_cast<usize>((state >> 32) % MINIOS_TEST_RB_KEY_COUNT);
        const auto key = items[index].key;
        if ((state >> 63) == 0) {
            const auto inserted = tree.insert(items[index]);
            assert(inserted == !present[index]);
            if (inserted) {
                present[index] = true;
                ++count;
            }
        } else {
            auto* const removed = tree.erase(key);
            assert((removed != nullptr) == present[index]);
            if (removed != nullptr) {
                assert(removed == &items[index]);
                present[index] = false;
                --count;
            }
        }
        assert(tree.valid());
        assert(tree.size() == count);
        Item* expected_floor = nullptr;
        Item* expected_upper = nullptr;
        for (usize i = 0; i < MINIOS_TEST_RB_KEY_COUNT; ++i) {
            if (!present[i]) {
                continue;
            }
            assert(tree.find(items[i].key) == &items[i]);
            if (items[i].key <= key) {
                expected_floor = &items[i];
            }
            if (items[i].key > key && expected_upper == nullptr) {
                expected_upper = &items[i];
            }
        }
        assert(tree.floor(key) == expected_floor);
        assert(tree.upper_bound(key) == expected_upper);
    }
    tree.clear();
    assert(tree.empty() && tree.valid());
}
""")
