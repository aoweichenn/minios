import unittest

from host_cpp import run_cpp


class RadixTreePlugin(unittest.TestCase):
    def test_sparse_keys_adaptive_root_and_prune(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/radix_tree.hpp>

struct Item {
    u64 id = 0;
};

int main() {
    lib::RadixTree<Item> tree;
    assert(tree.empty() && tree.valid());
    Item values[8]{};
    for (usize i = 0; i < 8; ++i) {
        values[i].id = i;
    }
    const u64 keys[] = {0, 1, 7, 8, 63, 64, 4095, UINT64_MAX};
    for (usize i = 0; i < 8; ++i) {
        assert(tree.insert(keys[i], &values[i]));
        assert(!tree.insert(keys[i], &values[i]));
        assert(tree.valid());
        assert(tree.size() == i + 1);
    }
    for (usize i = 0; i < 8; ++i) {
        assert(tree.find(keys[i]) == &values[i]);
        assert(tree.contains(keys[i]));
    }
    assert(tree.find(2) == nullptr);
    assert(tree.find(4096) == nullptr);
    for (usize i = 0; i < 8; ++i) {
        auto* const removed = tree.erase(keys[i]);
        assert(removed == &values[i]);
        assert(tree.find(keys[i]) == nullptr);
        assert(tree.valid());
        assert(tree.size() == 7 - i);
    }
    assert(tree.erase(0) == nullptr);
    assert(tree.empty());
    tree.insert(123, &values[0]);
    tree.clear();
    assert(tree.empty() && tree.valid());
}
""")

    def test_randomized_keys_match_reference(self):
        run_cpp(r"""
#include <assert.h>
#include <lib/radix_tree.hpp>

struct Item {
    u64 id = 0;
};

int main() {
    constexpr usize MINIOS_TEST_RADIX_KEY_COUNT = 96;
    constexpr usize MINIOS_TEST_RADIX_OPERATIONS = 4000;
    Item items[MINIOS_TEST_RADIX_KEY_COUNT]{};
    bool present[MINIOS_TEST_RADIX_KEY_COUNT]{};
    const u64 keys[] = {0, 1, 7, 8, 63, 64, 65, 511, 512, 4095, 4096, 65535, 65536, 1ULL << 32, 1ULL << 62, (1ULL << 63) - 1};
    for (usize i = 0; i < MINIOS_TEST_RADIX_KEY_COUNT; ++i) {
        items[i].id = i;
    }
    lib::RadixTree<Item> tree;
    u64 state = 0x123456789abcdef0ULL;
    usize count = 0;
    for (usize round = 0; round < MINIOS_TEST_RADIX_OPERATIONS; ++round) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        const auto index = static_cast<usize>((state >> 32) % 16);
        const auto key = keys[index];
        Item* const expected = present[index] ? &items[index] : nullptr;
        if ((state >> 63) == 0) {
            const auto inserted = tree.insert(key, &items[index]);
            assert(inserted == !present[index]);
            if (inserted) {
                present[index] = true;
                ++count;
            }
        } else {
            auto* const removed = tree.erase(key);
            assert(removed == expected);
            if (removed != nullptr) {
                present[index] = false;
                --count;
            }
        }
        assert(tree.valid());
        assert(tree.size() == count);
    }
    for (usize i = 0; i < 16; ++i) {
        const auto* expected = present[i] ? &items[i] : nullptr;
        assert(tree.find(keys[i]) == expected);
    }
    tree.clear();
    assert(tree.empty() && tree.valid());
}
""")
