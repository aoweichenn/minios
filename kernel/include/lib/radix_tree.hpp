#pragma once

#include <lib/types.hpp>

namespace lib {

constexpr u32 MINIOS_LIB_RADIX_TREE_KEY_BITS = 64;
constexpr u32 MINIOS_LIB_RADIX_TREE_BRANCH_BITS = 3;
constexpr usize MINIOS_LIB_RADIX_TREE_BRANCH_SLOTS = static_cast<usize>(1) << MINIOS_LIB_RADIX_TREE_BRANCH_BITS;
constexpr usize MINIOS_LIB_RADIX_TREE_BRANCH_MASK = MINIOS_LIB_RADIX_TREE_BRANCH_SLOTS - 1;
constexpr usize MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT =
    (MINIOS_LIB_RADIX_TREE_KEY_BITS + MINIOS_LIB_RADIX_TREE_BRANCH_BITS - 1) / MINIOS_LIB_RADIX_TREE_BRANCH_BITS + 1;

// Adaptive radix tree mapping 64-bit keys to non-owning object pointers.
// A leaf node has shift == 0 and stores values; internal nodes store child
// nodes. The root grows or shrinks as needed, so small keys do not pay for
// empty high-order levels. All operations are O(levels) and bounded by
// LEVEL_LIMIT. Memory is allocated only while creating nodes; the tree owns
// its nodes and never owns the stored values.
template<typename T>
class RadixTree {
public:
    RadixTree() = default;
    RadixTree(const RadixTree&) = delete;
    RadixTree& operator=(const RadixTree&) = delete;
    ~RadixTree() { this->clear(); }

    [[nodiscard]] bool empty() const { return this->root_ == nullptr; }
    [[nodiscard]] usize size() const { return this->size_; }

    // Inserts a non-null value for an absent key. Returns false on duplicate
    // key, null value, or node allocation failure; the original tree remains
    // unchanged on failure.
    bool insert(u64 key, T* value) {
        if (value == nullptr) {
            return false;
        }
        if (this->root_ == nullptr) {
            return this->create_first(key, value);
        }
        if (this->contains(key)) {
            return false;
        }
        const auto old_shift = this->root_->shift;
        if (!this->grow_root(key)) {
            return false;
        }
        if (!this->insert_existing_root(key, value)) {
            this->shrink_root_to(old_shift);
            return false;
        }
        return true;
    }

    // Returns the stored value or nullptr when the key is absent.
    [[nodiscard]] T* find(u64 key) const {
        if (this->root_ == nullptr) {
            return nullptr;
        }
        if (!this->key_fits(key, this->root_->shift)) {
            return nullptr;
        }
        auto* node = this->root_;
        while (node->shift != 0) {
            const auto slot = this->digit(key, node->shift);
            node = static_cast<Node*>(node->slots[slot]);
            if (node == nullptr) {
                return nullptr;
            }
        }
        return static_cast<T*>(node->slots[this->digit(key, 0)]);
    }

    [[nodiscard]] bool contains(u64 key) const { return this->find(key) != nullptr; }

    // Removes the value for key, prunes empty nodes and shrinks an
    // over-deep root. Returns the removed value or nullptr when absent.
    T* erase(u64 key) {
        if (this->root_ == nullptr) {
            return nullptr;
        }
        if (!this->key_fits(key, this->root_->shift)) {
            return nullptr;
        }
        Node* path[MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT]{};
        usize depth = 0;
        auto* node = this->root_;
        while (true) {
            if (depth >= MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT) {
                return nullptr;
            }
            path[depth++] = node;
            if (node->shift == 0) {
                break;
            }
            const auto slot = this->digit(key, node->shift);
            node = static_cast<Node*>(node->slots[slot]);
            if (node == nullptr) {
                return nullptr;
            }
        }
        auto* const leaf = node;
        const auto leaf_slot = this->digit(key, 0);
        auto* const value = static_cast<T*>(leaf->slots[leaf_slot]);
        if (value == nullptr) {
            return nullptr;
        }
        leaf->slots[leaf_slot] = nullptr;
        for (usize i = 0; i < depth; ++i) {
            --path[i]->count;
        }
        this->prune_empty_path(path, depth, key);
        this->shrink_root();
        --this->size_;
        return value;
    }

    void clear() {
        this->destroy_node(this->root_);
        this->root_ = nullptr;
        this->size_ = 0;
    }

    // Checks node shifts, parent/child shifts, counts, absence of empty nodes,
    // and total size. Debug and test helper; recursive depth is bounded.
    [[nodiscard]] bool valid() const {
        if (this->root_ == nullptr) {
            return this->size_ == 0;
        }
        if (this->root_->count == 0) {
            return false;
        }
        if (this->root_->shift >= MINIOS_LIB_RADIX_TREE_KEY_BITS) {
            return false;
        }
        if (this->root_->shift % MINIOS_LIB_RADIX_TREE_BRANCH_BITS != 0) {
            return false;
        }
        usize counted = 0;
        if (!this->validate_node(this->root_, counted)) {
            return false;
        }
        return counted == this->size_;
    }

private:
    struct Node {
        void* slots[MINIOS_LIB_RADIX_TREE_BRANCH_SLOTS]{};
        usize count = 0;
        u8 shift = 0;
    };

    static u8 digit(u64 key, u8 shift) { return static_cast<u8>((key >> shift) & MINIOS_LIB_RADIX_TREE_BRANCH_MASK); }

    static bool key_fits(u64 key, u8 root_shift) {
        if (static_cast<u32>(root_shift) + MINIOS_LIB_RADIX_TREE_BRANCH_BITS >= MINIOS_LIB_RADIX_TREE_KEY_BITS) {
            return true;
        }
        const auto upper_shift = static_cast<u32>(root_shift) + MINIOS_LIB_RADIX_TREE_BRANCH_BITS;
        return (key >> upper_shift) == 0;
    }

    static u8 root_shift_for(u64 key) {
        u8 shift = 0;
        while (static_cast<u32>(shift) + MINIOS_LIB_RADIX_TREE_BRANCH_BITS < MINIOS_LIB_RADIX_TREE_KEY_BITS) {
            const auto upper_shift = static_cast<u32>(shift) + MINIOS_LIB_RADIX_TREE_BRANCH_BITS;
            if ((key >> upper_shift) == 0) {
                break;
            }
            shift = static_cast<u8>(shift + MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
        }
        return shift;
    }

    bool create_first(u64 key, T* value) {
        const auto top_shift = this->root_shift_for(key);
        const auto node_count = static_cast<usize>(top_shift / MINIOS_LIB_RADIX_TREE_BRANCH_BITS) + 1;
        Node* chain[MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT]{};
        usize allocated = 0;
        for (usize i = 0; i < node_count; ++i) {
            auto* const node = new Node();
            if (node == nullptr) {
                this->delete_chain(chain, allocated);
                return false;
            }
            node->shift = static_cast<u8>(top_shift - i * MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
            node->count = 1;
            chain[allocated++] = node;
        }
        for (usize i = 1; i < node_count; ++i) {
            chain[i - 1]->slots[this->digit(key, chain[i - 1]->shift)] = chain[i];
        }
        auto* const leaf = chain[node_count - 1];
        leaf->slots[this->digit(key, 0)] = value;
        this->root_ = chain[0];
        this->size_ = 1;
        return true;
    }

    bool grow_root(u64 key) {
        const auto top_shift = this->root_shift_for(key);
        if (static_cast<u32>(this->root_->shift) >= static_cast<u32>(top_shift)) {
            return true;
        }
        const auto growth = static_cast<usize>((static_cast<u32>(top_shift) - static_cast<u32>(this->root_->shift)) /
                                               MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
        Node* grown[MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT]{};
        usize allocated = 0;
        for (usize i = 0; i < growth; ++i) {
            auto* const node = new Node();
            if (node == nullptr) {
                this->delete_chain(grown, allocated);
                return false;
            }
            node->shift = static_cast<u8>(this->root_->shift + (i + 1) * MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
            node->count = this->root_->count;
            grown[allocated++] = node;
        }
        auto* current = this->root_;
        for (usize i = 0; i < growth; ++i) {
            grown[i]->slots[0] = current;
            current = grown[i];
        }
        this->root_ = current;
        return true;
    }

    bool insert_existing_root(u64 key, T* value) {
        Node* path[MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT]{};
        usize depth = 0;
        auto* node = this->root_;
        while (true) {
            if (depth >= MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT) {
                return false;
            }
            path[depth++] = node;
            if (node->shift == 0) {
                break;
            }
            const auto slot = this->digit(key, node->shift);
            node = static_cast<Node*>(node->slots[slot]);
            if (node == nullptr) {
                break;
            }
        }
        if (node != nullptr) {
            const auto slot = this->digit(key, 0);
            if (node->slots[slot] != nullptr) {
                return false;
            }
            node->slots[slot] = value;
            for (usize i = 0; i < depth; ++i) {
                ++path[i]->count;
            }
            ++this->size_;
            return true;
        }

        auto* const parent = path[depth - 1];
        const auto parent_shift = static_cast<u32>(parent->shift);
        const auto chain_count = static_cast<usize>(parent_shift / MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
        if (chain_count == 0) {
            return false;
        }
        Node* chain[MINIOS_LIB_RADIX_TREE_LEVEL_LIMIT]{};
        usize allocated = 0;
        for (usize i = 0; i < chain_count; ++i) {
            auto* const fresh = new Node();
            if (fresh == nullptr) {
                this->delete_chain(chain, allocated);
                return false;
            }
            fresh->shift = static_cast<u8>(parent_shift - (i + 1) * MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
            fresh->count = 1;
            chain[allocated++] = fresh;
        }
        parent->slots[this->digit(key, parent->shift)] = chain[0];
        for (usize i = 1; i < chain_count; ++i) {
            chain[i - 1]->slots[this->digit(key, chain[i - 1]->shift)] = chain[i];
        }
        auto* const leaf = chain[chain_count - 1];
        leaf->slots[this->digit(key, 0)] = value;
        for (usize i = 0; i < depth; ++i) {
            ++path[i]->count;
        }
        ++this->size_;
        return true;
    }

    static void delete_chain(Node** chain, usize count) {
        for (usize i = 0; i < count; ++i) {
            delete chain[i];
        }
    }

    void prune_empty_path(Node** path, usize depth, u64 key) {
        for (usize i = depth; i > 0; --i) {
            auto* const node = path[i - 1];
            if (node->count != 0) {
                return;
            }
            if (i == 1) {
                this->root_ = nullptr;
                delete node;
                return;
            }
            auto* const parent = path[i - 2];
            parent->slots[this->digit(key, parent->shift)] = nullptr;
            delete node;
        }
    }

    void shrink_root_to(u8 minimum_shift) {
        while (this->root_ != nullptr && this->root_->shift > minimum_shift) {
            auto* const child = static_cast<Node*>(this->root_->slots[0]);
            if (child == nullptr) {
                return;
            }
            auto* const old_root = this->root_;
            this->root_ = child;
            delete old_root;
        }
    }

    void shrink_root() {
        if (this->root_ == nullptr) {
            return;
        }
        while (this->root_->shift != 0) {
            auto* const child = static_cast<Node*>(this->root_->slots[0]);
            if (child == nullptr) {
                return;
            }
            if (child->count != this->root_->count) {
                return;
            }
            auto* const old_root = this->root_;
            this->root_ = child;
            delete old_root;
        }
    }

    void destroy_node(Node* node) {
        if (node == nullptr) {
            return;
        }
        if (node->shift != 0) {
            for (usize i = 0; i < MINIOS_LIB_RADIX_TREE_BRANCH_SLOTS; ++i) {
                this->destroy_node(static_cast<Node*>(node->slots[i]));
            }
        }
        delete node;
    }

    bool validate_node(const Node* node, usize& total) const {
        if (node == nullptr) {
            total = 0;
            return true;
        }
        if (static_cast<u32>(node->shift) >= MINIOS_LIB_RADIX_TREE_KEY_BITS) {
            return false;
        }
        if (node->shift % MINIOS_LIB_RADIX_TREE_BRANCH_BITS != 0) {
            return false;
        }
        if (node->shift > 0) {
            const auto child_shift = static_cast<u8>(node->shift - MINIOS_LIB_RADIX_TREE_BRANCH_BITS);
            usize sum = 0;
            for (usize i = 0; i < MINIOS_LIB_RADIX_TREE_BRANCH_SLOTS; ++i) {
                const auto* const child = static_cast<const Node*>(node->slots[i]);
                if (child == nullptr) {
                    continue;
                }
                if (child->shift != child_shift) {
                    return false;
                }
                if (child->count == 0) {
                    return false;
                }
                usize child_total = 0;
                if (!this->validate_node(child, child_total)) {
                    return false;
                }
                if (child_total != child->count) {
                    return false;
                }
                sum += child_total;
            }
            if (sum != node->count) {
                return false;
            }
            total = sum;
            return true;
        }
        usize own = 0;
        for (usize i = 0; i < MINIOS_LIB_RADIX_TREE_BRANCH_SLOTS; ++i) {
            if (node->slots[i] != nullptr) {
                ++own;
            }
        }
        if (own != node->count) {
            return false;
        }
        total = own;
        return true;
    }

    Node* root_ = nullptr;
    usize size_ = 0;
};

}  // namespace lib
