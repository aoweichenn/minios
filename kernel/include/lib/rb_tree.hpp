#pragma once

#include <lib/list.hpp>
#include <lib/types.hpp>

namespace lib {

// Intrusive red-black tree node. The tree does not own nodes or allocate memory.
// Link pointers and color are maintained by RbTree; callers may store them in
// containers that live for the duration of the tree.
struct RbNode {
    RbNode* parent = nullptr;
    RbNode* left = nullptr;
    RbNode* right = nullptr;
    bool red = true;
};

// Ordering policy contract:
//   using Key = ...;
//   static Key key(const T& value);
// Keys must be strictly ordered by operator< and operator==.
//
// Intrusive red-black tree keyed by KeyPolicy. All operations except validate()
// are O(log n) worst-case and allocate no memory. The tree holds non-owning
// pointers; removing a value does not touch its node fields except to detach
// the node from the tree. Callers must not mutate a node's key while inserted.
template<typename T, RbNode T::* Link, typename KeyPolicy>
class RbTree {
public:
    using Key = typename KeyPolicy::Key;

    RbTree() = default;
    RbTree(const RbTree&) = delete;
    RbTree& operator=(const RbTree&) = delete;

    void clear() {
        this->root_ = nullptr;
        this->size_ = 0;
    }

    [[nodiscard]] bool empty() const { return this->root_ == nullptr; }
    [[nodiscard]] usize size() const { return this->size_; }

    // Inserts value when its key is absent. Returns false on a duplicate key.
    // The caller retains ownership of value.
    bool insert(T& value) {
        auto& node = value.*Link;
        const auto key = KeyPolicy::key(value);
        RbNode* parent = nullptr;
        auto* current = this->root_;
        while (current != nullptr) {
            parent = current;
            const auto& current_value = this->value_of(current);
            const auto current_key = KeyPolicy::key(current_value);
            if (key == current_key) {
                return false;
            }
            if (key < current_key) {
                current = current->left;
            } else {
                current = current->right;
            }
        }

        node.parent = parent;
        node.left = nullptr;
        node.right = nullptr;
        node.red = true;
        if (parent == nullptr) {
            this->root_ = &node;
        } else if (key < KeyPolicy::key(this->value_of(parent))) {
            parent->left = &node;
        } else {
            parent->right = &node;
        }
        ++this->size_;
        this->insert_fixup(&node);
        return true;
    }

    // Removes the value with key and detaches its node. Returns the removed
    // value or nullptr when the key is absent.
    T* erase(const Key& key) {
        auto* const node = this->find_node(key);
        if (node == nullptr) {
            return nullptr;
        }
        auto* const value = &this->value_of(node);
        this->erase_node(node);
        --this->size_;
        return value;
    }

    // Exact lookup by key.
    [[nodiscard]] T* find(const Key& key) const {
        auto* const node = this->find_node(key);
        return node == nullptr ? nullptr : &this->value_of(node);
    }

    // Greatest key <= key. Optional visits counts inspected nodes for audits.
    [[nodiscard]] T* floor(const Key& key, usize* visits = nullptr) const {
        T* result = nullptr;
        auto* current = this->root_;
        while (current != nullptr) {
            if (visits != nullptr) {
                ++*visits;
            }
            auto& current_value = this->value_of(current);
            if (!(key < KeyPolicy::key(current_value))) {
                result = &current_value;
                current = current->right;
            } else {
                current = current->left;
            }
        }
        return result;
    }

    // Smallest key > key. Optional visits counts inspected nodes for audits.
    [[nodiscard]] T* upper_bound(const Key& key, usize* visits = nullptr) const {
        T* result = nullptr;
        auto* current = this->root_;
        while (current != nullptr) {
            if (visits != nullptr) {
                ++*visits;
            }
            auto& current_value = this->value_of(current);
            if (key < KeyPolicy::key(current_value)) {
                result = &current_value;
                current = current->left;
            } else {
                current = current->right;
            }
        }
        return result;
    }

    [[nodiscard]] T* minimum() const {
        auto* const node = this->minimum_node(this->root_);
        return node == nullptr ? nullptr : &this->value_of(node);
    }

    [[nodiscard]] T* maximum() const {
        auto* node = this->root_;
        if (node == nullptr) {
            return nullptr;
        }
        while (node->right != nullptr) {
            node = node->right;
        }
        return &this->value_of(node);
    }

    // Successor of an inserted value, or nullptr for the maximum.
    [[nodiscard]] T* successor(const T& value) const {
        auto* const node = const_cast<RbNode*>(&(value.*Link));
        if (node->right != nullptr) {
            return &this->value_of(this->minimum_node(node->right));
        }
        auto* parent = node->parent;
        auto* current = node;
        while (parent != nullptr && current == parent->right) {
            current = parent;
            parent = parent->parent;
        }
        return parent == nullptr ? nullptr : &this->value_of(parent);
    }

    // Validates ordering, parent links, red-child rules, and equal black height.
    // Intended for debug checks and tests; O(n) recursive and allocation-free.
    [[nodiscard]] bool valid() const {
        if (this->root_ == nullptr) {
            return this->size_ == 0;
        }
        if (this->root_->red || this->root_->parent != nullptr) {
            return false;
        }
        bool has_previous = false;
        Key previous{};
        usize count = 0;
        const auto height = this->validate_node(this->root_, nullptr, has_previous, previous, count);
        return height != 0 && count == this->size_;
    }

private:
    T& value_of(RbNode* node) const { return *lib::container_of(node, Link); }

    RbNode* find_node(const Key& key) const {
        auto* current = this->root_;
        while (current != nullptr) {
            const auto current_key = KeyPolicy::key(this->value_of(current));
            if (key == current_key) {
                return current;
            }
            if (key < current_key) {
                current = current->left;
            } else {
                current = current->right;
            }
        }
        return nullptr;
    }

    RbNode* minimum_node(RbNode* node) const {
        if (node == nullptr) {
            return nullptr;
        }
        while (node->left != nullptr) {
            node = node->left;
        }
        return node;
    }

    void rotate_left(RbNode* node) {
        auto* const pivot = node->right;
        node->right = pivot->left;
        if (pivot->left != nullptr) {
            pivot->left->parent = node;
        }
        pivot->parent = node->parent;
        if (node->parent == nullptr) {
            this->root_ = pivot;
        } else if (node == node->parent->left) {
            node->parent->left = pivot;
        } else {
            node->parent->right = pivot;
        }
        pivot->left = node;
        node->parent = pivot;
    }

    void rotate_right(RbNode* node) {
        auto* const pivot = node->left;
        node->left = pivot->right;
        if (pivot->right != nullptr) {
            pivot->right->parent = node;
        }
        pivot->parent = node->parent;
        if (node->parent == nullptr) {
            this->root_ = pivot;
        } else if (node == node->parent->right) {
            node->parent->right = pivot;
        } else {
            node->parent->left = pivot;
        }
        pivot->right = node;
        node->parent = pivot;
    }

    static bool is_red(const RbNode* node) { return node != nullptr && node->red; }

    void insert_fixup(RbNode* node) {
        while (node->parent != nullptr && node->parent->red) {
            auto* const grandparent = node->parent->parent;
            if (node->parent == grandparent->left) {
                auto* const uncle = grandparent->right;
                if (is_red(uncle)) {
                    node->parent->red = false;
                    uncle->red = false;
                    grandparent->red = true;
                    node = grandparent;
                    continue;
                }
                if (node == node->parent->right) {
                    node = node->parent;
                    this->rotate_left(node);
                }
                node->parent->red = false;
                grandparent->red = true;
                this->rotate_right(grandparent);
            } else {
                auto* const uncle = grandparent->left;
                if (is_red(uncle)) {
                    node->parent->red = false;
                    uncle->red = false;
                    grandparent->red = true;
                    node = grandparent;
                    continue;
                }
                if (node == node->parent->left) {
                    node = node->parent;
                    this->rotate_right(node);
                }
                node->parent->red = false;
                grandparent->red = true;
                this->rotate_left(grandparent);
            }
        }
        this->root_->red = false;
    }

    void transplant(RbNode* target, RbNode* replacement) {
        if (target->parent == nullptr) {
            this->root_ = replacement;
        } else if (target == target->parent->left) {
            target->parent->left = replacement;
        } else {
            target->parent->right = replacement;
        }
        if (replacement != nullptr) {
            replacement->parent = target->parent;
        }
    }

    void erase_node(RbNode* node) {
        auto* replacement = node;
        auto replacement_red = replacement->red;
        RbNode* child = nullptr;
        RbNode* child_parent = nullptr;

        if (node->left == nullptr) {
            child = node->right;
            child_parent = node->parent;
            this->transplant(node, node->right);
        } else if (node->right == nullptr) {
            child = node->left;
            child_parent = node->parent;
            this->transplant(node, node->left);
        } else {
            replacement = this->minimum_node(node->right);
            replacement_red = replacement->red;
            child = replacement->right;
            if (replacement->parent == node) {
                child_parent = replacement;
            } else {
                child_parent = replacement->parent;
                this->transplant(replacement, replacement->right);
                replacement->right = node->right;
                replacement->right->parent = replacement;
            }
            this->transplant(node, replacement);
            replacement->left = node->left;
            replacement->left->parent = replacement;
            replacement->red = node->red;
        }

        if (!replacement_red) {
            this->erase_fixup(child, child_parent);
        }
        node->parent = nullptr;
        node->left = nullptr;
        node->right = nullptr;
        node->red = true;
    }

    void erase_fixup(RbNode* node, RbNode* parent) {
        while (node != this->root_ && !is_red(node)) {
            if (parent == nullptr) {
                break;
            }
            if (node == parent->left) {
                auto* sibling = parent->right;
                if (is_red(sibling)) {
                    sibling->red = false;
                    parent->red = true;
                    this->rotate_left(parent);
                    sibling = parent->right;
                }
                if (sibling == nullptr) {
                    node = parent;
                    parent = node->parent;
                    continue;
                }
                if (!is_red(sibling->left) && !is_red(sibling->right)) {
                    sibling->red = true;
                    node = parent;
                    parent = node->parent;
                    continue;
                }
                if (!is_red(sibling->right)) {
                    if (sibling->left != nullptr) {
                        sibling->left->red = false;
                    }
                    sibling->red = true;
                    this->rotate_right(sibling);
                    sibling = parent->right;
                }
                sibling->red = parent->red;
                parent->red = false;
                if (sibling->right != nullptr) {
                    sibling->right->red = false;
                }
                this->rotate_left(parent);
                node = this->root_;
            } else {
                auto* sibling = parent->left;
                if (is_red(sibling)) {
                    sibling->red = false;
                    parent->red = true;
                    this->rotate_right(parent);
                    sibling = parent->left;
                }
                if (sibling == nullptr) {
                    node = parent;
                    parent = node->parent;
                    continue;
                }
                if (!is_red(sibling->left) && !is_red(sibling->right)) {
                    sibling->red = true;
                    node = parent;
                    parent = node->parent;
                    continue;
                }
                if (!is_red(sibling->left)) {
                    if (sibling->right != nullptr) {
                        sibling->right->red = false;
                    }
                    sibling->red = true;
                    this->rotate_left(sibling);
                    sibling = parent->left;
                }
                sibling->red = parent->red;
                parent->red = false;
                if (sibling->left != nullptr) {
                    sibling->left->red = false;
                }
                this->rotate_right(parent);
                node = this->root_;
            }
        }
        if (node != nullptr) {
            node->red = false;
        }
    }

    u32 validate_node(const RbNode* node, const RbNode* parent, bool& has_previous, Key& previous, usize& count) const {
        if (node == nullptr) {
            return 1;
        }
        if (node->parent != parent) {
            return 0;
        }
        if (node->red) {
            if (is_red(node->left) || is_red(node->right)) {
                return 0;
            }
        }
        const auto left_height = this->validate_node(node->left, node, has_previous, previous, count);
        if (left_height == 0) {
            return 0;
        }
        const auto key = KeyPolicy::key(this->value_of(const_cast<RbNode*>(node)));
        if (has_previous) {
            if (!(previous < key)) {
                return 0;
            }
        }
        previous = key;
        has_previous = true;
        ++count;
        const auto right_height = this->validate_node(node->right, node, has_previous, previous, count);
        if (right_height == 0 || left_height != right_height) {
            return 0;
        }
        return left_height + (node->red ? 0U : 1U);
    }

    RbNode* root_ = nullptr;
    usize size_ = 0;
};

}  // namespace lib
