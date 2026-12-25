#pragma once

#include <lib/types.hpp>

// Freestanding placement new / delete declarations
inline void* operator new(usize, void* ptr) noexcept {
    return ptr;
}
inline void* operator new[](usize, void* ptr) noexcept {
    return ptr;
}
inline void operator delete(void*, void*) noexcept {}
inline void operator delete[](void*, void*) noexcept {}
