#pragma once

#include <lib/types.hpp>

extern "C" {

void* memset(void* dst, i32 value, usize count);
void* memcpy(void* dst, const void* src, usize count);
void* memmove(void* dst, const void* src, usize count);
i32 memcmp(const void* lhs, const void* rhs, usize count);
usize strlen(const char* s);
i32 strcmp(const char* a, const char* b);
i32 strncmp(const char* a, const char* b, usize n);
char* strncpy(char* dst, const char* src, usize n);

}  // extern "C"
