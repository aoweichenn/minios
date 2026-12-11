#pragma once

#include "lib/types.hpp"

extern "C" {

void* memset(void* dst, int value, usize count);
void* memcpy(void* dst, const void* src, usize count);
void* memmove(void* dst, const void* src, usize count);
int memcmp(const void* lhs, const void* rhs, usize count);
usize strlen(const char* s);
int strcmp(const char* a, const char* b);
int strncmp(const char* a, const char* b, usize n);
char* strncpy(char* dst, const char* src, usize n);

}  // extern "C"
