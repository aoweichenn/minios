#pragma once

#include <lib/types.hpp>

namespace drivers::uart {

void init();
void putc(char c);
void puts(const char* s);
i32 getc();  // Non-blocking: returns -1 if RX FIFO is empty

}  // namespace drivers::uart
