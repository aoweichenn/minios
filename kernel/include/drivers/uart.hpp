#pragma once

#include <lib/types.hpp>

namespace drivers::uart {

void init();
void enable_rx_irq();  // Enable NS16550A RX interrupt via PLIC -> 1024 B RX ring
                       // buffer
void on_irq();         // Called by PLIC IRQ_UART0 handler to drain hardware FIFO into
                       // ring buffer
// 持有期间把一条输出连续写入 UART。关本核中断且不分配，不可嵌套或阻塞调度。
class Output {
public:
    Output();
    ~Output();
    Output(const Output&) = delete;
    Output& operator=(const Output&) = delete;
    void emit(char c) const;

private:
    bool irq_;
};
void putc(char c);
void puts(const char* s);
// 非阻塞取出当前可读字节，最多 capacity 字节。调用方提供有效的内核缓冲区。
usize read(char* out, usize capacity);
i32 getc();  // Non-blocking: returns -1 if RX buffer & FIFO are both empty

}  // namespace drivers::uart
