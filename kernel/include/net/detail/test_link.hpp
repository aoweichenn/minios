#pragma once
#ifdef MINIOS_INIT_BOOT_TESTS_ENABLED
#include <fs/vfs.hpp>

namespace net::detail {
// 启动探针只借用已监听的文件，不持有套接字内部指针。队列满与分配失败分别报告。
enum class EnqueueResult : u8 {
    MINIOS_NET_TEST_CHILD_ACCEPTED,
    MINIOS_NET_TEST_QUEUE_FULL,
    MINIOS_NET_TEST_OUT_OF_MEMORY,
};
[[nodiscard]] i32 listen_limit(fs::File& file);
[[nodiscard]] EnqueueResult simulate_connection(fs::File& file);
// 单次丢包与逆序发送仅用于已建立的回环连接。模拟发送不修改调用者的缓冲区。
void drop_next_data_segment();
// 未注册的内存套接字校验控制段及清理，不调用网卡或发送报文。
[[nodiscard]] bool check_control_segments();
[[nodiscard]] u64 final_ack_count();
[[nodiscard]] bool retransmit_pending(fs::File& file);
[[nodiscard]] bool send_reversed_pair(fs::File& file);
}  // namespace net::detail
#endif
