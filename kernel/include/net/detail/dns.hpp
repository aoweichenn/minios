#pragma once
#include <lib/types.hpp>
namespace net::dns {
constexpr usize MINIOS_NET_DNS_LABEL_LIMIT = 63;

// 借用一份 UDP 响应，只取首个 IN A，失败不改 address。线性扫描，无堆分配，无共享状态。
// 调用方负责来源匹配。本函数不展开压缩指针，也不做域名认证。
[[nodiscard]] bool read_address(const u8* data, usize size, u16 expected, u32& address);
}  // namespace net::dns
