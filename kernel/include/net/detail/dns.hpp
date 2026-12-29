#pragma once
#include <lib/types.hpp>
namespace net::dns {
constexpr usize MINIOS_NET_DNS_LABEL_LIMIT = 63;

// 最长 253 字节正文，可带根节点的点和一个 C 字符串终止符。
constexpr usize MINIOS_NET_DNS_HOST_BYTES = 255;
// 输入为已终止的文本。按主机名规则逐字符检查，限长，无分配。
[[nodiscard]] bool valid_hostname(const char* host);

// 借用一份 UDP 响应，只取首个 IN A，失败不改 address。线性扫描，无堆分配，无共享状态。
// 调用方负责来源匹配。本函数不展开压缩指针，也不做域名认证。
[[nodiscard]] bool read_address(const u8* data, usize size, u16 expected, u32& address);
}  // namespace net::dns
