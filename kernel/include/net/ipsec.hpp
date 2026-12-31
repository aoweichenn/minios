#pragma once

#include <lib/types.hpp>

namespace net {

struct SkBuff;

// MiniOS /proc/net/xfrm_state 文本配置：每行 add/del/flush，成功返回 0，失败返回负 errno。
i64 ipsec_apply_config_text(const char* text, usize length);
usize ipsec_format_status(char* out, usize capacity);
void ipsec_reset_all();
usize ipsec_sa_count();

// IPv6 传输/隧道模式：无策略时出站按目的地址匹配首个 SA，有策略时按首个匹配的 SPD 动作处理。
[[nodiscard]] bool ipsec_outbound_prepare(const u8 src[16], const u8 dst[16], u8 upper_protocol, SkBuff* skb,
                                          u8& wire_protocol, bool& drop, u8 outer_source[16], u8 outer_destination[16]);
[[nodiscard]] bool ipsec_outbound_finish_ah(const void* ipv6_header, SkBuff* skb);
[[nodiscard]] bool ipsec_inbound_ah(SkBuff*& skb, u8& next_header, const u8* ipv6_header);
[[nodiscard]] bool ipsec_inbound_esp(SkBuff*& skb, u8& next_header);
[[nodiscard]] bool ipsec_inbound_policy_allows(const u8 src[16], const u8 dst[16], u8 upper_protocol,
                                               const u8* upper_header, usize upper_length, bool decapsulated,
                                               u8 applied_protocol);

}  // namespace net
