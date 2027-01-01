#pragma once

#include <lib/receive_copy.hpp>
#include <lib/types.hpp>

namespace fs {
struct File;
}

namespace sched {
struct WaitQueueHead;
}

namespace net {
struct IpsecMappingEvent;
struct IpsecPolicySnapshot;
struct IpsecStateSnapshot;
}  // namespace net

namespace net::netlink_xfrm {

constexpr u16 MINIOS_NET_NETLINK_XFRM_FAMILY = 16;
constexpr u16 MINIOS_NET_NETLINK_XFRM_PROTOCOL = 6;
constexpr u32 MINIOS_NET_NETLINK_XFRM_GROUP_ACQUIRE = 1;
constexpr u32 MINIOS_NET_NETLINK_XFRM_GROUP_EXPIRE = 2;
constexpr u32 MINIOS_NET_NETLINK_XFRM_GROUP_AEVENTS = 1U << 4;
constexpr u32 MINIOS_NET_NETLINK_XFRM_GROUP_MIGRATE = 1U << 6;
constexpr u32 MINIOS_NET_NETLINK_XFRM_GROUP_MAPPING = 1U << 7;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_RTHR = 1U << 0;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_RVAL = 1U << 1;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_LVAL = 1U << 2;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_ETHR = 1U << 3;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_CR = 1U << 4;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_CE = 1U << 5;
constexpr u32 MINIOS_NET_NETLINK_XFRM_AE_CU = 1U << 6;
constexpr u32 MINIOS_NET_NETLINK_XFRM_SOCK_RAW = 3;
constexpr u32 MINIOS_NET_NETLINK_XFRM_SOCK_DGRAM = 2;
constexpr isize MINIOS_NET_NETLINK_XFRM_RECEIVE_RETRY = -2;
constexpr isize MINIOS_NET_NETLINK_XFRM_RECEIVE_FAULT = -3;
constexpr isize MINIOS_NET_NETLINK_XFRM_RECEIVE_INTERRUPTED = -4;

using ReceiveCopy = lib::ReceiveCopy;

[[nodiscard]] fs::File* create(usize protocol);
[[nodiscard]] bool is(const fs::File& file);
[[nodiscard]] i64 bind(fs::File& file, u32 pid, u32 groups);
[[nodiscard]] bool local_address(fs::File& file, u32& pid, u32& groups);
[[nodiscard]] i64 send(fs::File& file, const void* data, usize length, u32 destination_pid, u32 destination_groups);
[[nodiscard]] isize receive_into(fs::File& file, vaddr_t dst, usize length, ReceiveCopy copy, bool nonblocking);
[[nodiscard]] u32 poll(fs::File& file, sched::WaitQueueHead** out_wq);
[[nodiscard]] bool notify_acquire(const IpsecPolicySnapshot& policy);
[[nodiscard]] bool notify_expire(const IpsecStateSnapshot& state, bool hard);
[[nodiscard]] bool notify_policy_expire(const IpsecPolicySnapshot& policy, usize slot, bool hard);
[[nodiscard]] bool notify_aevent(const IpsecStateSnapshot& state, u32 flags);
[[nodiscard]] bool notify_mapping(const IpsecMappingEvent& event);

}  // namespace net::netlink_xfrm
