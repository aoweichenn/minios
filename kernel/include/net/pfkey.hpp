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

namespace net::pfkey {

constexpr u16 MINIOS_NET_PFKEY_SOCKET_FAMILY = 15;
constexpr u16 MINIOS_NET_PFKEY_SOCKET_PROTOCOL = 2;
constexpr u32 MINIOS_NET_PFKEY_SOCKET_RAW_TYPE = 3;
constexpr isize MINIOS_NET_PFKEY_RECEIVE_RETRY_RESULT = -2;
constexpr isize MINIOS_NET_PFKEY_RECEIVE_FAULT_RESULT = -3;
constexpr isize MINIOS_NET_PFKEY_RECEIVE_INTERRUPTED_RESULT = -4;

using ReceiveCopy = lib::ReceiveCopy;

[[nodiscard]] fs::File* create(usize protocol, i64& error);
[[nodiscard]] bool is(const fs::File& file);
[[nodiscard]] i64 send(fs::File& file, const void* data, usize length);
[[nodiscard]] isize receive_into(fs::File& file, vaddr_t dst, usize length, ReceiveCopy copy, bool nonblocking);
[[nodiscard]] u32 poll(fs::File& file, sched::WaitQueueHead** out_wq);
[[nodiscard]] bool notify_acquire(const IpsecPolicySnapshot& policy);
[[nodiscard]] bool notify_expire(const IpsecStateSnapshot& state, bool hard);
[[nodiscard]] bool notify_policy_expire(const IpsecPolicySnapshot& policy, usize slot, bool hard);
[[nodiscard]] bool notify_mapping(const IpsecMappingEvent& event);

}  // namespace net::pfkey
