#pragma once

#include <fs/vfs.hpp>

namespace fs {

// Epoll event flags (matching Linux uapi/linux/eventpoll.h)
constexpr u32 EPOLLIN = POLLIN;
constexpr u32 EPOLLOUT = POLLOUT;
constexpr u32 EPOLLERR = POLLERR;
constexpr u32 EPOLLHUP = POLLHUP;
constexpr u32 EPOLLET = 1U << 31; // Edge-Triggered mode

constexpr int EPOLL_CTL_ADD = 1;
constexpr int EPOLL_CTL_DEL = 2;
constexpr int EPOLL_CTL_MOD = 3;

struct EpollEvent {
    u32 events = 0;
    u64 data = 0;
};

// Create an epoll instance (itself a VFS File*!)
File *epoll_create();

// Register / modify / remove a monitored VFS File* (Pipe, TCP Socket, UDP
// Socket, etc.)
bool epoll_ctl(File *ep_file, int op, File *target_file, const EpollEvent *ev);

// Wait for ready events in O(ready) time via callback-populated ready_list.
// timeout_ticks == 0 => non-blocking poll; timeout_ticks < 0 => wait
// indefinitely.
isize epoll_wait(File *ep_file, EpollEvent *out_events, usize max_events,
                 i64 timeout_ticks = -1);

// Zero-copy Page Cache -> Socket transfer (analogous to Linux sys_sendfile)
isize sendfile(File *out_sock, File *in_file, u64 *offset, usize count);

// Phase 8 verification suite: Pipe LT vs ET + epoll multi-client TCP server +
// sendfile zero-copy
void run_phase8_selftests();

} // namespace fs
