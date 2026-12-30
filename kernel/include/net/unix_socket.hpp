#pragma once

#include <fs/vfs.hpp>
#include <lib/types.hpp>
#include <net/net.hpp>

namespace net::unix_socket {

constexpr usize MINIOS_NET_UNIX_SOCKET_PATH_BYTES = 108;
constexpr i32 MINIOS_NET_UNIX_SOCKET_BACKLOG_LIMIT = 4096;
constexpr u8 MINIOS_NET_UNIX_SOCKET_FAMILY = 1;

enum class Error : i32 {
    MINIOS_NET_UNIX_ERROR_NONE = 0,
    MINIOS_NET_UNIX_ERROR_INVALID = -22,
    MINIOS_NET_UNIX_ERROR_ACCESS = -13,
    MINIOS_NET_UNIX_ERROR_MISSING = -2,
    MINIOS_NET_UNIX_ERROR_EXISTS = -17,
    MINIOS_NET_UNIX_ERROR_NOT_DIRECTORY = -20,
    MINIOS_NET_UNIX_ERROR_NAME_TOO_LONG = -36,
    MINIOS_NET_UNIX_ERROR_IO = -5,
    MINIOS_NET_UNIX_ERROR_NOT_CONNECTED = -107,
    MINIOS_NET_UNIX_ERROR_REFUSED = -111,
    MINIOS_NET_UNIX_ERROR_AGAIN = -11,
    MINIOS_NET_UNIX_ERROR_ALREADY = -114,
    MINIOS_NET_UNIX_ERROR_IS_CONNECTED = -106,
    MINIOS_NET_UNIX_ERROR_ADDRESS_IN_USE = -98,
    MINIOS_NET_UNIX_ERROR_NOT_SOCKET = -88,
    MINIOS_NET_UNIX_ERROR_UNSUPPORTED = -95,
    MINIOS_NET_UNIX_ERROR_NO_BUFFER = -105,
    MINIOS_NET_UNIX_ERROR_PIPE = -32,
    MINIOS_NET_UNIX_ERROR_CANCELED = -125,
    MINIOS_NET_UNIX_ERROR_LOOP = -40,
    MINIOS_NET_UNIX_ERROR_READ_ONLY = -30,
    MINIOS_NET_UNIX_ERROR_NOT_EMPTY = -39,
};

struct Info {
    i32 type = MINIOS_NET_SOCKET_STREAM_TYPE;
    bool listening = false;
    bool connecting = false;
    bool connected = false;
    bool reuse = false;
    SocketError error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
};

// 仅实现 AF_UNIX 的 SOCK_STREAM 路径名套接字，供进程间控制通道与 coredump 套接字使用。
// 每次调用持有调用者传入的 File 引用；可能阻塞的等待在内部等待队列上完成，不持有文件表锁。
[[nodiscard]] bool is_unix(const fs::File& file);
[[nodiscard]] fs::File* create_stream();
[[nodiscard]] Error bind(fs::File& file, const char* path, usize path_length);
[[nodiscard]] Error connect(fs::File& file, const char* path, usize path_length);
[[nodiscard]] Error listen(fs::File& file, i32 backlog);
[[nodiscard]] AcceptStatus accept(fs::File& listener, bool nonblocking, fs::File*& result);
[[nodiscard]] Info info(fs::File& file);
[[nodiscard]] SocketError take_error(fs::File& file);
void set_reuse_address(fs::File& file, bool enabled);
[[nodiscard]] isize send(fs::File& file, const void* buffer, usize length);
[[nodiscard]] isize receive_into(fs::File& file, vaddr_t dst, usize length, ReceiveCopy copy, bool nonblocking);
[[nodiscard]] isize receive(fs::File& file, void* buffer, usize length, bool nonblocking);
[[nodiscard]] bool wait_writable(fs::File& file);
[[nodiscard]] bool shutdown(fs::File& file, bool read_end, bool write_end);
[[nodiscard]] u32 poll(fs::File& file, sched::WaitQueueHead** out_wq);
[[nodiscard]] bool write_all(fs::File& file, const void* buffer, usize length);
[[nodiscard]] bool read_exact(fs::File& file, void* buffer, usize length);
[[nodiscard]] bool wait_peer_close(fs::File& file, u64 timeout_ticks);
[[nodiscard]] usize local_path(fs::File& file, char* out, usize capacity);

}  // namespace net::unix_socket
