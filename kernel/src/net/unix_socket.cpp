#include <abi/limits.hpp>
#include <arch/timer.hpp>
#include <fs/pipe.hpp>
#include <fs/vfs.hpp>
#include <lib/atomic.hpp>
#include <lib/list.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <net/detail/receive.hpp>
#include <net/unix_socket.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace net::unix_socket {
namespace {

using namespace net;

constexpr usize MINIOS_NET_UNIX_SOCKET_RX_BYTES = 32768;
constexpr u32 MINIOS_NET_UNIX_SOCKET_REF_INITIAL = 1;
constexpr u32 MINIOS_NET_UNIX_SOCKET_CONNECTION_REF_INITIAL = 2;
constexpr u8 MINIOS_NET_UNIX_SOCKET_SIDE_FIRST = 0;
constexpr u8 MINIOS_NET_UNIX_SOCKET_SIDE_SECOND = 1;
constexpr usize MINIOS_NET_UNIX_SOCKET_PATH_STORAGE = MINIOS_NET_UNIX_SOCKET_PATH_BYTES + 1;
constexpr i32 MINIOS_NET_UNIX_SOCKET_BACKLOG_MINIMUM = 1;
constexpr u64 MINIOS_NET_UNIX_SOCKET_POLL_TICKS = 1;
constexpr u32 MINIOS_NET_UNIX_SOCKET_IO_EVENTS = fs::MINIOS_FS_POLL_IN_MASK | fs::MINIOS_FS_POLL_OUT_MASK |
                                                 fs::MINIOS_FS_POLL_HUP_MASK | fs::MINIOS_FS_POLL_ERR_MASK;

void destroy_chars(char* value) {
    delete[] value;
}

using StreamBuffer = detail::ReceiveRing<MINIOS_NET_UNIX_SOCKET_RX_BYTES>;

struct UnixSocket;
struct UnixConnection;

struct UnixSocket {
    lib::Atomic<u32> refs{MINIOS_NET_UNIX_SOCKET_REF_INITIAL};
    sync::IrqSpinLock lock;
    sched::WaitQueueHead poll_wq;
    lib::ListHead accept_queue{};
    lib::ListHead accept_link{};
    i32 backlog = 0;
    usize pending = 0;
    bool bound = false;
    bool listening = false;
    bool connected = false;
    bool connecting = false;
    bool reuse = false;
    fs::Inode* bound_inode = nullptr;
    char path[MINIOS_NET_UNIX_SOCKET_PATH_STORAGE]{};
    usize path_length = 0;
    UnixConnection* connection = nullptr;
    u8 side = MINIOS_NET_UNIX_SOCKET_SIDE_FIRST;
    SocketError error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;

    UnixSocket() {
        this->accept_queue.init();
        this->accept_link.init();
        this->poll_wq.init("unix");
    }
};

struct UnixConnection {
    lib::Atomic<u32> refs{MINIOS_NET_UNIX_SOCKET_CONNECTION_REF_INITIAL};
    sync::IrqSpinLock lock;
    sched::WaitQueueHead wq[2];
    StreamBuffer rx[2];
    bool read_shutdown[2]{};
    bool write_shutdown[2]{};
    bool peer_closed[2]{};
    bool closed[2]{};

    UnixConnection() {
        this->wq[MINIOS_NET_UNIX_SOCKET_SIDE_FIRST].init("unix");
        this->wq[MINIOS_NET_UNIX_SOCKET_SIDE_SECOND].init("unix");
    }
};

struct Endpoint {
    UnixConnection* connection = nullptr;
    u8 side = MINIOS_NET_UNIX_SOCKET_SIDE_FIRST;
};

void socket_get(UnixSocket* socket) {
    if (socket) {
        socket->refs.fetch_add(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELAXED_ORDER);
    }
}

void connection_put(UnixConnection* connection);

void socket_destroy(UnixSocket* socket) {
    if (!socket) {
        return;
    }
    if (socket->bound_inode) {
        auto* const inode = socket->bound_inode;
        socket->bound_inode = nullptr;
        {
            sync::IrqLockGuard guard(inode->socket_lock);
            if (inode->unix_socket == socket) {
                inode->unix_socket = nullptr;
            }
        }
        fs::inode_put_ref(inode);
    }
    connection_put(socket->connection);
    delete socket;
}

void socket_put(UnixSocket* socket) {
    if (!socket) {
        return;
    }
    const auto previous = socket->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        socket_destroy(socket);
    }
}

void connection_put(UnixConnection* connection) {
    if (!connection) {
        return;
    }
    const auto previous = connection->refs.fetch_sub(1, lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQ_REL_ORDER);
    if (previous == 1) {
        delete connection;
    }
}

Endpoint endpoint_of(UnixSocket& socket) {
    Endpoint endpoint{};
    sync::IrqLockGuard guard(socket.lock);
    endpoint.connection = socket.connection;
    endpoint.side = socket.side;
    return endpoint;
}

bool absolute_path(const char* path, usize length, char* out, usize capacity) {
    if (!path || !out) {
        return false;
    }
    if (!capacity || !length) {
        return false;
    }
    if (length >= MINIOS_NET_UNIX_SOCKET_PATH_BYTES) {
        return false;
    }
    if (path[0] == '\0') {
        return false;
    }
    if (path[0] == '/') {
        if (length + 1 > capacity) {
            return false;
        }
        memcpy(out, path, length);
        out[length] = '\0';
        return true;
    }
    const auto* const task = sched::current();
    const char* cwd = "/";
    if (task && task->process) {
        if (task->process->fs->cwd[0]) {
            cwd = task->process->fs->cwd;
        }
    }
    const auto cwd_length = strlen(cwd);
    const auto separator = cwd_length && cwd[cwd_length - 1] == '/' ? 0 : 1;
    if (cwd_length + separator + length + 1 > capacity) {
        return false;
    }
    memcpy(out, cwd, cwd_length);
    usize used = cwd_length;
    if (separator) {
        out[used++] = '/';
    }
    memcpy(out + used, path, length);
    out[used + length] = '\0';
    return true;
}

Error map_file_error(fs::FileError error) {
    using enum fs::FileError;
    switch (error) {
        case MINIOS_FS_ERROR_NONE_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_NONE;
        }
        case MINIOS_FS_ERROR_MISSING_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_MISSING;
        }
        case MINIOS_FS_ERROR_EXISTS_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_EXISTS;
        }
        case MINIOS_FS_ERROR_NOT_DIRECTORY_CODE:
        case MINIOS_FS_ERROR_DIRECTORY_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_NOT_DIRECTORY;
        }
        case MINIOS_FS_ERROR_NAME_LENGTH_CODE:
        case MINIOS_FS_ERROR_ARGUMENT_TOO_LONG_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_NAME_TOO_LONG;
        }
        case MINIOS_FS_ERROR_PERMISSION_CODE:
        case MINIOS_FS_ERROR_ACCESS_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_ACCESS;
        }
        case MINIOS_FS_ERROR_READ_ONLY_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_READ_ONLY;
        }
        case MINIOS_FS_ERROR_NOT_EMPTY_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_NOT_EMPTY;
        }
        case MINIOS_FS_ERROR_MEMORY_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_NO_BUFFER;
        }
        case MINIOS_FS_ERROR_INVALID_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_INVALID;
        }
        case MINIOS_FS_ERROR_UNSUPPORTED_CODE: {
            return Error::MINIOS_NET_UNIX_ERROR_UNSUPPORTED;
        }
        default: {
            return Error::MINIOS_NET_UNIX_ERROR_IO;
        }
    }
}

bool copy_bytes(vaddr_t dst, const void* data, usize count) {
    memcpy(reinterpret_cast<void*>(dst), data, count);
    return true;
}

bool can_write_locked(const UnixConnection& connection, u8 side) {
    const auto peer = side == MINIOS_NET_UNIX_SOCKET_SIDE_FIRST ? MINIOS_NET_UNIX_SOCKET_SIDE_SECOND
                                                                : MINIOS_NET_UNIX_SOCKET_SIDE_FIRST;
    if (connection.write_shutdown[side] || connection.closed[side]) {
        return false;
    }
    if (connection.closed[peer] || connection.write_shutdown[peer]) {
        return false;
    }
    if (connection.peer_closed[side]) {
        return false;
    }
    return connection.rx[peer].space() > 0;
}

bool can_read_locked(const UnixConnection& connection, u8 side) {
    if (connection.rx[side].size() > 0) {
        return true;
    }
    const auto peer = side == MINIOS_NET_UNIX_SOCKET_SIDE_FIRST ? MINIOS_NET_UNIX_SOCKET_SIDE_SECOND
                                                                : MINIOS_NET_UNIX_SOCKET_SIDE_FIRST;
    return connection.read_shutdown[side] || connection.closed[side] || connection.peer_closed[side] ||
           connection.closed[peer] || connection.write_shutdown[peer];
}

void wake_side(UnixConnection& connection, u8 side, u32 events) {
    connection.wq[side].wake_all(events);
}

void close_socket(UnixSocket* socket) {
    if (!socket) {
        return;
    }
    Endpoint endpoint = endpoint_of(*socket);
    fs::Inode* inode = nullptr;
    {
        sync::IrqLockGuard guard(socket->lock);
        socket->listening = false;
        if (socket->bound_inode) {
            inode = socket->bound_inode;
            socket->bound_inode = nullptr;
        }
        while (!socket->accept_queue.empty()) {
            auto* const node = socket->accept_queue.pop_front();
            auto* const child = lib::container_of(node, &UnixSocket::accept_link);
            if (socket->pending) {
                --socket->pending;
            }
            socket_put(child);
        }
    }
    if (inode) {
        {
            sync::IrqLockGuard guard(inode->socket_lock);
            if (inode->unix_socket == socket) {
                inode->unix_socket = nullptr;
            }
        }
        fs::inode_put_ref(inode);
    }
    socket->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    if (endpoint.connection) {
        auto& connection = *endpoint.connection;
        {
            sync::IrqLockGuard guard(connection.lock);
            connection.closed[endpoint.side] = true;
            connection.write_shutdown[endpoint.side] = true;
            connection.peer_closed[endpoint.side ^ 1] = true;
        }
        wake_side(connection, MINIOS_NET_UNIX_SOCKET_SIDE_FIRST, MINIOS_NET_UNIX_SOCKET_IO_EVENTS);
        wake_side(connection, MINIOS_NET_UNIX_SOCKET_SIDE_SECOND, MINIOS_NET_UNIX_SOCKET_IO_EVENTS);
    }
}

isize unix_fops_read(fs::File* file, void* buffer, usize length) {
    if (!file || !buffer) {
        return 0;
    }
    if (!length) {
        return 0;
    }
    return receive(*file, buffer, length, (file->flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK) != 0);
}

isize unix_fops_write(fs::File* file, const void* buffer, usize length) {
    if (!file) {
        return -1;
    }
    if (!length) {
        return 0;
    }
    return write_all(*file, buffer, length) ? static_cast<isize>(length) : -1;
}

u32 unix_fops_poll(fs::File* file, sched::WaitQueueHead** out_wq) {
    if (!file) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    return poll(*file, out_wq);
}

void unix_fops_close(fs::File* file) {
    if (!file || !file->priv) {
        return;
    }
    auto* const socket = static_cast<UnixSocket*>(file->priv);
    file->priv = nullptr;
    close_socket(socket);
    socket_put(socket);
}

const fs::FileOps MINIOS_NET_UNIX_SOCKET_FILE_OPS = {
    .read = unix_fops_read,
    .write = unix_fops_write,
    .poll = unix_fops_poll,
    .sync = nullptr,
    .close = unix_fops_close,
};

UnixSocket* allocate_socket() {
    auto* const socket = new UnixSocket();
    if (!socket) {
        return nullptr;
    }
    return socket;
}

fs::File* wrap_socket(UnixSocket* socket) {
    auto* const file =
        fs::create_anon_file(fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE, &MINIOS_NET_UNIX_SOCKET_FILE_OPS, socket);
    if (!file) {
        socket_put(socket);
        return nullptr;
    }
    return file;
}

}  // namespace

bool is_unix(const fs::File& file) {
    return file.fops == &MINIOS_NET_UNIX_SOCKET_FILE_OPS;
}

fs::File* create_stream() {
    auto* const socket = allocate_socket();
    if (!socket) {
        return nullptr;
    }
    return wrap_socket(socket);
}

Error bind(fs::File& file, const char* path, usize path_length) {
    if (!is_unix(file)) {
        return Error::MINIOS_NET_UNIX_ERROR_NOT_SOCKET;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    if (!socket || !path) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    usize length = 0;
    while (length < path_length && path[length] != '\0') {
        ++length;
    }
    if (!length) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    if (length >= MINIOS_NET_UNIX_SOCKET_PATH_BYTES) {
        return Error::MINIOS_NET_UNIX_ERROR_NAME_TOO_LONG;
    }
    auto* const resolved = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
    if (!resolved) {
        return Error::MINIOS_NET_UNIX_ERROR_NO_BUFFER;
    }
    lib::ScopedOwner<char, destroy_chars> resolved_owner(resolved);
    if (!absolute_path(path, length, resolved, abi::MINIOS_ABI_FILE_PATH_BYTES)) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    {
        sync::IrqLockGuard guard(socket->lock);
        if (socket->bound || socket->connection) {
            return Error::MINIOS_NET_UNIX_ERROR_INVALID;
        }
        if (socket->listening) {
            return Error::MINIOS_NET_UNIX_ERROR_INVALID;
        }
    }
    fs::Inode* inode = nullptr;
    const auto created = fs::create_socket_node(resolved, inode);
    if (created != fs::FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return map_file_error(created);
    }
    if (!inode) {
        return Error::MINIOS_NET_UNIX_ERROR_IO;
    }
    bool conflict = false;
    {
        sync::IrqLockGuard guard(inode->socket_lock);
        if (inode->unix_socket) {
            conflict = true;
        } else {
            inode->unix_socket = socket;
        }
    }
    if (conflict) {
        fs::inode_put_ref(inode);
        return Error::MINIOS_NET_UNIX_ERROR_ADDRESS_IN_USE;
    }
    {
        sync::IrqLockGuard guard(socket->lock);
        socket->bound = true;
        socket->bound_inode = inode;
        socket->path_length =
            length < MINIOS_NET_UNIX_SOCKET_PATH_BYTES ? length : MINIOS_NET_UNIX_SOCKET_PATH_BYTES - 1;
        memcpy(socket->path, path, socket->path_length);
        socket->path[socket->path_length] = '\0';
    }
    return Error::MINIOS_NET_UNIX_ERROR_NONE;
}

Error listen(fs::File& file, i32 backlog) {
    if (!is_unix(file)) {
        return Error::MINIOS_NET_UNIX_ERROR_NOT_SOCKET;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    if (!socket) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    sync::IrqLockGuard guard(socket->lock);
    if (!socket->bound || socket->connection) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    if (socket->connecting) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    auto bounded = backlog;
    if (bounded <= 0) {
        bounded = MINIOS_NET_UNIX_SOCKET_BACKLOG_MINIMUM;
    }
    if (bounded > MINIOS_NET_UNIX_SOCKET_BACKLOG_LIMIT) {
        bounded = MINIOS_NET_UNIX_SOCKET_BACKLOG_LIMIT;
    }
    socket->backlog = bounded;
    socket->listening = true;
    return Error::MINIOS_NET_UNIX_ERROR_NONE;
}

Error connect(fs::File& file, const char* path, usize path_length) {
    if (!is_unix(file)) {
        return Error::MINIOS_NET_UNIX_ERROR_NOT_SOCKET;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    if (!socket || !path) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    usize length = 0;
    while (length < path_length && path[length] != '\0') {
        ++length;
    }
    if (!length) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    if (length >= MINIOS_NET_UNIX_SOCKET_PATH_BYTES) {
        return Error::MINIOS_NET_UNIX_ERROR_NAME_TOO_LONG;
    }
    auto* const resolved = new char[abi::MINIOS_ABI_FILE_PATH_BYTES];
    if (!resolved) {
        return Error::MINIOS_NET_UNIX_ERROR_NO_BUFFER;
    }
    lib::ScopedOwner<char, destroy_chars> resolved_owner(resolved);
    if (!absolute_path(path, length, resolved, abi::MINIOS_ABI_FILE_PATH_BYTES)) {
        return Error::MINIOS_NET_UNIX_ERROR_INVALID;
    }
    {
        sync::IrqLockGuard guard(socket->lock);
        if (socket->connection) {
            return Error::MINIOS_NET_UNIX_ERROR_IS_CONNECTED;
        }
        if (socket->connecting) {
            return Error::MINIOS_NET_UNIX_ERROR_ALREADY;
        }
        if (socket->listening) {
            return Error::MINIOS_NET_UNIX_ERROR_IS_CONNECTED;
        }
        socket->connecting = true;
    }
    fs::FileError lookup_error = fs::FileError::MINIOS_FS_ERROR_NONE_CODE;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(resolved, &lookup_error, true));
    UnixSocket* listener = nullptr;
    if (inode && inode->type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
        sync::IrqLockGuard guard(inode->socket_lock);
        listener = static_cast<UnixSocket*>(inode->unix_socket);
        socket_get(listener);
    }
    if (!listener) {
        sync::IrqLockGuard guard(socket->lock);
        socket->connecting = false;
        return Error::MINIOS_NET_UNIX_ERROR_REFUSED;
    }
    auto* const server = allocate_socket();
    auto* const connection = new UnixConnection();
    if (!server || !connection) {
        delete server;
        delete connection;
        socket_put(listener);
        sync::IrqLockGuard guard(socket->lock);
        socket->connecting = false;
        return Error::MINIOS_NET_UNIX_ERROR_NO_BUFFER;
    }
    bool enqueued = false;
    {
        sync::IrqLockGuard listener_guard(listener->lock);
        if (listener->listening && listener->pending < static_cast<usize>(listener->backlog)) {
            server->connection = connection;
            server->side = MINIOS_NET_UNIX_SOCKET_SIDE_SECOND;
            server->connected = true;
            server->accept_link.init();
            listener->accept_queue.push_back(&server->accept_link);
            ++listener->pending;
            enqueued = true;
        }
    }
    if (!enqueued) {
        delete server;
        delete connection;
        socket_put(listener);
        sync::IrqLockGuard guard(socket->lock);
        socket->connecting = false;
        return Error::MINIOS_NET_UNIX_ERROR_REFUSED;
    }
    {
        sync::IrqLockGuard guard(socket->lock);
        socket->connection = connection;
        socket->side = MINIOS_NET_UNIX_SOCKET_SIDE_FIRST;
        socket->connecting = false;
        socket->connected = true;
    }
    listener->poll_wq.wake_all(fs::MINIOS_FS_POLL_IN_MASK);
    socket_put(listener);
    return Error::MINIOS_NET_UNIX_ERROR_NONE;
}

AcceptStatus accept(fs::File& listener_file, bool nonblocking, fs::File*& result) {
    result = nullptr;
    if (!is_unix(listener_file)) {
        return AcceptStatus::MINIOS_NET_ACCEPT_INVALID_STATUS;
    }
    auto* const listener = static_cast<UnixSocket*>(listener_file.priv);
    if (!listener) {
        return AcceptStatus::MINIOS_NET_ACCEPT_INVALID_STATUS;
    }
    for (;;) {
        UnixSocket* child = nullptr;
        {
            sync::IrqLockGuard guard(listener->lock);
            if (!listener->listening) {
                return AcceptStatus::MINIOS_NET_ACCEPT_INVALID_STATUS;
            }
            if (!listener->accept_queue.empty()) {
                auto* const node = listener->accept_queue.pop_front();
                child = lib::container_of(node, &UnixSocket::accept_link);
                if (listener->pending) {
                    --listener->pending;
                }
            }
        }
        if (child) {
            auto* const file = wrap_socket(child);
            if (!file) {
                return AcceptStatus::MINIOS_NET_ACCEPT_NOMEMORY_STATUS;
            }
            result = file;
            return AcceptStatus::MINIOS_NET_ACCEPT_READY_STATUS;
        }
        if (nonblocking) {
            return AcceptStatus::MINIOS_NET_ACCEPT_AGAIN_STATUS;
        }
        const auto ready = sched::wait_for_io(listener->poll_wq, [&]() {
            sync::IrqLockGuard guard(listener->lock);
            return !listener->listening || !listener->accept_queue.empty();
        });
        if (!ready) {
            return AcceptStatus::MINIOS_NET_ACCEPT_INTERRUPTED_STATUS;
        }
    }
}

Info info(fs::File& file) {
    Info result{};
    if (!is_unix(file) || !file.priv) {
        return result;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    sync::IrqLockGuard guard(socket->lock);
    result.listening = socket->listening;
    result.connecting = socket->connecting;
    result.connected = socket->connected;
    result.reuse = socket->reuse;
    result.error = socket->error;
    return result;
}

SocketError take_error(fs::File& file) {
    if (!is_unix(file) || !file.priv) {
        return SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    sync::IrqLockGuard guard(socket->lock);
    const auto error = socket->error;
    socket->error = SocketError::MINIOS_NET_SOCKET_ERROR_NONE;
    return error;
}

void set_reuse_address(fs::File& file, bool enabled) {
    if (!is_unix(file) || !file.priv) {
        return;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    sync::IrqLockGuard guard(socket->lock);
    socket->reuse = enabled;
}

isize send(fs::File& file, const void* buffer, usize length) {
    if (!is_unix(file) || !file.priv) {
        return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_NOT_SOCKET);
    }
    if (!length) {
        return 0;
    }
    if (!buffer) {
        return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_INVALID);
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    const auto endpoint = endpoint_of(*socket);
    if (!endpoint.connection) {
        return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_NOT_CONNECTED);
    }
    auto& connection = *endpoint.connection;
    usize written = 0;
    bool wake_reader = false;
    {
        sync::IrqLockGuard guard(connection.lock);
        if (!can_write_locked(connection, endpoint.side)) {
            if (connection.write_shutdown[endpoint.side] || connection.closed[endpoint.side]) {
                return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_PIPE);
            }
            if (connection.closed[endpoint.side ^ 1] || connection.write_shutdown[endpoint.side ^ 1]) {
                return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_PIPE);
            }
            if (connection.peer_closed[endpoint.side]) {
                return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_PIPE);
            }
            return 0;
        }
        written = connection.rx[endpoint.side ^ 1].write(static_cast<const u8*>(buffer), length);
        wake_reader = written > 0;
    }
    if (wake_reader) {
        wake_side(connection, endpoint.side ^ 1, fs::MINIOS_FS_POLL_IN_MASK);
    }
    return static_cast<isize>(written);
}

isize receive_into(fs::File& file, vaddr_t dst, usize length, ReceiveCopy copy, bool nonblocking) {
    if (!is_unix(file) || !file.priv) {
        return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_NOT_SOCKET);
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    const auto endpoint = endpoint_of(*socket);
    if (!endpoint.connection) {
        return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_NOT_CONNECTED);
    }
    if (!length) {
        return 0;
    }
    auto& connection = *endpoint.connection;
    for (;;) {
        usize got = 0;
        bool wake_writer = false;
        {
            sync::IrqLockGuard guard(connection.lock);
            if (connection.rx[endpoint.side].size() > 0) {
                if (!connection.rx[endpoint.side].consume(dst, length, copy, got)) {
                    return MINIOS_NET_RECEIVE_FAULT_RESULT;
                }
                wake_writer = connection.rx[endpoint.side ^ 1].space() > 0;
            } else if (can_read_locked(connection, endpoint.side)) {
                return 0;
            } else if (nonblocking) {
                return MINIOS_NET_RECEIVE_RETRY_RESULT;
            }
        }
        if (got > 0) {
            if (wake_writer) {
                wake_side(connection, endpoint.side ^ 1, fs::MINIOS_FS_POLL_OUT_MASK);
            }
            return static_cast<isize>(got);
        }
        const auto ready = sched::wait_for_io(connection.wq[endpoint.side], [&]() {
            sync::IrqLockGuard guard(connection.lock);
            return can_read_locked(connection, endpoint.side);
        });
        if (!ready) {
            return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_CANCELED);
        }
    }
}

isize receive(fs::File& file, void* buffer, usize length, bool nonblocking) {
    if (!length) {
        return 0;
    }
    if (!buffer) {
        return static_cast<isize>(Error::MINIOS_NET_UNIX_ERROR_INVALID);
    }
    return receive_into(file, reinterpret_cast<vaddr_t>(buffer), length, copy_bytes, nonblocking);
}

bool wait_writable(fs::File& file) {
    if (!is_unix(file) || !file.priv) {
        return false;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    const auto endpoint = endpoint_of(*socket);
    if (!endpoint.connection) {
        return false;
    }
    auto& connection = *endpoint.connection;
    return sched::wait_for_io(connection.wq[endpoint.side], [&]() {
        sync::IrqLockGuard guard(connection.lock);
        if (can_write_locked(connection, endpoint.side)) {
            return true;
        }
        return connection.write_shutdown[endpoint.side] || connection.closed[endpoint.side] ||
               connection.closed[endpoint.side ^ 1] || connection.write_shutdown[endpoint.side ^ 1] ||
               connection.peer_closed[endpoint.side];
    });
}

bool shutdown(fs::File& file, bool read_end, bool write_end) {
    if (!is_unix(file) || !file.priv) {
        return false;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    const auto endpoint = endpoint_of(*socket);
    if (!endpoint.connection) {
        return false;
    }
    auto& connection = *endpoint.connection;
    {
        sync::IrqLockGuard guard(connection.lock);
        if (read_end) {
            connection.read_shutdown[endpoint.side] = true;
        }
        if (write_end) {
            connection.write_shutdown[endpoint.side] = true;
            connection.peer_closed[endpoint.side ^ 1] = true;
        }
    }
    wake_side(connection, endpoint.side, MINIOS_NET_UNIX_SOCKET_IO_EVENTS);
    wake_side(connection, endpoint.side ^ 1, MINIOS_NET_UNIX_SOCKET_IO_EVENTS);
    return true;
}

u32 poll(fs::File& file, sched::WaitQueueHead** out_wq) {
    if (!is_unix(file) || !file.priv) {
        return fs::MINIOS_FS_POLL_ERR_MASK;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    const auto endpoint = endpoint_of(*socket);
    if (!endpoint.connection) {
        sync::IrqLockGuard guard(socket->lock);
        if (out_wq) {
            *out_wq = &socket->poll_wq;
        }
        if (socket->error != SocketError::MINIOS_NET_SOCKET_ERROR_NONE) {
            return fs::MINIOS_FS_POLL_ERR_MASK;
        }
        if (socket->listening && !socket->accept_queue.empty()) {
            return fs::MINIOS_FS_POLL_IN_MASK;
        }
        return 0;
    }
    auto& connection = *endpoint.connection;
    if (out_wq) {
        *out_wq = &connection.wq[endpoint.side];
    }
    sync::IrqLockGuard guard(connection.lock);
    u32 events = 0;
    if (can_read_locked(connection, endpoint.side)) {
        events |= fs::MINIOS_FS_POLL_IN_MASK;
    }
    if (can_write_locked(connection, endpoint.side)) {
        events |= fs::MINIOS_FS_POLL_OUT_MASK;
    }
    if (connection.peer_closed[endpoint.side] || connection.closed[endpoint.side]) {
        events |= fs::MINIOS_FS_POLL_HUP_MASK;
    }
    if (connection.closed[endpoint.side ^ 1] || connection.write_shutdown[endpoint.side ^ 1]) {
        events |= fs::MINIOS_FS_POLL_HUP_MASK;
    }
    return events;
}

bool write_all(fs::File& file, const void* buffer, usize length) {
    const auto* const bytes = static_cast<const u8*>(buffer);
    usize written = 0;
    while (written < length) {
        const auto result = send(file, bytes + written, length - written);
        if (result > 0) {
            written += static_cast<usize>(result);
            continue;
        }
        if (result < 0) {
            return false;
        }
        if (!wait_writable(file)) {
            return false;
        }
    }
    return true;
}

bool read_exact(fs::File& file, void* buffer, usize length) {
    auto* const bytes = static_cast<u8*>(buffer);
    usize received = 0;
    while (received < length) {
        const auto result = receive(file, bytes + received, length - received, false);
        if (result <= 0) {
            return false;
        }
        received += static_cast<usize>(result);
    }
    return true;
}

bool wait_peer_close(fs::File& file, u64 timeout_ticks) {
    const auto deadline = arch::timer::ticks() + timeout_ticks;
    for (;;) {
        char byte = 0;
        const auto result = receive(file, &byte, 1, true);
        if (result == 0) {
            return true;
        }
        if (result > 0) {
            return false;
        }
        if (result != MINIOS_NET_RECEIVE_RETRY_RESULT) {
            return false;
        }
        if (arch::timer::ticks() >= deadline) {
            return false;
        }
        sched::sleep_ticks(MINIOS_NET_UNIX_SOCKET_POLL_TICKS);
    }
}

usize local_path(fs::File& file, char* out, usize capacity) {
    if (!is_unix(file) || !file.priv) {
        return 0;
    }
    if (!out || !capacity) {
        return 0;
    }
    auto* const socket = static_cast<UnixSocket*>(file.priv);
    sync::IrqLockGuard guard(socket->lock);
    if (!socket->bound) {
        return 0;
    }
    const auto length = socket->path_length < capacity ? socket->path_length : capacity;
    memcpy(out, socket->path, length);
    return length;
}

}  // namespace net::unix_socket
