#pragma once

#include <fs/vfs.hpp>

namespace fs {

// Create an anonymous kernel ring-buffer pipe returning (read_end, write_end)
// VFS File*. Integrates with WaitQueueHead & FileOps::poll so pipes work
// directly with epoll & io_uring.
bool create_pipe(File*& out_read, File*& out_write);

}  // namespace fs
