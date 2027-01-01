#include <drivers/random.hpp>
#include <fs/output.hpp>
#include <fs/pipe.hpp>
#include <fs/tty.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <proc/syscall.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace fs {

namespace {
constexpr usize MINIOS_FS_TTY_SLOT_COUNT = 8;
constexpr usize MINIOS_FS_TTY_BUFFER_BYTES = 4096;
constexpr usize MINIOS_FS_TTY_TERMIOS_BYTES = 60;
constexpr usize MINIOS_FS_TTY_WINSZ_BYTES = 8;
constexpr u64 MINIOS_FS_TTY_IOCTL_GETS_VALUE = 0x5401;
constexpr u64 MINIOS_FS_TTY_IOCTL_SETS_VALUE = 0x5402;
constexpr u64 MINIOS_FS_TTY_IOCTL_SETSW_VALUE = 0x5403;
constexpr u64 MINIOS_FS_TTY_IOCTL_SETSF_VALUE = 0x5404;
constexpr u64 MINIOS_FS_TTY_IOCTL_FLUSH_VALUE = 0x540B;
constexpr u64 MINIOS_FS_TTY_IOCTL_SCTTY_VALUE = 0x540E;
constexpr u64 MINIOS_FS_TTY_IOCTL_GPGRP_VALUE = 0x540F;
constexpr u64 MINIOS_FS_TTY_IOCTL_SPGRP_VALUE = 0x5410;
constexpr u64 MINIOS_FS_TTY_IOCTL_GWINSZ_VALUE = 0x5413;
constexpr u64 MINIOS_FS_TTY_IOCTL_SWINSZ_VALUE = 0x5414;
constexpr u64 MINIOS_FS_TTY_IOCTL_NOTTY_VALUE = 0x5422;
constexpr u64 MINIOS_FS_TTY_IOCTL_GSID_VALUE = 0x5429;
constexpr u64 MINIOS_FS_TTY_IOCTL_INQ_VALUE = 0x541B;
constexpr u64 MINIOS_FS_TTY_IOCTL_PTLCK_VALUE = 0x40045431;
constexpr u64 MINIOS_FS_TTY_IOCTL_GPTN_VALUE = 0x80045430;
constexpr u64 MINIOS_FS_TTY_IOCTL_GPTLCK_VALUE = 0x80045439;
constexpr u64 MINIOS_FS_TTY_IOCTL_TIOCEXCL_VALUE = 0x540C;
constexpr u64 MINIOS_FS_TTY_IOCTL_TIOCNXCL_VALUE = 0x540D;
constexpr u64 MINIOS_FS_TTY_IOCTL_TIOCSTI_VALUE = 0x5412;
constexpr u64 MINIOS_FS_TTY_IOCTL_SETD_VALUE = 0x5423;
constexpr u64 MINIOS_FS_TTY_IOCTL_GETD_VALUE = 0x5424;
constexpr u64 MINIOS_FS_TTY_IOCTL_XONC_VALUE = 0x540A;
constexpr u64 MINIOS_FS_TTY_IOCTL_BRK_VALUE = 0x5409;
constexpr u64 MINIOS_FS_TTY_IOCTL_TCOUTQ_VALUE = 0x5411;

constexpr u32 MINIOS_FS_TTY_TERMIOS_IFLAG_ICRNL = 0400U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_IFLAG_IXON = 02000U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_OFLAG_OPOST = 0000001U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_OFLAG_ONLCR = 0000004U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_CFLAG_B38400 = 0000017U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_CFLAG_CS8 = 0000060U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_CFLAG_CREAD = 0000200U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_ISIG = 0000001U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON = 0000002U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_ECHO = 0000010U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_ECHOE = 0000020U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_ECHOK = 0000040U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_ECHOCTL = 0001000U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_IEXTEN = 0100000U;
constexpr u32 MINIOS_FS_TTY_TERMIOS_LFLAG_TOSTOP = 0000400U;
constexpr u8 MINIOS_FS_TTY_CC_VINTR_INDEX = 0;
constexpr u8 MINIOS_FS_TTY_CC_VQUIT_INDEX = 1;
constexpr u8 MINIOS_FS_TTY_CC_VERASE_INDEX = 2;
constexpr u8 MINIOS_FS_TTY_CC_VKILL_INDEX = 3;
constexpr u8 MINIOS_FS_TTY_CC_VEOF_INDEX = 4;
constexpr u8 MINIOS_FS_TTY_CC_VMIN_INDEX = 6;
constexpr u8 MINIOS_FS_TTY_CC_VSTART_INDEX = 8;
constexpr u8 MINIOS_FS_TTY_CC_VSTOP_INDEX = 9;
constexpr u8 MINIOS_FS_TTY_CC_VSUSP_INDEX = 10;
constexpr u8 MINIOS_FS_TTY_CC_VINTR_DEFAULT = 3;
constexpr u8 MINIOS_FS_TTY_CC_VQUIT_DEFAULT = 28;
constexpr u8 MINIOS_FS_TTY_CC_VERASE_DEFAULT = 127;
constexpr u8 MINIOS_FS_TTY_CC_VKILL_DEFAULT = 21;
constexpr u8 MINIOS_FS_TTY_CC_VEOF_DEFAULT = 4;
constexpr u8 MINIOS_FS_TTY_CC_VMIN_DEFAULT = 1;
constexpr u8 MINIOS_FS_TTY_CC_VSTART_DEFAULT = 17;
constexpr u8 MINIOS_FS_TTY_CC_VSTOP_DEFAULT = 19;
constexpr u8 MINIOS_FS_TTY_CC_VSUSP_DEFAULT = 26;
constexpr u8 MINIOS_FS_TTY_CHAR_BACKSPACE = 8;
constexpr u8 MINIOS_FS_TTY_CHAR_DELETE = 127;
constexpr u8 MINIOS_FS_TTY_CHAR_NEWLINE = 10;
constexpr u8 MINIOS_FS_TTY_CARRIAGE_RETURN = 13;
constexpr u8 MINIOS_FS_TTY_ECHO_BACKSPACE[] = {8, ' ', 8};
constexpr u32 MINIOS_FS_TTY_SIGNAL_INTERRUPT = 2;
constexpr u32 MINIOS_FS_TTY_SIGNAL_QUIT = 3;
constexpr u32 MINIOS_FS_TTY_SIGNAL_TSTP = 20;
constexpr u32 MINIOS_FS_TTY_SIGNAL_TTIN = 21;
constexpr u32 MINIOS_FS_TTY_SIGNAL_TTOU = 22;
constexpr i64 MINIOS_FS_TTY_ERROR_INTR = -4;
constexpr i64 MINIOS_FS_TTY_ERROR_IO = -5;
constexpr i64 MINIOS_FS_TTY_ERROR_AGAIN = -11;
constexpr i64 MINIOS_FS_TTY_ERROR_NODEV = -6;
constexpr i64 MINIOS_FS_TTY_ERROR_PERM = -1;
constexpr i64 MINIOS_FS_TTY_ERROR_NOMEM = -12;
constexpr i64 MINIOS_FS_TTY_ERROR_FAULT = -14;
constexpr i64 MINIOS_FS_TTY_ERROR_NOTTY = -25;
constexpr u32 MINIOS_FS_TTY_DEV_NULL_INO = 200;
constexpr u32 MINIOS_FS_TTY_DEV_ZERO_INO = 201;
constexpr u32 MINIOS_FS_TTY_DEV_TTY_INO = 202;
constexpr u32 MINIOS_FS_TTY_DEV_CONSOLE_INO = 203;
constexpr u32 MINIOS_FS_TTY_DEV_PTMX_INO = 204;
constexpr u32 MINIOS_FS_TTY_DEV_PTS_INO = 205;
constexpr u32 MINIOS_FS_TTY_DEV_URANDOM_INO = 206;
constexpr u32 MINIOS_FS_TTY_DEV_RANDOM_INO = 207;
constexpr u32 MINIOS_FS_TTY_DEV_ROOT_INO = 199;
constexpr u32 MINIOS_FS_TTY_SLAVE_INO_BASE = 1000;
constexpr u32 MINIOS_FS_TTY_MODE_0666 = 0666U;
constexpr u32 MINIOS_FS_TTY_MODE_0755 = 0755U;

struct Termios {
    u32 iflag;
    u32 oflag;
    u32 cflag;
    u32 lflag;
    u8 line;
    u8 cc[32];
    u8 padding[3];
    u32 ispeed;
    u32 ospeed;
};
static_assert(sizeof(Termios) == MINIOS_FS_TTY_TERMIOS_BYTES);
struct Winsize {
    u16 row;
    u16 col;
    u16 xpixel;
    u16 ypixel;
};
static_assert(sizeof(Winsize) == MINIOS_FS_TTY_WINSZ_BYTES);

struct TerminalSlot {
    sync::IrqSpinLock lock;
    sched::WaitQueueHead in_wq;
    sched::WaitQueueHead out_wq;
    Termios termios;
    Winsize winsize;
    u8 input[MINIOS_FS_TTY_BUFFER_BYTES];
    usize input_len = 0;
    usize canonical_ready = 0;
    bool eof_pending = false;
    u8 output[MINIOS_FS_TTY_BUFFER_BYTES];
    usize output_len = 0;
    bool active = false;
    u32 generation = 1;
    u32 index = 0;
    sched::JobId session_sid{};
    sched::JobId foreground_pgid{};
    u32 master_refs = 0;
    u32 slave_refs = 0;
    Inode* slave_inode = nullptr;
    Superblock* sb = nullptr;
};

TerminalSlot g_slots[MINIOS_FS_TTY_SLOT_COUNT];
sync::IrqSpinLock g_slot_alloc_lock;
Superblock* g_dev_sb = nullptr;
Inode* g_dev_root = nullptr;
Inode* g_dev_pts = nullptr;
Inode* g_dev_null = nullptr;
Inode* g_dev_zero = nullptr;
Inode* g_dev_tty = nullptr;
Inode* g_dev_console = nullptr;
Inode* g_dev_ptmx = nullptr;
Inode* g_dev_urandom = nullptr;
Inode* g_dev_random = nullptr;
lib::Atomic<u64> g_tty_namespace_version{0};

extern const InodeOps MINIOS_FS_TTY_SLAVE_INODE_OPS;
extern const InodeOps MINIOS_FS_TTY_ROOT_INODE_OPS;
extern const InodeOps MINIOS_FS_TTY_PTS_INODE_OPS;
extern const FileOps MINIOS_FS_TTY_MASTER_OPS;
extern const FileOps MINIOS_FS_TTY_SLAVE_OPS;
extern const FileOps MINIOS_FS_TTY_CONTROLLING_OPS;
extern const FileOps MINIOS_FS_TTY_NULL_OPS;
extern const FileOps MINIOS_FS_TTY_ZERO_OPS;
extern const FileOps MINIOS_FS_TTY_CONSOLE_OPS;
extern const FileOps MINIOS_FS_TTY_RANDOM_OPS;

Inode* make_dev_inode(Superblock* sb, u32 ino, InodeType type, const InodeOps* iops, const FileOps* fops, u32 mode) {
    auto* const inode = new Inode();
    if (!inode) {
        return nullptr;
    }
    inode->ino = ino;
    inode->type = type;
    inode->nlink = 1;
    inode->mode = mode;
    inode->sb = sb;
    inode->iops = iops;
    inode->fops = fops;
    inode->init_lists();
    return inode;
}

void tty_default_termios(Termios& termios) {
    termios = {};
    termios.iflag = MINIOS_FS_TTY_TERMIOS_IFLAG_ICRNL | MINIOS_FS_TTY_TERMIOS_IFLAG_IXON;
    termios.oflag = MINIOS_FS_TTY_TERMIOS_OFLAG_OPOST | MINIOS_FS_TTY_TERMIOS_OFLAG_ONLCR;
    termios.cflag =
        MINIOS_FS_TTY_TERMIOS_CFLAG_B38400 | MINIOS_FS_TTY_TERMIOS_CFLAG_CS8 | MINIOS_FS_TTY_TERMIOS_CFLAG_CREAD;
    termios.lflag = MINIOS_FS_TTY_TERMIOS_LFLAG_ISIG | MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON |
                    MINIOS_FS_TTY_TERMIOS_LFLAG_ECHO | MINIOS_FS_TTY_TERMIOS_LFLAG_ECHOE |
                    MINIOS_FS_TTY_TERMIOS_LFLAG_ECHOK | MINIOS_FS_TTY_TERMIOS_LFLAG_ECHOCTL |
                    MINIOS_FS_TTY_TERMIOS_LFLAG_IEXTEN;
    termios.cc[MINIOS_FS_TTY_CC_VINTR_INDEX] = MINIOS_FS_TTY_CC_VINTR_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VQUIT_INDEX] = MINIOS_FS_TTY_CC_VQUIT_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VERASE_INDEX] = MINIOS_FS_TTY_CC_VERASE_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VKILL_INDEX] = MINIOS_FS_TTY_CC_VKILL_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VEOF_INDEX] = MINIOS_FS_TTY_CC_VEOF_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VMIN_INDEX] = MINIOS_FS_TTY_CC_VMIN_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VSTART_INDEX] = MINIOS_FS_TTY_CC_VSTART_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VSTOP_INDEX] = MINIOS_FS_TTY_CC_VSTOP_DEFAULT;
    termios.cc[MINIOS_FS_TTY_CC_VSUSP_INDEX] = MINIOS_FS_TTY_CC_VSUSP_DEFAULT;
}

void tty_bump_namespace(Superblock* sb) {
    const auto version = g_tty_namespace_version.fetch_add(1) + 1;
    if (sb) {
        sb->namespace_version.store(version);
    }
}

void tty_mark_inactive_locked(TerminalSlot& slot) {
    slot.active = false;
    ++slot.generation;
    if (!slot.generation) {
        slot.generation = 1;
    }
    slot.input_len = 0;
    slot.canonical_ready = 0;
    slot.eof_pending = false;
    slot.output_len = 0;
    slot.session_sid = {};
    slot.foreground_pgid = {};
    slot.slave_inode = nullptr;
}

void tty_release_inode(File* file) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return;
    }
    bool deactivated = false;
    Superblock* sb = nullptr;
    {
        sync::IrqLockGuard guard(slot->lock);
        if (file->fops == &MINIOS_FS_TTY_MASTER_OPS) {
            if (slot->master_refs) {
                --slot->master_refs;
            }
        } else {
            if (slot->slave_refs) {
                --slot->slave_refs;
            }
        }
        if (slot->active) {
            if (!slot->master_refs) {
                if (!slot->slave_refs) {
                    tty_mark_inactive_locked(*slot);
                    deactivated = true;
                    sb = slot->sb;
                }
            }
        }
    }
    slot->in_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK | MINIOS_FS_POLL_HUP_MASK);
    slot->out_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK | MINIOS_FS_POLL_HUP_MASK);
    if (deactivated) {
        tty_bump_namespace(sb);
    }
    file->priv = nullptr;
}

void tty_master_close(File* file) {
    tty_release_inode(file);
}

void tty_slave_close(File* file) {
    tty_release_inode(file);
}

i64 tty_master_open(File* file) {
    FileError error = FileError::MINIOS_FS_ERROR_MEMORY_CODE;
    TerminalSlot* selected = nullptr;
    {
        sync::IrqLockGuard alloc(g_slot_alloc_lock);
        for (usize i = 0; i < MINIOS_FS_TTY_SLOT_COUNT; ++i) {
            auto& slot = g_slots[i];
            sync::IrqLockGuard guard(slot.lock);
            if (slot.active) {
                continue;
            }
            auto* const inode = make_dev_inode(g_dev_sb, MINIOS_FS_TTY_SLAVE_INO_BASE + static_cast<u32>(i),
                                               InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, &MINIOS_FS_TTY_SLAVE_INODE_OPS,
                                               &MINIOS_FS_TTY_SLAVE_OPS, MINIOS_FS_TTY_MODE_0666);
            if (!inode) {
                return MINIOS_FS_TTY_ERROR_NOMEM;
            }
            selected = &slot;
            selected->index = static_cast<u32>(i);
            selected->active = true;
            ++selected->generation;
            if (!selected->generation) {
                selected->generation = 1;
            }
            selected->master_refs = 1;
            selected->slave_refs = 0;
            selected->session_sid = {};
            selected->foreground_pgid = {};
            selected->input_len = 0;
            selected->canonical_ready = 0;
            selected->eof_pending = false;
            selected->output_len = 0;
            selected->winsize = {24, 80, 0, 0};
            selected->slave_inode = inode;
            inode->fs_priv = selected;
            tty_default_termios(selected->termios);
            selected->sb = g_dev_sb;
            break;
        }
    }
    if (!selected) {
        error = FileError::MINIOS_FS_ERROR_FULL_CODE;
        file->priv = nullptr;
        return static_cast<i64>(error);
    }
    file->priv = selected;
    tty_bump_namespace(g_dev_sb);
    return 0;
}

i64 tty_slave_open(File* file) {
    auto* const slot = static_cast<TerminalSlot*>(file->inode ? file->inode->fs_priv : nullptr);
    if (!slot) {
        return MINIOS_FS_TTY_ERROR_NODEV;
    }
    sync::IrqLockGuard guard(slot->lock);
    if (!slot->active) {
        return MINIOS_FS_TTY_ERROR_NODEV;
    }
    ++slot->slave_refs;
    file->priv = slot;
    return 0;
}

i64 tty_controlling_open(File* file) {
    auto* const task = sched::current();
    if (!task || !task->process) {
        return MINIOS_FS_TTY_ERROR_NODEV;
    }
    const auto& process = *task->process;
    if (process.tty_index == sched::MINIOS_PROC_TTY_NONE_INDEX || process.tty_index >= MINIOS_FS_TTY_SLOT_COUNT) {
        return MINIOS_FS_TTY_ERROR_NODEV;
    }
    auto& slot = g_slots[process.tty_index];
    sync::IrqLockGuard guard(slot.lock);
    if (!slot.active || slot.generation != process.tty_generation) {
        return MINIOS_FS_TTY_ERROR_NODEV;
    }
    ++slot.slave_refs;
    file->priv = &slot;
    return 0;
}

bool tty_current_background(const TerminalSlot& slot, u32& group_out) {
    auto* const task = sched::current();
    if (!task || !task->process) {
        return false;
    }
    const auto& process = *task->process;
    sync::IrqLockGuard job(process.job_lock);
    if (!slot.session_sid.global() || process.sid != slot.session_sid) {
        return false;
    }
    if (!slot.foreground_pgid.global() || process.pgid == slot.foreground_pgid) {
        return false;
    }
    group_out = process.pgid.global();
    return true;
}

void tty_send_group_signal(u32 pgid, u32 number) {
    if (!pgid || !number) {
        return;
    }
    (void)sched::send_job_signal(pgid, number);
}

void tty_echo_locked(TerminalSlot& slot, const u8* data, usize bytes) {
    if (!(slot.termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ECHO)) {
        return;
    }
    for (usize i = 0; i < bytes; ++i) {
        if (slot.output_len == MINIOS_FS_TTY_BUFFER_BYTES) {
            break;
        }
        slot.output[slot.output_len++] = data[i];
    }
}

void tty_echo_newline_locked(TerminalSlot& slot) {
    if (!(slot.termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ECHO)) {
        return;
    }
    if (slot.termios.oflag & MINIOS_FS_TTY_TERMIOS_OFLAG_ONLCR) {
        if (slot.output_len + 1 < MINIOS_FS_TTY_BUFFER_BYTES) {
            slot.output[slot.output_len++] = MINIOS_FS_TTY_CARRIAGE_RETURN;
            slot.output[slot.output_len++] = MINIOS_FS_TTY_CHAR_NEWLINE;
        }
    } else if (slot.output_len < MINIOS_FS_TTY_BUFFER_BYTES) {
        slot.output[slot.output_len++] = MINIOS_FS_TTY_CHAR_NEWLINE;
    }
}

void tty_recompute_canonical_locked(TerminalSlot& slot) {
    slot.canonical_ready = 0;
    for (usize i = 0; i < slot.input_len; ++i) {
        if (slot.input[i] == MINIOS_FS_TTY_CHAR_NEWLINE) {
            slot.canonical_ready = i + 1;
            return;
        }
    }
}

bool tty_input_char_locked(TerminalSlot& slot, u8& ch, u32& signal) {
    signal = 0;
    if (slot.termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ISIG) {
        if (ch == slot.termios.cc[MINIOS_FS_TTY_CC_VINTR_INDEX]) {
            slot.input_len = 0;
            slot.canonical_ready = 0;
            slot.eof_pending = false;
            signal = MINIOS_FS_TTY_SIGNAL_INTERRUPT;
            return true;
        }
        if (ch == slot.termios.cc[MINIOS_FS_TTY_CC_VQUIT_INDEX]) {
            slot.input_len = 0;
            slot.canonical_ready = 0;
            slot.eof_pending = false;
            signal = MINIOS_FS_TTY_SIGNAL_QUIT;
            return true;
        }
        if (ch == slot.termios.cc[MINIOS_FS_TTY_CC_VSUSP_INDEX]) {
            slot.input_len = 0;
            slot.canonical_ready = 0;
            slot.eof_pending = false;
            signal = MINIOS_FS_TTY_SIGNAL_TSTP;
            return true;
        }
    }
    if (slot.termios.iflag & MINIOS_FS_TTY_TERMIOS_IFLAG_ICRNL) {
        if (ch == MINIOS_FS_TTY_CARRIAGE_RETURN) {
            ch = MINIOS_FS_TTY_CHAR_NEWLINE;
        }
    }
    if (!(slot.termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON)) {
        if (slot.input_len == MINIOS_FS_TTY_BUFFER_BYTES) {
            return false;
        }
        slot.input[slot.input_len++] = ch;
        return true;
    }
    bool erase = ch == slot.termios.cc[MINIOS_FS_TTY_CC_VERASE_INDEX];
    if (!erase) {
        erase = ch == MINIOS_FS_TTY_CHAR_DELETE;
    }
    if (!erase) {
        erase = ch == MINIOS_FS_TTY_CHAR_BACKSPACE;
    }
    if (erase) {
        if (slot.input_len > slot.canonical_ready) {
            --slot.input_len;
            tty_echo_locked(slot, MINIOS_FS_TTY_ECHO_BACKSPACE, sizeof(MINIOS_FS_TTY_ECHO_BACKSPACE));
        }
        return true;
    }
    if (ch == slot.termios.cc[MINIOS_FS_TTY_CC_VKILL_INDEX]) {
        const auto old = slot.input_len;
        slot.input_len = slot.canonical_ready;
        if (old > slot.canonical_ready) {
            for (usize i = slot.canonical_ready; i < old; ++i) {
                tty_echo_locked(slot, MINIOS_FS_TTY_ECHO_BACKSPACE, sizeof(MINIOS_FS_TTY_ECHO_BACKSPACE));
            }
        }
        return true;
    }
    if (ch == slot.termios.cc[MINIOS_FS_TTY_CC_VEOF_INDEX]) {
        if (!slot.input_len) {
            slot.eof_pending = true;
        } else if (!slot.canonical_ready) {
            slot.canonical_ready = slot.input_len;
        }
        return true;
    }
    if (slot.input_len == MINIOS_FS_TTY_BUFFER_BYTES) {
        return false;
    }
    slot.input[slot.input_len++] = ch;
    if (ch == MINIOS_FS_TTY_CHAR_NEWLINE) {
        if (!slot.canonical_ready) {
            slot.canonical_ready = slot.input_len;
        }
        tty_echo_newline_locked(slot);
    } else {
        tty_echo_locked(slot, &ch, 1);
    }
    return true;
}

bool tty_slave_readable_locked(const TerminalSlot& slot, bool canonical) {
    if (slot.eof_pending) {
        return true;
    }
    if (canonical) {
        return slot.canonical_ready > 0;
    }
    return slot.input_len > 0;
}

isize tty_slave_read(File* file, void* buffer, usize bytes) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_TTY_ERROR_IO;
    }
    if (!bytes) {
        return 0;
    }
    auto* const dst = static_cast<u8*>(buffer);
    const auto nonblocking = (file->flags & MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    for (;;) {
        usize copied = 0;
        bool eof = false;
        bool master_closed = false;
        bool background = false;
        u32 group = 0;
        {
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return MINIOS_FS_TTY_ERROR_IO;
            }
            if (tty_current_background(*slot, group)) {
                background = true;
            } else {
                const auto canonical = (slot->termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON) != 0;
                const auto available = canonical ? slot->canonical_ready : slot->input_len;
                if (tty_slave_readable_locked(*slot, canonical)) {
                    if (available) {
                        copied = bytes < available ? bytes : available;
                        memcpy(dst, slot->input, copied);
                        const auto remaining = slot->input_len - copied;
                        if (remaining) {
                            memmove(slot->input, slot->input + copied, remaining);
                        }
                        slot->input_len = remaining;
                        if (slot->canonical_ready >= copied) {
                            slot->canonical_ready -= copied;
                        } else {
                            slot->canonical_ready = 0;
                        }
                        if (canonical && !slot->canonical_ready) {
                            tty_recompute_canonical_locked(*slot);
                        }
                    } else if (slot->eof_pending) {
                        slot->eof_pending = false;
                        eof = true;
                    }
                } else if (!slot->master_refs) {
                    master_closed = true;
                } else if (nonblocking) {
                    return MINIOS_FS_TTY_ERROR_AGAIN;
                }
            }
        }
        if (background) {
            tty_send_group_signal(group, MINIOS_FS_TTY_SIGNAL_TTIN);
            return MINIOS_FS_TTY_ERROR_INTR;
        }
        const bool ready_to_return = copied || eof;
        if (ready_to_return || master_closed) {
            slot->in_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK);
            return static_cast<isize>(copied);
        }
        const auto ready = sched::wait_for_io(slot->in_wq, [&] {
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return true;
            }
            const auto canonical = (slot->termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON) != 0;
            return tty_slave_readable_locked(*slot, canonical) || !slot->master_refs;
        });
        if (!ready) {
            return sched::MINIOS_SCHED_IO_CANCELED_ERROR;
        }
    }
}

isize tty_master_read(File* file, void* buffer, usize bytes) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_TTY_ERROR_IO;
    }
    if (!bytes) {
        return 0;
    }
    auto* const dst = static_cast<u8*>(buffer);
    const auto nonblocking = (file->flags & MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    for (;;) {
        usize copied = 0;
        {
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return MINIOS_FS_TTY_ERROR_IO;
            }
            if (slot->output_len) {
                copied = bytes < slot->output_len ? bytes : slot->output_len;
                memcpy(dst, slot->output, copied);
                const auto remaining = slot->output_len - copied;
                if (remaining) {
                    memmove(slot->output, slot->output + copied, remaining);
                }
                slot->output_len = remaining;
            } else if (nonblocking) {
                return MINIOS_FS_TTY_ERROR_AGAIN;
            }
        }
        if (copied) {
            slot->out_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK);
            return static_cast<isize>(copied);
        }
        const auto ready = sched::wait_for_io(slot->out_wq, [&] {
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return true;
            }
            return slot->output_len > 0;
        });
        if (!ready) {
            return sched::MINIOS_SCHED_IO_CANCELED_ERROR;
        }
    }
}

isize tty_master_write(File* file, const void* buffer, usize bytes) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_TTY_ERROR_IO;
    }
    const auto* const src = static_cast<const u8*>(buffer);
    const auto nonblocking = (file->flags & MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    usize written = 0;
    bool wake_readers = false;
    while (written < bytes) {
        u8 ch = src[written];
        u32 signal = 0;
        bool wait_space = false;
        u32 group = 0;
        bool has_group = false;
        {
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return written ? static_cast<isize>(written) : MINIOS_FS_TTY_ERROR_IO;
            }
            if (slot->input_len == MINIOS_FS_TTY_BUFFER_BYTES) {
                if (nonblocking) {
                    return written ? static_cast<isize>(written) : MINIOS_FS_TTY_ERROR_AGAIN;
                }
                wait_space = true;
            } else {
                const auto consumed = tty_input_char_locked(*slot, ch, signal);
                if (!consumed) {
                    if (nonblocking) {
                        return written ? static_cast<isize>(written) : MINIOS_FS_TTY_ERROR_AGAIN;
                    }
                    wait_space = true;
                } else {
                    ++written;
                    wake_readers = true;
                    if (signal && slot->foreground_pgid.global()) {
                        has_group = true;
                        group = slot->foreground_pgid.global();
                    }
                }
            }
        }
        if (has_group) {
            tty_send_group_signal(group, signal);
        }
        if (wake_readers) {
            slot->in_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK);
            wake_readers = false;
        }
        if (wait_space) {
            const auto ready = sched::wait_for_io(slot->in_wq, [&] {
                sync::IrqLockGuard guard(slot->lock);
                return slot->input_len < MINIOS_FS_TTY_BUFFER_BYTES;
            });
            if (!ready) {
                return written ? static_cast<isize>(written) : sched::MINIOS_SCHED_IO_CANCELED_ERROR;
            }
        }
    }
    return static_cast<isize>(written);
}

isize tty_slave_write(File* file, const void* buffer, usize bytes) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_TTY_ERROR_IO;
    }
    const auto* const src = static_cast<const u8*>(buffer);
    const auto nonblocking = (file->flags & MINIOS_FS_PIPE_NONBLOCK_MASK) != 0;
    usize written = 0;
    while (written < bytes) {
        u8 ch = src[written];
        bool newline = false;
        bool wait_space = false;
        bool background = false;
        u32 group = 0;
        {
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return written ? static_cast<isize>(written) : MINIOS_FS_TTY_ERROR_IO;
            }
            if (tty_current_background(*slot, group)) {
                if (slot->termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_TOSTOP) {
                    background = true;
                } else {
                    group = 0;
                }
            }
            if (!background) {
                newline = ch == MINIOS_FS_TTY_CHAR_NEWLINE;
                const auto required = newline && (slot->termios.oflag & MINIOS_FS_TTY_TERMIOS_OFLAG_ONLCR) ? 2 : 1;
                if (slot->output_len + required > MINIOS_FS_TTY_BUFFER_BYTES) {
                    if (nonblocking) {
                        return written ? static_cast<isize>(written) : MINIOS_FS_TTY_ERROR_AGAIN;
                    }
                    wait_space = true;
                } else {
                    if (newline && (slot->termios.oflag & MINIOS_FS_TTY_TERMIOS_OFLAG_ONLCR)) {
                        slot->output[slot->output_len++] = MINIOS_FS_TTY_CARRIAGE_RETURN;
                    }
                    slot->output[slot->output_len++] = ch;
                    ++written;
                }
            }
        }
        if (background) {
            tty_send_group_signal(group, MINIOS_FS_TTY_SIGNAL_TTOU);
            return written ? static_cast<isize>(written) : MINIOS_FS_TTY_ERROR_INTR;
        }
        if (!wait_space) {
            slot->out_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK);
            continue;
        }
        const auto ready = sched::wait_for_io(slot->out_wq, [&] {
            sync::IrqLockGuard guard(slot->lock);
            return slot->output_len < MINIOS_FS_TTY_BUFFER_BYTES;
        });
        if (!ready) {
            return written ? static_cast<isize>(written) : sched::MINIOS_SCHED_IO_CANCELED_ERROR;
        }
    }
    return static_cast<isize>(written);
}

u32 tty_master_poll(File* file, sched::WaitQueueHead** out_wq) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_POLL_ERR_MASK;
    }
    if (out_wq) {
        *out_wq = &slot->out_wq;
    }
    sync::IrqLockGuard guard(slot->lock);
    u32 events = 0;
    if (!slot->active) {
        return MINIOS_FS_POLL_ERR_MASK | MINIOS_FS_POLL_HUP_MASK;
    }
    if (slot->output_len) {
        events |= MINIOS_FS_POLL_IN_MASK;
    }
    if (slot->input_len < MINIOS_FS_TTY_BUFFER_BYTES) {
        events |= MINIOS_FS_POLL_OUT_MASK;
    }
    return events;
}

u32 tty_slave_poll(File* file, sched::WaitQueueHead** out_wq) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_POLL_ERR_MASK;
    }
    if (out_wq) {
        *out_wq = &slot->in_wq;
    }
    sync::IrqLockGuard guard(slot->lock);
    u32 events = 0;
    if (!slot->active) {
        return MINIOS_FS_POLL_ERR_MASK | MINIOS_FS_POLL_HUP_MASK;
    }
    const auto canonical = (slot->termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON) != 0;
    if (tty_slave_readable_locked(*slot, canonical)) {
        events |= MINIOS_FS_POLL_IN_MASK;
    }
    if (!slot->master_refs) {
        events |= MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_HUP_MASK;
    }
    if (slot->output_len < MINIOS_FS_TTY_BUFFER_BYTES) {
        events |= MINIOS_FS_POLL_OUT_MASK;
    }
    return events;
}

bool tty_acquire_controlling_locked(TerminalSlot& slot, sched::Process& process) {
    sync::IrqLockGuard job(process.job_lock);
    if (process.tty_index != sched::MINIOS_PROC_TTY_NONE_INDEX) {
        if (process.tty_index == slot.index && process.tty_generation == slot.generation) {
            return true;
        }
        return false;
    }
    if (process.sid.global() != process.owner->pid) {
        return false;
    }
    if (slot.session_sid.global() && slot.session_sid != process.sid) {
        return false;
    }
    slot.session_sid = process.sid;
    slot.foreground_pgid = process.pgid;
    process.tty_index = slot.index;
    process.tty_generation = slot.generation;
    return true;
}

i64 tty_ioctl(File* file, u64 request, u64 argument) {
    auto* const slot = static_cast<TerminalSlot*>(file->priv);
    if (!slot) {
        return MINIOS_FS_TTY_ERROR_NOTTY;
    }
    const auto master = file->fops == &MINIOS_FS_TTY_MASTER_OPS;
    switch (request) {
        case MINIOS_FS_TTY_IOCTL_GETS_VALUE: {
            Termios termios{};
            {
                sync::IrqLockGuard guard(slot->lock);
                termios = slot->termios;
            }
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &termios, sizeof(termios))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_SETS_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_SETSW_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_SETSF_VALUE: {
            Termios termios{};
            if (!proc::syscall::copy_from_user(&termios, static_cast<vaddr_t>(argument), sizeof(termios))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return MINIOS_FS_TTY_ERROR_IO;
            }
            slot->termios = termios;
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_PTLCK_VALUE: {
            i32 locked = 0;
            if (!proc::syscall::copy_from_user(&locked, static_cast<vaddr_t>(argument), sizeof(locked))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_GPTN_VALUE: {
            if (!master) {
                return MINIOS_FS_TTY_ERROR_NOTTY;
            }
            u32 index = 0;
            {
                sync::IrqLockGuard guard(slot->lock);
                index = slot->index;
            }
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &index, sizeof(index))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_GPTLCK_VALUE: {
            u32 locked = 0;
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &locked, sizeof(locked))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_SCTTY_VALUE: {
            if (master) {
                return MINIOS_FS_TTY_ERROR_NOTTY;
            }
            auto* const task = sched::current();
            if (!task || !task->process) {
                return MINIOS_FS_TTY_ERROR_PERM;
            }
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return MINIOS_FS_TTY_ERROR_IO;
            }
            const auto acquired = tty_acquire_controlling_locked(*slot, *task->process);
            return acquired ? 0 : MINIOS_FS_TTY_ERROR_PERM;
        }
        case MINIOS_FS_TTY_IOCTL_GPGRP_VALUE: {
            i32 group = 0;
            {
                sync::IrqLockGuard guard(slot->lock);
                group = static_cast<i32>(slot->foreground_pgid.visible(sched::current()->pid_ns));
            }
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &group, sizeof(group))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_SPGRP_VALUE: {
            i32 group = 0;
            if (!proc::syscall::copy_from_user(&group, static_cast<vaddr_t>(argument), sizeof(group))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            if (group <= 0) {
                return MINIOS_FS_TTY_ERROR_NOMEM;
            }
            auto* const task = sched::current();
            sched::JobId foreground{};
            if (!sched::session_job(static_cast<u32>(group), foreground)) {
                return MINIOS_FS_TTY_ERROR_PERM;
            }
            sync::IrqLockGuard guard(slot->lock);
            if (!slot->active) {
                return MINIOS_FS_TTY_ERROR_IO;
            }
            if (!task || !task->process) {
                return MINIOS_FS_TTY_ERROR_PERM;
            }
            sync::IrqLockGuard job(task->process->job_lock);
            if (slot->session_sid != task->process->sid) {
                return MINIOS_FS_TTY_ERROR_PERM;
            }
            slot->foreground_pgid = foreground;
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_GSID_VALUE: {
            i32 sid = 0;
            {
                sync::IrqLockGuard guard(slot->lock);
                sid = static_cast<i32>(slot->session_sid.visible(sched::current()->pid_ns));
            }
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &sid, sizeof(sid))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_GWINSZ_VALUE: {
            Winsize size{};
            {
                sync::IrqLockGuard guard(slot->lock);
                size = slot->winsize;
            }
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &size, sizeof(size))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_SWINSZ_VALUE: {
            Winsize size{};
            if (!proc::syscall::copy_from_user(&size, static_cast<vaddr_t>(argument), sizeof(size))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            sync::IrqLockGuard guard(slot->lock);
            slot->winsize = size;
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_INQ_VALUE: {
            i32 count = 0;
            {
                sync::IrqLockGuard guard(slot->lock);
                if (master) {
                    count = static_cast<i32>(slot->output_len);
                } else {
                    const auto canonical = (slot->termios.lflag & MINIOS_FS_TTY_TERMIOS_LFLAG_ICANON) != 0;
                    count = static_cast<i32>(canonical ? slot->canonical_ready : slot->input_len);
                }
            }
            if (!proc::syscall::copy_to_user(static_cast<vaddr_t>(argument), &count, sizeof(count))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_NOTTY_VALUE: {
            auto* const task = sched::current();
            if (!task || !task->process) {
                return 0;
            }
            auto& process = *task->process;
            if (process.tty_index == slot->index && process.tty_generation == slot->generation) {
                process.tty_index = sched::MINIOS_PROC_TTY_NONE_INDEX;
                process.tty_generation = 0;
            }
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_FLUSH_VALUE: {
            usize mode = 0;
            const auto loaded = proc::syscall::copy_from_user(&mode, static_cast<vaddr_t>(argument), sizeof(mode));
            sync::IrqLockGuard guard(slot->lock);
            if (mode == 0 || mode == 2) {
                slot->input_len = 0;
                slot->canonical_ready = 0;
                slot->eof_pending = false;
            }
            if (mode == 1 || mode == 2) {
                slot->output_len = 0;
            }
            (void)loaded;
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_TIOCSTI_VALUE: {
            u8 ch = 0;
            if (!proc::syscall::copy_from_user(&ch, static_cast<vaddr_t>(argument), sizeof(ch))) {
                return MINIOS_FS_TTY_ERROR_FAULT;
            }
            u32 signal = 0;
            u32 group = 0;
            {
                sync::IrqLockGuard guard(slot->lock);
                if (slot->input_len == MINIOS_FS_TTY_BUFFER_BYTES) {
                    return MINIOS_FS_TTY_ERROR_AGAIN;
                }
                (void)tty_input_char_locked(*slot, ch, signal);
                group = slot->foreground_pgid.global();
            }
            if (signal) {
                tty_send_group_signal(group, signal);
            }
            slot->in_wq.wake_all(MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK);
            return 0;
        }
        case MINIOS_FS_TTY_IOCTL_TIOCEXCL_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_TIOCNXCL_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_SETD_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_GETD_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_XONC_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_BRK_VALUE: {
            [[fallthrough]];
        }
        case MINIOS_FS_TTY_IOCTL_TCOUTQ_VALUE: {
            return 0;
        }
        default: {
            return MINIOS_FS_TTY_ERROR_NOTTY;
        }
    }
}

isize tty_null_read(File*, void*, usize) {
    return 0;
}

isize tty_null_write(File*, const void*, usize bytes) {
    return static_cast<isize>(bytes);
}

u32 tty_null_poll(File*, sched::WaitQueueHead**) {
    return MINIOS_FS_POLL_IN_MASK | MINIOS_FS_POLL_OUT_MASK;
}

isize tty_zero_read(File*, void* buffer, usize bytes) {
    memset(buffer, 0, bytes);
    return static_cast<isize>(bytes);
}

isize tty_console_write(File*, const void* buffer, usize bytes) {
    const auto* const data = static_cast<const u8*>(buffer);
    usize sent = 0;
    while (sent < bytes) {
        const auto chunk = bytes - sent < 256 ? bytes - sent : 256;
        if (!output::write(reinterpret_cast<const char*>(data + sent), chunk)) {
            return sent ? static_cast<isize>(sent) : MINIOS_FS_TTY_ERROR_IO;
        }
        sent += chunk;
    }
    return static_cast<isize>(bytes);
}

isize tty_random_read(File*, void* buffer, usize bytes) {
    constexpr usize MINIOS_FS_RANDOM_READ_CHUNK_BYTES = 256;
    auto* const dst = static_cast<u8*>(buffer);
    usize done = 0;
    while (done < bytes) {
        const auto remaining = bytes - done;
        const auto chunk =
            remaining < MINIOS_FS_RANDOM_READ_CHUNK_BYTES ? remaining : MINIOS_FS_RANDOM_READ_CHUNK_BYTES;
        if (!drivers::random::fill(dst + done, chunk)) {
            return done ? static_cast<isize>(done) : MINIOS_FS_TTY_ERROR_IO;
        }
        done += chunk;
    }
    return static_cast<isize>(done);
}

const FileOps MINIOS_FS_TTY_RANDOM_OPS = {
    .read = tty_random_read,
    .write = tty_null_write,
    .poll = tty_null_poll,
    .sync = nullptr,
    .close = nullptr,
    .open = nullptr,
    .ioctl = nullptr,
};

const FileOps MINIOS_FS_TTY_MASTER_OPS = {
    .read = tty_master_read,
    .write = tty_master_write,
    .poll = tty_master_poll,
    .sync = nullptr,
    .close = tty_master_close,
    .open = tty_master_open,
    .ioctl = tty_ioctl,
};

const FileOps MINIOS_FS_TTY_SLAVE_OPS = {
    .read = tty_slave_read,
    .write = tty_slave_write,
    .poll = tty_slave_poll,
    .sync = nullptr,
    .close = tty_slave_close,
    .open = tty_slave_open,
    .ioctl = tty_ioctl,
};

const FileOps MINIOS_FS_TTY_CONTROLLING_OPS = {
    .read = tty_slave_read,
    .write = tty_slave_write,
    .poll = tty_slave_poll,
    .sync = nullptr,
    .close = tty_slave_close,
    .open = tty_controlling_open,
    .ioctl = tty_ioctl,
};

const FileOps MINIOS_FS_TTY_NULL_OPS = {
    .read = tty_null_read,
    .write = tty_null_write,
    .poll = tty_null_poll,
    .sync = nullptr,
    .close = nullptr,
    .open = nullptr,
    .ioctl = nullptr,
};

const FileOps MINIOS_FS_TTY_ZERO_OPS = {
    .read = tty_zero_read,
    .write = tty_null_write,
    .poll = tty_null_poll,
    .sync = nullptr,
    .close = nullptr,
    .open = nullptr,
    .ioctl = nullptr,
};

const FileOps MINIOS_FS_TTY_CONSOLE_OPS = {
    .read = tty_null_read,
    .write = tty_console_write,
    .poll = tty_null_poll,
    .sync = nullptr,
    .close = nullptr,
    .open = nullptr,
    .ioctl = nullptr,
};

void tty_destroy_slave_inode(Inode* inode) {
    delete inode;
}

const InodeOps MINIOS_FS_TTY_SLAVE_INODE_OPS = {
    .lookup = nullptr,
    .create = nullptr,
    .mkdir = nullptr,
    .unlink = nullptr,
    .rename = nullptr,
    .link = nullptr,
    .readdir = nullptr,
    .read_page = nullptr,
    .write_page = nullptr,
    .truncate = nullptr,
    .replace = nullptr,
    .pin_backing = nullptr,
    .separate_write_name = nullptr,
    .set_metadata = nullptr,
    .symlink = nullptr,
    .readlink = nullptr,
    .destroy = tty_destroy_slave_inode,
};

LookupResult dev_lookup(Inode* dir, const char* name, Inode*) {
    if (dir == g_dev_root) {
        if (strcmp(name, "null") == 0) {
            return {g_dev_null};
        }
        if (strcmp(name, "zero") == 0) {
            return {g_dev_zero};
        }
        if (strcmp(name, "tty") == 0) {
            return {g_dev_tty};
        }
        if (strcmp(name, "console") == 0) {
            return {g_dev_console};
        }
        if (strcmp(name, "ptmx") == 0) {
            return {g_dev_ptmx};
        }
        if (strcmp(name, "pts") == 0) {
            return {g_dev_pts};
        }
        if (strcmp(name, "urandom") == 0) {
            return {g_dev_urandom};
        }
        if (strcmp(name, "random") == 0) {
            return {g_dev_random};
        }
        return {};
    }
    if (dir != g_dev_pts) {
        return {};
    }
    if (!name[0]) {
        return {};
    }
    if (name[0] == '0' && name[1]) {
        return {};
    }
    u32 index = 0;
    for (const auto* p = name; *p; ++p) {
        if (*p < '0' || *p > '9') {
            return {};
        }
        if (index > 100000U) {
            return {};
        }
        index = index * 10U + static_cast<u32>(*p - '0');
    }
    if (index >= MINIOS_FS_TTY_SLOT_COUNT) {
        return {};
    }
    auto& slot = g_slots[index];
    sync::IrqLockGuard guard(slot.lock);
    if (!slot.active || !slot.slave_inode) {
        return {};
    }
    return {slot.slave_inode};
}

void format_index(u32 index, char* out) {
    char digits[16]{};
    usize count = 0;
    do {
        digits[count++] = static_cast<char>('0' + index % 10U);
        index /= 10U;
    } while (index);
    for (usize i = 0; i < count; ++i) {
        out[i] = digits[count - 1 - i];
    }
    out[count] = '\0';
}

isize dev_readdir(Inode* dir, DirEntryInfo* out, usize max_entries, usize skip) {
    if (dir == g_dev_root) {
        constexpr usize MINIOS_FS_TTY_ROOT_ENTRY_COUNT = 6;
        const char* const names[MINIOS_FS_TTY_ROOT_ENTRY_COUNT] = {"null", "zero", "tty", "console", "ptmx", "pts"};
        Inode* const inodes[MINIOS_FS_TTY_ROOT_ENTRY_COUNT] = {g_dev_null,    g_dev_zero, g_dev_tty,
                                                               g_dev_console, g_dev_ptmx, g_dev_pts};
        if (skip >= MINIOS_FS_TTY_ROOT_ENTRY_COUNT) {
            return 0;
        }
        const auto available = MINIOS_FS_TTY_ROOT_ENTRY_COUNT - skip;
        const auto n = max_entries < available ? max_entries : available;
        for (usize i = 0; i < n; ++i) {
            const auto idx = skip + i;
            memcpy(out[i].name, names[idx], strlen(names[idx]) + 1);
            out[i].ino = inodes[idx]->ino;
            out[i].type = inodes[idx]->type;
            out[i].size = 0;
        }
        return static_cast<isize>(n);
    }
    if (dir != g_dev_pts) {
        return 0;
    }
    usize emitted = 0;
    usize skipped = 0;
    for (usize i = 0; i < MINIOS_FS_TTY_SLOT_COUNT && emitted < max_entries; ++i) {
        auto& slot = g_slots[i];
        sync::IrqLockGuard guard(slot.lock);
        if (!slot.active || !slot.slave_inode) {
            continue;
        }
        if (skipped < skip) {
            ++skipped;
            continue;
        }
        char name[16]{};
        format_index(static_cast<u32>(i), name);
        memcpy(out[emitted].name, name, strlen(name) + 1);
        out[emitted].ino = slot.slave_inode->ino;
        out[emitted].type = InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE;
        out[emitted].size = 0;
        ++emitted;
    }
    return static_cast<isize>(emitted);
}

const InodeOps MINIOS_FS_TTY_ROOT_INODE_OPS = {
    .lookup = dev_lookup,
    .create = nullptr,
    .mkdir = nullptr,
    .unlink = nullptr,
    .rename = nullptr,
    .link = nullptr,
    .readdir = dev_readdir,
    .read_page = nullptr,
    .write_page = nullptr,
    .truncate = nullptr,
    .replace = nullptr,
    .pin_backing = nullptr,
    .separate_write_name = nullptr,
    .set_metadata = nullptr,
    .symlink = nullptr,
    .readlink = nullptr,
    .destroy = nullptr,
};

const InodeOps MINIOS_FS_TTY_PTS_INODE_OPS = {
    .lookup = dev_lookup,
    .create = nullptr,
    .mkdir = nullptr,
    .unlink = nullptr,
    .rename = nullptr,
    .link = nullptr,
    .readdir = dev_readdir,
    .read_page = nullptr,
    .write_page = nullptr,
    .truncate = nullptr,
    .replace = nullptr,
    .pin_backing = nullptr,
    .separate_write_name = nullptr,
    .set_metadata = nullptr,
    .symlink = nullptr,
    .readlink = nullptr,
    .destroy = nullptr,
};

}  // namespace

Superblock* create_devfs() {
    if (g_dev_sb) {
        return nullptr;
    }
    lib::ScopedOwner<Superblock> sb(new Superblock());
    if (!sb) {
        return nullptr;
    }
    memcpy(sb->fs_type, "devfs", sizeof("devfs"));
    constexpr u32 MINIOS_FS_DEVFS_SUPER_MAGIC = 0x1373;
    sb->magic = MINIOS_FS_DEVFS_SUPER_MAGIC;
    lib::ScopedOwner<Inode> root(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_ROOT_INO,
                                                InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE,
                                                &MINIOS_FS_TTY_ROOT_INODE_OPS, nullptr, MINIOS_FS_TTY_MODE_0755));
    lib::ScopedOwner<Inode> pts(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_PTS_INO,
                                               InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE, &MINIOS_FS_TTY_PTS_INODE_OPS,
                                               nullptr, MINIOS_FS_TTY_MODE_0755));
    lib::ScopedOwner<Inode> null_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_NULL_INO,
                                                     InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                     &MINIOS_FS_TTY_NULL_OPS, MINIOS_FS_TTY_MODE_0666));
    lib::ScopedOwner<Inode> zero_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_ZERO_INO,
                                                     InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                     &MINIOS_FS_TTY_ZERO_OPS, MINIOS_FS_TTY_MODE_0666));
    lib::ScopedOwner<Inode> tty_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_TTY_INO,
                                                    InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                    &MINIOS_FS_TTY_CONTROLLING_OPS, MINIOS_FS_TTY_MODE_0666));
    lib::ScopedOwner<Inode> console_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_CONSOLE_INO,
                                                        InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                        &MINIOS_FS_TTY_CONSOLE_OPS, MINIOS_FS_TTY_MODE_0666));
    lib::ScopedOwner<Inode> ptmx_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_PTMX_INO,
                                                     InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                     &MINIOS_FS_TTY_MASTER_OPS, MINIOS_FS_TTY_MODE_0666));
    lib::ScopedOwner<Inode> urandom_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_URANDOM_INO,
                                                        InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                        &MINIOS_FS_TTY_RANDOM_OPS, MINIOS_FS_TTY_MODE_0666));
    lib::ScopedOwner<Inode> random_node(make_dev_inode(sb.get(), MINIOS_FS_TTY_DEV_RANDOM_INO,
                                                       InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE, nullptr,
                                                       &MINIOS_FS_TTY_RANDOM_OPS, MINIOS_FS_TTY_MODE_0666));
    if (!root) {
        return nullptr;
    }
    if (!pts || !null_node) {
        return nullptr;
    }
    if (!zero_node || !tty_node) {
        return nullptr;
    }
    if (!console_node || !ptmx_node) {
        return nullptr;
    }
    if (!urandom_node || !random_node) {
        return nullptr;
    }
    lib::ScopedOwner<Dentry> root_d(new Dentry());
    if (!root_d) {
        return nullptr;
    }
    g_dev_sb = sb.get();
    g_dev_root = root.get();
    g_dev_pts = pts.get();
    g_dev_null = null_node.get();
    g_dev_zero = zero_node.get();
    g_dev_tty = tty_node.get();
    g_dev_console = console_node.get();
    g_dev_ptmx = ptmx_node.get();
    g_dev_urandom = urandom_node.get();
    g_dev_random = random_node.get();
    for (usize i = 0; i < MINIOS_FS_TTY_SLOT_COUNT; ++i) {
        g_slots[i].in_wq.init("tty_in");
        g_slots[i].out_wq.init("tty_out");
        g_slots[i].index = static_cast<u32>(i);
        g_slots[i].sb = sb.get();
        g_slots[i].active = false;
    }
    memcpy(root_d->name, "dev", sizeof("dev"));
    root_d->inode.store(root.release(), lib::MemoryOrder::MINIOS_LIB_ATOMIC_RELEASE_ORDER);
    root_d->init_lists();
    sb->root = root_d.release();
    (void)root_d;
    (void)pts.release();
    (void)null_node.release();
    (void)zero_node.release();
    (void)tty_node.release();
    (void)console_node.release();
    (void)ptmx_node.release();
    (void)urandom_node.release();
    (void)random_node.release();
    return sb.release();
}

void tty_auto_acquire(File& file) {
    if (file.fops != &MINIOS_FS_TTY_SLAVE_OPS) {
        return;
    }
    auto* const slot = static_cast<TerminalSlot*>(file.priv);
    if (!slot) {
        return;
    }
    auto* const task = sched::current();
    if (!task || !task->process) {
        return;
    }
    sync::IrqLockGuard guard(slot->lock);
    if (!slot->active) {
        return;
    }
    (void)tty_acquire_controlling_locked(*slot, *task->process);
}

}  // namespace fs
