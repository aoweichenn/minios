#include <abi/path.hpp>
#include <arch/csr.hpp>
#include <arch/ecall.hpp>
#include <arch/percpu.hpp>
#include <arch/smp.hpp>
#include <arch/timer.hpp>
#include <drivers/random.hpp>
#include <fs/detail/hugetlbfs.hpp>
#include <fs/keyring.hpp>
#include <fs/pipe.hpp>
#include <fs/tty.hpp>
#include <fs/verity.hpp>
#include <fs/vfs.hpp>
#include <lib/owner.hpp>
#include <lib/string.hpp>
#include <mm/detail/hugetlb.hpp>
#include <mm/vma.hpp>
#include <proc/container.hpp>
#include <proc/coredump.hpp>
#include <proc/detail/calls.hpp>
#include <proc/detail/keyctl_pkey.hpp>
#include <proc/detail/linux_io.hpp>
#include <proc/detail/linux_ipc.hpp>
#include <proc/detail/linux_lock.hpp>
#include <proc/detail/linux_namespace.hpp>
#include <proc/detail/linux_socket.hpp>
#include <proc/detail/linux_threads.hpp>
#include <proc/detail/linux_timer.hpp>
#include <proc/detail/user_path.hpp>
#include <proc/ipc.hpp>
#include <proc/linux_abi.hpp>
#include <proc/pidfd.hpp>
#include <proc/ptrace.hpp>
#include <proc/seccomp.hpp>
#include <proc/syscall.hpp>
#include <proc/userns.hpp>
#include <sched/process.hpp>
#include <sched/sched.hpp>
#include <sync/spinlock.hpp>

namespace proc::linux_abi {
namespace {
using syscall::copy_from_user;
using syscall::copy_to_user;

// RV64 系统调用号来自 Linux 6.12 的 asm-generic/unistd.h，独立于课程私有编号。
constexpr u64 MINIOS_PROC_LINUX_SETXATTR_NUMBER = 5;
constexpr u64 MINIOS_PROC_LINUX_UMOUNT2_NUMBER = 39;
constexpr u64 MINIOS_PROC_LINUX_MOUNT_NUMBER = 40;
constexpr u64 MINIOS_PROC_LINUX_STATMOUNT_NUMBER = 457;
constexpr u64 MINIOS_PROC_LINUX_LISTMOUNT_NUMBER = 458;
constexpr u64 MINIOS_PROC_LINUX_STATFS_NUMBER = 43;
constexpr u64 MINIOS_PROC_LINUX_FSTATFS_NUMBER = 44;
constexpr u64 MINIOS_PROC_LINUX_LSETXATTR_NUMBER = 6;
constexpr u64 MINIOS_PROC_LINUX_FSETXATTR_NUMBER = 7;
constexpr u64 MINIOS_PROC_LINUX_GETXATTR_NUMBER = 8;
constexpr u64 MINIOS_PROC_LINUX_LGETXATTR_NUMBER = 9;
constexpr u64 MINIOS_PROC_LINUX_FGETXATTR_NUMBER = 10;
constexpr u64 MINIOS_PROC_LINUX_LISTXATTR_NUMBER = 11;
constexpr u64 MINIOS_PROC_LINUX_LLISTXATTR_NUMBER = 12;
constexpr u64 MINIOS_PROC_LINUX_FLISTXATTR_NUMBER = 13;
constexpr u64 MINIOS_PROC_LINUX_REMOVEXATTR_NUMBER = 14;
constexpr u64 MINIOS_PROC_LINUX_LREMOVEXATTR_NUMBER = 15;
constexpr u64 MINIOS_PROC_LINUX_FREMOVEXATTR_NUMBER = 16;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_NUMBER = 167;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_PDEATHSIG = 1;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_PDEATHSIG = 2;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_DUMPABLE = 3;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_DUMPABLE = 4;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_TIMING = 13;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_TIMING = 14;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_SECCOMP = 21;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_SECCOMP = 22;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_KEEPCAPS = 7;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_KEEPCAPS = 8;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_NAME = 15;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_NAME = 16;
constexpr usize MINIOS_PROC_LINUX_PRCTL_NAME_BYTES = sched::MINIOS_SCHED_TASK_COMM_BYTES;
constexpr usize MINIOS_PROC_LINUX_PRCTL_NAME_CHARS = MINIOS_PROC_LINUX_PRCTL_NAME_BYTES - 1;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_SECUREBITS = 27;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_SECUREBITS = 28;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_TIMERSLACK = 29;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_TIMERSLACK = 30;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_CHILD_SUBREAPER = 36;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_CHILD_SUBREAPER = 37;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_THP_DISABLE = 41;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_THP_DISABLE = 42;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_MDWE = 65;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_MDWE = 66;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_AUXV = 0x41555856;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_MM = 35;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_MM_AUXV = 12;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_MM_EXE_FILE = 13;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_MM_MAP = 14;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_MM_MAP_SIZE = 15;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_PTRACER = 0x59616D61;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_VMA = 0x53564D41;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_VMA_ANON_NAME = 0;
constexpr usize MINIOS_PROC_LINUX_PRCTL_VMA_NAME_BYTES = 80;
constexpr usize MINIOS_PROC_LINUX_PRCTL_VMA_NAME_MAX_CHARS = 79;
constexpr char MINIOS_PROC_LINUX_PRCTL_VMA_INVALID_CHARS[] = "\\`$[]";
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_IO_FLUSHER = 57;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_IO_FLUSHER = 58;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_SET_NO_NEW_PRIVS = 38;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_NO_NEW_PRIVS = 39;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_GET_TID_ADDRESS = 40;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_CAPBSET_READ = 23;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_CAPBSET_DROP = 24;
constexpr u64 MINIOS_PROC_LINUX_PRCTL_CAP_AMBIENT = 47;
constexpr u64 MINIOS_PROC_LINUX_CAP_AMBIENT_IS_SET = 1;
constexpr u64 MINIOS_PROC_LINUX_CAP_AMBIENT_RAISE = 2;
constexpr u64 MINIOS_PROC_LINUX_CAP_AMBIENT_LOWER = 3;
constexpr u64 MINIOS_PROC_LINUX_CAP_AMBIENT_CLEAR_ALL = 4;
constexpr u64 MINIOS_PROC_LINUX_TIMERFD_CREATE_NUMBER = 85;
constexpr u64 MINIOS_PROC_LINUX_TIMERFD_SETTIME_NUMBER = 86;
constexpr u64 MINIOS_PROC_LINUX_TIMERFD_GETTIME_NUMBER = 87;
constexpr u64 MINIOS_PROC_LINUX_NANOSLEEP_NUMBER = 101;
constexpr u64 MINIOS_PROC_LINUX_TIMER_CREATE_NUMBER = 107;
constexpr u64 MINIOS_PROC_LINUX_TIMER_GETTIME_NUMBER = 108;
constexpr u64 MINIOS_PROC_LINUX_TIMER_GETOVERRUN_NUMBER = 109;
constexpr u64 MINIOS_PROC_LINUX_TIMER_SETTIME_NUMBER = 110;
constexpr u64 MINIOS_PROC_LINUX_TIMER_DELETE_NUMBER = 111;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_NANOSLEEP_NUMBER = 115;
constexpr u64 MINIOS_PROC_LINUX_GETCWD_NUMBER = 17;
constexpr u64 MINIOS_PROC_LINUX_MKDIRAT_NUMBER = 34;
constexpr u64 MINIOS_PROC_LINUX_UNLINKAT_NUMBER = 35;
constexpr u64 MINIOS_PROC_LINUX_SYMLINKAT_NUMBER = 36;
constexpr u64 MINIOS_PROC_LINUX_LINKAT_NUMBER = 37;
constexpr u64 MINIOS_PROC_LINUX_FACCESSAT_NUMBER = 48;
constexpr u64 MINIOS_PROC_LINUX_FACCESSAT2_NUMBER = 439;
constexpr u64 MINIOS_PROC_LINUX_CHDIR_NUMBER = 49;
constexpr u64 MINIOS_PROC_LINUX_FCHDIR_NUMBER = 50;
constexpr u64 MINIOS_PROC_LINUX_FCHMOD_NUMBER = 52;
constexpr u64 MINIOS_PROC_LINUX_FCHMODAT_NUMBER = 53;
constexpr u64 MINIOS_PROC_LINUX_FCHMODAT2_NUMBER = 452;
constexpr u64 MINIOS_PROC_LINUX_FCHOWNAT_NUMBER = 54;
constexpr u64 MINIOS_PROC_LINUX_FCHOWN_NUMBER = 55;
constexpr u64 MINIOS_PROC_LINUX_READLINKAT_NUMBER = 78;
constexpr u64 MINIOS_PROC_LINUX_SETREGID_NUMBER = 143;
constexpr u64 MINIOS_PROC_LINUX_SETGID_NUMBER = 144;
constexpr u64 MINIOS_PROC_LINUX_SETREUID_NUMBER = 145;
constexpr u64 MINIOS_PROC_LINUX_SETUID_NUMBER = 146;
constexpr u64 MINIOS_PROC_LINUX_SETRESUID_NUMBER = 147;
constexpr u64 MINIOS_PROC_LINUX_SETFSUID_NUMBER = 151;
constexpr u64 MINIOS_PROC_LINUX_SETFSGID_NUMBER = 152;
constexpr u64 MINIOS_PROC_LINUX_TIMES_NUMBER = 153;
constexpr u64 MINIOS_PROC_LINUX_GETRESUID_NUMBER = 148;
constexpr u64 MINIOS_PROC_LINUX_SETRESGID_NUMBER = 149;
constexpr u64 MINIOS_PROC_LINUX_GETRESGID_NUMBER = 150;
constexpr u64 MINIOS_PROC_LINUX_GETGROUPS_NUMBER = 158;
constexpr u64 MINIOS_PROC_LINUX_SETGROUPS_NUMBER = 159;
constexpr u64 MINIOS_PROC_LINUX_UNAME_NUMBER = 160;
constexpr u64 MINIOS_PROC_LINUX_GETRUSAGE_NUMBER = 165;
constexpr u64 MINIOS_PROC_LINUX_MSG_GET_NUMBER = 186;
constexpr u64 MINIOS_PROC_LINUX_MSG_CTL_NUMBER = 187;
constexpr u64 MINIOS_PROC_LINUX_MSG_RCV_NUMBER = 188;
constexpr u64 MINIOS_PROC_LINUX_MSG_SND_NUMBER = 189;
constexpr u64 MINIOS_PROC_LINUX_SEM_GET_NUMBER = 190;
constexpr u64 MINIOS_PROC_LINUX_SEM_CTL_NUMBER = 191;
constexpr u64 MINIOS_PROC_LINUX_SEM_TIMEDOP_NUMBER = 192;
constexpr u64 MINIOS_PROC_LINUX_SEM_OP_NUMBER = 193;
constexpr u64 MINIOS_PROC_LINUX_SHM_GET_NUMBER = 194;
constexpr u64 MINIOS_PROC_LINUX_SHM_CTL_NUMBER = 195;
constexpr u64 MINIOS_PROC_LINUX_SHM_AT_NUMBER = 196;
constexpr u64 MINIOS_PROC_LINUX_SHM_DT_NUMBER = 197;
constexpr u64 MINIOS_PROC_LINUX_SETHOSTNAME_NUMBER = 161;
constexpr u64 MINIOS_PROC_LINUX_SETDOMAINNAME_NUMBER = 162;
constexpr u64 MINIOS_PROC_LINUX_UMASK_NUMBER = 166;
constexpr u64 MINIOS_PROC_LINUX_STATX_NUMBER = 291;
constexpr u64 MINIOS_PROC_LINUX_UTIMENSAT_NUMBER = 88;
constexpr u64 MINIOS_PROC_LINUX_CAPGET_NUMBER = 90;
constexpr u64 MINIOS_PROC_LINUX_CAPSET_NUMBER = 91;
constexpr u64 MINIOS_PROC_LINUX_PERSONALITY_NUMBER = 92;
constexpr u32 MINIOS_PROC_LINUX_CAP_VERSION_1 = 0x19980330U;
constexpr u32 MINIOS_PROC_LINUX_CAP_VERSION_2 = 0x20071026U;
constexpr u32 MINIOS_PROC_LINUX_CAP_VERSION_3 = 0x20080522U;
constexpr usize MINIOS_PROC_LINUX_CAP_DATA_WORDS = 2;
constexpr usize MINIOS_PROC_LINUX_CAP_WORD_BITS = 32;
constexpr i64 MINIOS_PROC_LINUX_UTIME_NOW_VALUE = 0x3fffffff;
constexpr i64 MINIOS_PROC_LINUX_UTIME_OMIT_VALUE = 0x3ffffffe;
constexpr u64 MINIOS_PROC_LINUX_RENAMEAT2_NUMBER = 276;
constexpr u64 MINIOS_PROC_LINUX_DUP_NUMBER = 23;
constexpr u64 MINIOS_PROC_LINUX_DUP3_NUMBER = 24;
constexpr u64 MINIOS_PROC_LINUX_PIPE2_NUMBER = 59;
constexpr i64 MINIOS_PROC_LINUX_ESPIPE_CODE = -29;
constexpr i64 MINIOS_PROC_LINUX_EROFS_CODE = -30;
constexpr u64 MINIOS_PROC_LINUX_FCNTL_NUMBER = 25;
constexpr u64 MINIOS_PROC_LINUX_IOCTL_NUMBER = 29;
constexpr u64 MINIOS_PROC_LINUX_OPENAT_NUMBER = 56;
constexpr u64 MINIOS_PROC_LINUX_NAME_TO_HANDLE_AT_NUMBER = 264;
constexpr u64 MINIOS_PROC_LINUX_OPEN_BY_HANDLE_AT_NUMBER = 265;
constexpr u64 MINIOS_PROC_LINUX_CAP_DAC_READ_SEARCH = 1ULL << 2;
constexpr u64 MINIOS_PROC_LINUX_CLOSE_NUMBER = 57;
constexpr u64 MINIOS_PROC_LINUX_GETDENTS64_NUMBER = 61;
constexpr u64 MINIOS_PROC_LINUX_READ_NUMBER = 63;
constexpr u64 MINIOS_PROC_LINUX_WRITE_NUMBER = 64;
constexpr u64 MINIOS_PROC_LINUX_READV_NUMBER = 65;
constexpr u64 MINIOS_PROC_LINUX_WRITEV_NUMBER = 66;
constexpr u64 MINIOS_PROC_LINUX_PREADV_NUMBER = 69;
constexpr u64 MINIOS_PROC_LINUX_PWRITEV_NUMBER = 70;
constexpr u64 MINIOS_PROC_LINUX_PREADV2_NUMBER = 286;
constexpr u64 MINIOS_PROC_LINUX_PWRITEV2_NUMBER = 287;
constexpr u64 MINIOS_PROC_LINUX_SENDFILE_NUMBER = 71;
constexpr u64 MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER = 79;
constexpr u64 MINIOS_PROC_LINUX_FSTAT_NUMBER = 80;
constexpr u64 MINIOS_PROC_LINUX_EXIT_NUMBER = 93;
constexpr u64 MINIOS_PROC_LINUX_EXIT_GROUP_NUMBER = 94;
constexpr u64 MINIOS_PROC_LINUX_WAITID_NUMBER = 95;
constexpr u64 MINIOS_PROC_LINUX_SET_TID_ADDRESS_NUMBER = 96;
constexpr u64 MINIOS_PROC_LINUX_UNSHARE_NUMBER = 97;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NAMESPACE_MASK =
    MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG | MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG | MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG |
    MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG | MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG | MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG |
    MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG;
constexpr u64 MINIOS_PROC_LINUX_CLONE_SIGNAL_LIMIT = 64;
constexpr u64 MINIOS_PROC_LINUX_SIGNAL_CHILD_NUMBER = 17;
constexpr u64 MINIOS_PROC_LINUX_SETNS_NUMBER = 268;
constexpr u64 MINIOS_PROC_LINUX_FUTEX_NUMBER = 98;
constexpr u64 MINIOS_PROC_LINUX_SETAFFINITY_NUMBER = 122;
constexpr u64 MINIOS_PROC_LINUX_GETAFFINITY_NUMBER = 123;
constexpr u64 MINIOS_PROC_LINUX_YIELD_NUMBER = 124;
constexpr u64 MINIOS_PROC_LINUX_GETCPU_NUMBER = 168;
constexpr u64 MINIOS_PROC_LINUX_GETTID_NUMBER = 178;
constexpr u64 MINIOS_PROC_LINUX_EXECVE_NUMBER = 221;
constexpr u64 MINIOS_PROC_LINUX_WAIT4_NUMBER = 260;
constexpr u64 MINIOS_PROC_LINUX_CLONE_SIGNAL_MASK = 0xFFULL;
constexpr u64 MINIOS_PROC_LINUX_WAIT_NOHANG = 1;
constexpr u64 MINIOS_PROC_LINUX_WAIT_UNTRACED = 2;
constexpr u64 MINIOS_PROC_LINUX_WAIT_EXITED = 4;
constexpr u64 MINIOS_PROC_LINUX_WAIT_CONTINUED = 8;
constexpr u64 MINIOS_PROC_LINUX_WAIT_NOWAIT = 0x01000000;
constexpr u64 MINIOS_PROC_LINUX_WAIT_NOTHREAD = 0x20000000;
constexpr u64 MINIOS_PROC_LINUX_WAIT_ALL = 0x40000000;
constexpr u64 MINIOS_PROC_LINUX_WAIT_CLONE = 0x80000000;
constexpr u64 MINIOS_PROC_LINUX_WAIT_SELECTION_MASK =
    MINIOS_PROC_LINUX_WAIT_NOTHREAD | MINIOS_PROC_LINUX_WAIT_ALL | MINIOS_PROC_LINUX_WAIT_CLONE;
constexpr i64 MINIOS_PROC_LINUX_EAGAIN_CODE = -11;
constexpr u64 MINIOS_PROC_LINUX_CLONE_NUMBER = 220;
constexpr u64 MINIOS_PROC_LINUX_CLONE3_NUMBER = 435;
constexpr u64 MINIOS_PROC_LINUX_PIDFD_SEND_SIGNAL_NUMBER = 424;
constexpr u64 MINIOS_PROC_LINUX_PIDFD_OPEN_NUMBER = 434;
constexpr u64 MINIOS_PROC_LINUX_PIDFD_GETFD_NUMBER = 438;
constexpr usize MINIOS_PROC_LINUX_CLONE3_ARGS_MIN_BYTES = 64;
constexpr usize MINIOS_PROC_LINUX_CLONE_STACK_ALIGNMENT = sizeof(u64);
constexpr usize MINIOS_PROC_LINUX_CLONE3_ARGS_BYTES = 88;
constexpr usize MINIOS_PROC_LINUX_CLONE3_ARGS_MAX_BYTES = 4096;
constexpr u64 MINIOS_PROC_LINUX_CLONE3_NAMESPACE_MASK =
    MINIOS_PROC_LINUX_CLONE_NAMESPACE_MASK | MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG;
constexpr u64 MINIOS_PROC_LINUX_CLONE_VM_FLAG = 0x00000100ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_FS_FLAG = 0x00000200ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_FILES_FLAG = 0x00000400ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_IO_FLAG = 0x80000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG = 0x00000800ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_THREAD_FLAG = 0x00010000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG = 0x00040000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_SETTLS_FLAG = 0x00080000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_PARENT_SETTID_FLAG = 0x00100000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_CHILD_CLEARTID_FLAG = 0x00200000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_DETACHED_FLAG = 0x00400000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_PIDFD_FLAG = 0x00001000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_PTRACE_FLAG = 0x00002000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_VFORK_FLAG = 0x00004000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_PARENT_FLAG = 0x00008000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_UNTRACED_FLAG = 0x00800000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_FORK_OPTIONAL_MASK =
    MINIOS_PROC_LINUX_CLONE_PTRACE_FLAG | MINIOS_PROC_LINUX_CLONE_VFORK_FLAG | MINIOS_PROC_LINUX_CLONE_PARENT_FLAG |
    MINIOS_PROC_LINUX_CLONE_UNTRACED_FLAG;
constexpr u64 MINIOS_PROC_LINUX_CLONE_INTO_CGROUP_FLAG = 1ULL << 33;
constexpr u64 MINIOS_PROC_LINUX_CLONE_CLEAR_SIGHAND_FLAG = 1ULL << 32;
constexpr usize MINIOS_PROC_LINUX_SET_TID_MAX_COUNT = sched::MINIOS_SCHED_PID_NAMESPACE_LEVEL_LIMIT + 1;
constexpr u64 MINIOS_PROC_LINUX_CLONE_CHILD_SETTID_FLAG = 0x01000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLONE_THREAD_REQUIRED_MASK =
    MINIOS_PROC_LINUX_CLONE_VM_FLAG | MINIOS_PROC_LINUX_CLONE_FS_FLAG | MINIOS_PROC_LINUX_CLONE_FILES_FLAG |
    MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG | MINIOS_PROC_LINUX_CLONE_THREAD_FLAG;
constexpr u64 MINIOS_PROC_LINUX_CLONE_THREAD_ALLOWED_MASK =
    MINIOS_PROC_LINUX_CLONE_THREAD_REQUIRED_MASK | MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG |
    MINIOS_PROC_LINUX_CLONE_DETACHED_FLAG | MINIOS_PROC_LINUX_CLONE_SETTLS_FLAG |
    MINIOS_PROC_LINUX_CLONE_PARENT_SETTID_FLAG | MINIOS_PROC_LINUX_CLONE_CHILD_CLEARTID_FLAG |
    MINIOS_PROC_LINUX_CLONE_CHILD_SETTID_FLAG;

struct Clone3Arguments {
    u64 flags;
    u64 pidfd;
    u64 child_tid;
    u64 parent_tid;
    u64 exit_signal;
    u64 stack;
    u64 stack_size;
    u64 tls;
    u64 set_tid;
    u64 set_tid_size;
    u64 cgroup;
};
static_assert(sizeof(Clone3Arguments) == MINIOS_PROC_LINUX_CLONE3_ARGS_BYTES);
constexpr u64 MINIOS_PROC_LINUX_MPROTECT_NUMBER = 226;
constexpr u64 MINIOS_PROC_LINUX_GETPID_NUMBER = 172;
constexpr u64 MINIOS_PROC_LINUX_GETPPID_NUMBER = 173;
constexpr u64 MINIOS_PROC_LINUX_GETUID_NUMBER = 174;
constexpr u64 MINIOS_PROC_LINUX_GETEUID_NUMBER = 175;
constexpr u64 MINIOS_PROC_LINUX_GETGID_NUMBER = 176;
constexpr u64 MINIOS_PROC_LINUX_GETEGID_NUMBER = 177;
constexpr u64 MINIOS_PROC_LINUX_BRK_NUMBER = 214;
constexpr u64 MINIOS_PROC_LINUX_MUNMAP_NUMBER = 215;
constexpr u64 MINIOS_PROC_LINUX_MMAP_NUMBER = 222;
constexpr u64 MINIOS_PROC_LINUX_PRLIMIT64_NUMBER = 261;
constexpr u64 MINIOS_PROC_LINUX_ADD_KEY_NUMBER = 217;
constexpr u64 MINIOS_PROC_LINUX_REQUEST_KEY_NUMBER = 218;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_NUMBER = 219;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_GET_KEYRING_ID = 0;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_JOIN_SESSION_KEYRING = 1;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_UPDATE = 2;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_REVOKE = 3;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_CHOWN = 4;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_SETPERM = 5;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_DESCRIBE = 6;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_CLEAR = 7;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_LINK = 8;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_UNLINK = 9;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_SEARCH = 10;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_READ = 11;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_INSTANTIATE = 12;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_NEGATE = 13;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_SET_REQKEY_KEYRING = 14;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_SET_TIMEOUT = 15;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_ASSUME_AUTHORITY = 16;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_GET_SECURITY = 17;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_SESSION_TO_PARENT = 18;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_REJECT = 19;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_INSTANTIATE_IOV = 20;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_INVALIDATE = 21;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_GET_PERSISTENT = 22;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_RESTRICT_KEYRING = 29;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_MOVE = 30;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_CAPABILITIES = 31;
constexpr u64 MINIOS_PROC_LINUX_KEYCTL_WATCH_KEY = 32;
constexpr usize MINIOS_PROC_LINUX_KEY_TYPE_BYTES = 32;
constexpr usize MINIOS_PROC_LINUX_KEY_DESC_BYTES = 64;
constexpr usize MINIOS_PROC_LINUX_KEY_DESCRIBE_LINE_BYTES = 192;
constexpr usize MINIOS_PROC_LINUX_KEY_RESTRICTION_BYTES = 64;
constexpr usize MINIOS_PROC_LINUX_KEY_CAPABILITIES_BYTES = 2;
constexpr usize MINIOS_PROC_LINUX_KEY_CALLOUT_BYTES = fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES;
constexpr usize MINIOS_PROC_LINUX_KEY_MAX_IOV = 64;
constexpr i64 MINIOS_PROC_LINUX_EMSGSIZE_CODE = -90;
constexpr i64 MINIOS_PROC_LINUX_ENOKEY_CODE = -126;
constexpr char MINIOS_PROC_LINUX_KEY_TYPE_ASYMMETRIC[] = "asymmetric";

struct LinuxIovec {
    u64 base;
    u64 len;
};
static_assert(sizeof(LinuxIovec) == 16);

constexpr i64 MINIOS_PROC_LINUX_ESRCH_CODE = -3;
constexpr i64 MINIOS_PROC_LINUX_ENOTTY_CODE = -25;
constexpr i64 MINIOS_PROC_LINUX_ENOSYS_CODE = -38;
constexpr i64 MINIOS_PROC_LINUX_ENOENT_CODE = -2;
constexpr u64 MINIOS_PROC_LINUX_LSEEK_NUMBER = 62;
constexpr u64 MINIOS_PROC_LINUX_TRUNCATE_NUMBER = 45;
constexpr u64 MINIOS_PROC_LINUX_FTRUNCATE_NUMBER = 46;
constexpr u64 MINIOS_PROC_LINUX_FALLOCATE_NUMBER = 47;
constexpr u64 MINIOS_PROC_LINUX_PREAD64_NUMBER = 67;
constexpr u64 MINIOS_PROC_LINUX_PWRITE64_NUMBER = 68;
constexpr u64 MINIOS_PROC_LINUX_FSYNC_NUMBER = 82;
constexpr u64 MINIOS_PROC_LINUX_FDATASYNC_NUMBER = 83;
constexpr u64 MINIOS_PROC_LINUX_SYNCFS_NUMBER = 267;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_SETTIME_NUMBER = 112;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_GETTIME_NUMBER = 113;
constexpr u64 MINIOS_PROC_LINUX_GETTIMEOFDAY_NUMBER = 169;
constexpr u64 MINIOS_PROC_LINUX_GETRANDOM_NUMBER = 278;
constexpr u64 MINIOS_PROC_LINUX_SECCOMP_NUMBER = 277;
constexpr u64 MINIOS_PROC_LINUX_PTRACE_NUMBER = 117;
constexpr u32 MINIOS_PROC_LINUX_SIGSYS_NUMBER = 31;
constexpr i32 MINIOS_PROC_LINUX_SECCOMP_SYS_CODE = 1;
constexpr u64 MINIOS_PROC_LINUX_SECCOMP_OP_STRICT = 0;
constexpr u64 MINIOS_PROC_LINUX_SECCOMP_OP_FILTER = 1;
constexpr u64 MINIOS_PROC_LINUX_SECCOMP_OP_GET_ACTION_AVAIL = 2;
constexpr u64 MINIOS_PROC_LINUX_SECCOMP_OP_GET_NOTIF_SIZES = 3;
constexpr u32 MINIOS_PROC_LINUX_SIGKILL_NUMBER = 9;
constexpr u16 MINIOS_PROC_LINUX_SECCOMP_NOTIF_BYTES = 80;
constexpr u16 MINIOS_PROC_LINUX_SECCOMP_NOTIF_RESP_BYTES = 24;
constexpr u16 MINIOS_PROC_LINUX_SECCOMP_DATA_BYTES = 64;
constexpr i64 MINIOS_PROC_LINUX_EOPNOTSUPP_CODE = -95;
constexpr i64 MINIOS_PROC_LINUX_EBUSY_CODE = -16;
constexpr u64 MINIOS_PROC_LINUX_NANOS_PER_SECOND = 1000000000ULL;
constexpr u64 MINIOS_PROC_LINUX_MICROS_PER_SECOND = 1000000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_REALTIME = 0;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_MONOTONIC = 1;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_PROCESS_CPUTIME = 2;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_THREAD_CPUTIME = 3;
constexpr u64 MINIOS_PROC_LINUX_CPU_CLOCK_TICK_NS = 10'000'000ULL;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_MONOTONIC_RAW = 4;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_MONOTONIC_COARSE = 6;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_BOOTTIME = 7;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_REALTIME_ALARM = 8;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_BOOTTIME_ALARM = 9;
constexpr u64 MINIOS_PROC_LINUX_CLOCK_TAI = 11;
constexpr i64 MINIOS_PROC_LINUX_EIO_CODE = -5;
constexpr u64 MINIOS_PROC_LINUX_MSYNC_NUMBER = 227;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_NUMBER = 233;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_NORMAL = 0;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_RANDOM = 1;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_SEQUENTIAL = 2;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_WILLNEED = 3;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_DONTNEED = 4;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_FREE = 8;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_HUGEPAGE = 14;
constexpr u64 MINIOS_PROC_LINUX_MADVISE_NOHUGEPAGE = 15;
constexpr u64 MINIOS_PROC_LINUX_MAP_SHARED_FLAG = 0x01;
constexpr u64 MINIOS_PROC_LINUX_MAP_PRIVATE_FLAG = 0x02;
constexpr u64 MINIOS_PROC_LINUX_MAP_TYPE_MASK = 0x0f;
constexpr u64 MINIOS_PROC_LINUX_MAP_FIXED_FLAG = 0x10;
constexpr u64 MINIOS_PROC_LINUX_MAP_ANONYMOUS_FLAG = 0x20;
constexpr u64 MINIOS_PROC_LINUX_MAP_GROWSDOWN_FLAG = 0x100;
constexpr u64 MINIOS_PROC_LINUX_MAP_DENYWRITE_FLAG = 0x800;
constexpr u64 MINIOS_PROC_LINUX_MAP_EXECUTABLE_FLAG = 0x1000;
constexpr u64 MINIOS_PROC_LINUX_MAP_LOCKED_FLAG = 0x2000;
constexpr u64 MINIOS_PROC_LINUX_MAP_NORESERVE_FLAG = 0x4000;
constexpr u64 MINIOS_PROC_LINUX_MAP_POPULATE_FLAG = 0x8000;
constexpr u64 MINIOS_PROC_LINUX_MAP_NONBLOCK_FLAG = 0x10000;
constexpr u64 MINIOS_PROC_LINUX_MAP_STACK_FLAG = 0x20000;
constexpr u64 MINIOS_PROC_LINUX_MAP_FIXED_NOREPLACE_FLAG = 0x100000;
constexpr u64 MINIOS_PROC_LINUX_MAP_HUGETLB_FLAG = 0x40000;
constexpr u64 MINIOS_PROC_LINUX_MAP_HUGE_SHIFT = 26;
constexpr u64 MINIOS_PROC_LINUX_MAP_HUGE_MASK = 0x3fULL << MINIOS_PROC_LINUX_MAP_HUGE_SHIFT;
constexpr u64 MINIOS_PROC_LINUX_MAP_HUGE_2MB = 21ULL << MINIOS_PROC_LINUX_MAP_HUGE_SHIFT;
constexpr u64 MINIOS_PROC_LINUX_MAP_ALLOWED_FLAGS =
    MINIOS_PROC_LINUX_MAP_SHARED_FLAG | MINIOS_PROC_LINUX_MAP_PRIVATE_FLAG | MINIOS_PROC_LINUX_MAP_TYPE_MASK |
    MINIOS_PROC_LINUX_MAP_FIXED_FLAG | MINIOS_PROC_LINUX_MAP_ANONYMOUS_FLAG | MINIOS_PROC_LINUX_MAP_GROWSDOWN_FLAG |
    MINIOS_PROC_LINUX_MAP_DENYWRITE_FLAG | MINIOS_PROC_LINUX_MAP_EXECUTABLE_FLAG | MINIOS_PROC_LINUX_MAP_LOCKED_FLAG |
    MINIOS_PROC_LINUX_MAP_NORESERVE_FLAG | MINIOS_PROC_LINUX_MAP_POPULATE_FLAG | MINIOS_PROC_LINUX_MAP_NONBLOCK_FLAG |
    MINIOS_PROC_LINUX_MAP_STACK_FLAG | MINIOS_PROC_LINUX_MAP_FIXED_NOREPLACE_FLAG;
constexpr u64 MINIOS_PROC_LINUX_PROTECTION_MASK = 7;
constexpr u64 MINIOS_PROC_LINUX_MSYNC_SYNC_FLAG = 4;
constexpr u64 MINIOS_PROC_LINUX_MSYNC_ASYNC_FLAG = 1;
constexpr u64 MINIOS_PROC_LINUX_MSYNC_INVALIDATE_FLAG = 2;
constexpr i64 MINIOS_PROC_LINUX_ENODEV_CODE = -19;

constexpr u64 MINIOS_PROC_LINUX_CORE_RESOURCE = 4;
constexpr u64 MINIOS_PROC_LINUX_NOFILE_RESOURCE = 7;
constexpr u64 MINIOS_PROC_LINUX_MEMLOCK_RESOURCE = 8;
constexpr u64 MINIOS_PROC_LINUX_OPEN_MASK = MINIOS_PROC_LINUX_ACCESS_MASK | fs::MINIOS_FS_OPEN_CREATE_MASK |
                                            fs::MINIOS_FS_OPEN_EXCLUSIVE_MASK | fs::MINIOS_FS_OPEN_APPEND_MASK |
                                            fs::MINIOS_FS_OPEN_TRUNCATE_MASK | fs::MINIOS_FS_OPEN_DIRECTORY_MASK |
                                            fs::MINIOS_FS_PIPE_NONBLOCK_MASK;
constexpr u64 MINIOS_PROC_LINUX_EXIT_MASK = 0xff;
constexpr u32 MINIOS_PROC_LINUX_PIPE_MODE = 0010000;
constexpr u32 MINIOS_PROC_LINUX_CHARACTER_MODE = 0020000;
constexpr u32 MINIOS_PROC_LINUX_DIRECTORY_MODE = 0040000;
constexpr u32 MINIOS_PROC_LINUX_SOCKET_MODE = 0140000;
constexpr u32 MINIOS_PROC_LINUX_REGULAR_MODE = 0100000;
constexpr u32 MINIOS_PROC_LINUX_SYMLINK_MODE = 0120000;
constexpr u64 MINIOS_PROC_LINUX_STAT_BLOCK_BYTES = 512;
constexpr u32 MINIOS_PROC_LINUX_AT_FDCWD = static_cast<u32>(-100);
constexpr u64 MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG = 0x100;
constexpr u64 MINIOS_PROC_LINUX_AT_REMOVEDIR_FLAG = 0x200;
constexpr u64 MINIOS_PROC_LINUX_AT_SYMLINK_FOLLOW_FLAG = 0x400;
constexpr u64 MINIOS_PROC_LINUX_AT_EACCESS_FLAG = 0x200;
constexpr u64 MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG = 0x1000;
constexpr u64 MINIOS_PROC_LINUX_AT_NO_AUTOMOUNT_FLAG = 0x800;
constexpr u64 MINIOS_PROC_LINUX_AT_HANDLE_UNIQUE_FLAG = 1;
constexpr u64 MINIOS_PROC_LINUX_AT_HANDLE_FID_FLAG = 0x200;
constexpr u64 MINIOS_PROC_LINUX_O_NOCTTY_FLAG = 0x100;
constexpr u64 MINIOS_PROC_LINUX_O_NOFOLLOW_FLAG = 0x20000;
constexpr u64 MINIOS_PROC_LINUX_O_PATH_FLAG = 0x200000;
constexpr u64 MINIOS_PROC_LINUX_RENAME_NOREPLACE_FLAG = 1;
constexpr u64 MINIOS_PROC_LINUX_ACCESS_MODE_MASK = 7;
constexpr i64 MINIOS_PROC_LINUX_EACCES_CODE = -13;
constexpr i64 MINIOS_PROC_LINUX_ENOTDIR_CODE = -20;
constexpr i64 MINIOS_PROC_LINUX_EISDIR_CODE = -21;
constexpr i64 MINIOS_PROC_LINUX_ERANGE_CODE = -34;
constexpr i64 MINIOS_PROC_LINUX_ENAMETOOLONG_CODE = -36;
constexpr i64 MINIOS_PROC_LINUX_ELOOP_CODE = -40;
constexpr i64 MINIOS_PROC_LINUX_EPERM_CODE = -1;
constexpr i64 MINIOS_PROC_LINUX_E2BIG_CODE = -7;
constexpr u32 MINIOS_PROC_LINUX_STATX_BASIC_MASK = 0x7ff;
constexpr u32 MINIOS_PROC_LINUX_STATX_MOUNT_ID = 0x1000;
constexpr u32 MINIOS_PROC_LINUX_STATX_MOUNT_ID_UNIQUE = 0x4000;
constexpr u32 MINIOS_PROC_LINUX_STATX_RESERVED_MASK = 0x80000000;
constexpr u64 MINIOS_PROC_LINUX_STATX_ATTR_MOUNT_ROOT = 0x2000;
constexpr u64 MINIOS_PROC_LINUX_STATX_ATTR_VERITY = 0x00200000ULL;
constexpr u64 MINIOS_PROC_LINUX_STATX_SYNC_TYPE_MASK = 0x6000;
struct Limit {
    u64 soft;
    u64 hard;
};
static_assert(sizeof(Limit) == 2 * sizeof(u64));
struct LinuxUtsName {
    char sysname[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    char nodename[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    char release[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    char version[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    char machine[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    char domainname[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
};
static_assert(sizeof(LinuxUtsName) == 6 * MINIOS_PROC_CONTAINER_UTS_NAME_BYTES,
              "Linux utsname layout must have six 65-byte fields");
constexpr char MINIOS_PROC_LINUX_UTS_SYSNAME[] = "Linux";
constexpr char MINIOS_PROC_LINUX_UTS_RELEASE[] = "6.12.0-minios";
constexpr char MINIOS_PROC_LINUX_UTS_LEGACY_RELEASE[] = "2.6.72-minios";
constexpr char MINIOS_PROC_LINUX_UTS_VERSION[] = "minios-riscv64";
constexpr char MINIOS_PROC_LINUX_UTS_MACHINE[] = "riscv64";

void copy_uts_field(char* destination, const char* source) {
    auto length = strlen(source);
    if (length > MINIOS_PROC_CONTAINER_UTS_NAME_CHARS) {
        length = MINIOS_PROC_CONTAINER_UTS_NAME_CHARS;
    }
    memset(destination, 0, MINIOS_PROC_CONTAINER_UTS_NAME_BYTES);
    memcpy(destination, source, length);
}
// RV64 asm-generic/stat.h 的 128 字节布局。课程文件系统未提供的时间戳保持零。
struct Stat {
    u64 device;
    u64 ino;
    u32 mode;
    u32 links;
    u32 uid;
    u32 gid;
    u64 rdev;
    u64 padding;
    i64 size;
    i32 block_size;
    i32 reserved;
    i64 blocks;
    u64 times[6];
    u64 unused;
};
static_assert(sizeof(Stat) == 128 && offsetof(Stat, size) == 48);

u32 namespace_uid(const sched::Credentials& cred, u32 global_id) {
    return userns::from_kernel_or_overflow(cred.user_ns, global_id, userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND);
}

u32 namespace_gid(const sched::Credentials& cred, u32 global_id) {
    return userns::from_kernel_or_overflow(cred.user_ns, global_id, userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND);
}

u32 stat_uid(const fs::Inode& inode) {
    const auto* const task = sched::current();
    if (!task || !task->process) {
        return inode.uid;
    }
    return namespace_uid(task->credentials, inode.uid);
}

u32 stat_gid(const fs::Inode& inode) {
    const auto* const task = sched::current();
    if (!task || !task->process) {
        return inode.gid;
    }
    return namespace_gid(task->credentials, inode.gid);
}

bool map_uid_input(const sched::Credentials& cred, u32 inside, u32& global) {
    return userns::to_kernel(cred.user_ns, inside, userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, global);
}

bool map_gid_input(const sched::Credentials& cred, u32 inside, u32& global) {
    return userns::to_kernel(cred.user_ns, inside, userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND, global);
}

i64 map_chown_ids(const sched::Credentials& cred, u64 uid_arg, u64 gid_arg, u32 current_uid, u32 current_gid, u32& uid,
                  u32& gid) {
    uid = current_uid;
    gid = current_gid;
    const auto uid_in = static_cast<u32>(uid_arg);
    const auto gid_in = static_cast<u32>(gid_arg);
    if (uid_in != UINT32_MAX) {
        if (!map_uid_input(cred, uid_in, uid)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (gid_in != UINT32_MAX) {
        if (!map_gid_input(cred, gid_in, gid)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    return 0;
}

u32 inode_mode(fs::InodeType type) {
    switch (type) {
        case fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE: {
            return MINIOS_PROC_LINUX_PIPE_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE: {
            return MINIOS_PROC_LINUX_CHARACTER_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE: {
            return MINIOS_PROC_LINUX_SOCKET_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE: {
            return MINIOS_PROC_LINUX_DIRECTORY_MODE;
        }
        case fs::InodeType::MINIOS_FS_INODE_SYMLINK_TYPE: {
            return MINIOS_PROC_LINUX_SYMLINK_MODE;
        }
        default: {
            return MINIOS_PROC_LINUX_REGULAR_MODE;
        }
    }
}

u64 effective_inode_time(u64 value) {
    return value ? value : fs::current_time_ns();
}

void split_time_ns(u64 ns, i64& seconds, u64& nanoseconds) {
    seconds = static_cast<i64>(ns / fs::MINIOS_FS_TIME_NS_PER_SECOND);
    nanoseconds = ns % fs::MINIOS_FS_TIME_NS_PER_SECOND;
}

void fill_stat_times(Stat& data, const fs::Inode& inode) {
    const u64 values[] = {effective_inode_time(inode.atime_ns), effective_inode_time(inode.mtime_ns),
                          effective_inode_time(inode.ctime_ns)};
    for (usize i = 0; i < 3; ++i) {
        i64 seconds = 0;
        u64 nanoseconds = 0;
        split_time_ns(values[i], seconds, nanoseconds);
        data.times[i * 2] = static_cast<u64>(seconds);
        data.times[i * 2 + 1] = nanoseconds;
    }
}

struct AffinityLookup {
    const sched::Task& caller;
    u32 pid = 0;
    bool setting = false;
    i64 result = MINIOS_PROC_LINUX_ESRCH_CODE;
    arch::CpuMask mask{};
};

void collect_affinity(sched::Task* task, void* raw) {
    auto& lookup = *static_cast<AffinityLookup*>(raw);
    if (!task || lookup.result != MINIOS_PROC_LINUX_ESRCH_CODE) {
        return;
    }
    if (lookup.pid && container::pid_in_namespace(*task, lookup.caller.pid_ns) != lookup.pid) {
        return;
    }
    if (!lookup.setting) {
        lookup.mask = container::task_cpus(*task);
        lookup.result = 0;
        return;
    }
    lookup.result = MINIOS_PROC_LINUX_EPERM_CODE;
    if (!lookup.caller.process || !task->process) {
        return;
    }
    {
        sync::IrqLockGuard guard(task->credential_lock);
        const auto& caller = lookup.caller.credentials;
        const auto& target = task->credentials;
        const auto owner = caller.euid == target.uid || caller.euid == target.euid;
        if (!owner && !userns::capable(caller, target.user_ns, userns::MINIOS_PROC_USERNS_CAP_SYS_NICE)) {
            return;
        }
    }
    lookup.result = container::set_task_cpus(*task, lookup.mask) ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
}

i64 affinity_call(sched::Task& caller, i32 pid, usize length, vaddr_t address, bool setting) {
    const auto count = arch::smp::online_cpus();
    const auto words = (count + arch::MINIOS_ARCH_SMP_WORD_BITS - 1) / arch::MINIOS_ARCH_SMP_WORD_BITS;
    const auto bytes = words * sizeof(u64);
    AffinityLookup lookup{caller, static_cast<u32>(pid), setting};
    if (setting) {
        const auto used = length < bytes ? length : bytes;
        if (!used) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!copy_from_user(lookup.mask.words, address, used)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    } else if (length < bytes || length % sizeof(u64) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (pid == 0) {
        collect_affinity(&caller, &lookup);
    } else {
        sched::for_each_task(collect_affinity, &lookup);
    }
    if (setting || lookup.result) {
        return lookup.result;
    }
    return copy_to_user(address, lookup.mask.words, bytes) ? static_cast<i64>(bytes) : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 get_cpu(vaddr_t cpu_out, vaddr_t node_out) {
    const auto cpu = static_cast<u32>(arch::current_cpu().cpu_index);
    constexpr u32 MINIOS_PROC_LINUX_GETCPU_UMA_NODE = 0;
    if (cpu_out) {
        if (!copy_to_user(cpu_out, &cpu, sizeof(cpu))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    if (node_out) {
        if (!copy_to_user(node_out, &MINIOS_PROC_LINUX_GETCPU_UMA_NODE, sizeof(MINIOS_PROC_LINUX_GETCPU_UMA_NODE))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    return 0;
}

u32 stat_device_minor(const fs::Inode& inode) {
    return inode.sb ? inode.sb->device_minor : 1;
}

struct FileGeometry {
    u64 size;
    u64 blocks;
    u32 block_bytes;
};

FileGeometry file_geometry(fs::Inode& inode) {
    if (const auto* const backing = fs::detail::hugetlb_storage(inode)) {
        const auto usage = backing->usage();
        return {usage.size_bytes, usage.allocated_bytes / MINIOS_PROC_LINUX_STAT_BLOCK_BYTES,
                mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES};
    }
    const auto size = inode.type == fs::InodeType::MINIOS_FS_INODE_SYMLINK_TYPE ? inode.size : fs::file_size(inode);
    const auto blocks = size / MINIOS_PROC_LINUX_STAT_BLOCK_BYTES + (size % MINIOS_PROC_LINUX_STAT_BLOCK_BYTES != 0);
    return {size, blocks, mm::MINIOS_MM_PAGE_SIZE_BYTES};
}

i64 describe(fs::Inode* inode, vaddr_t dst) {
    if (!inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    Stat data{};
    data.device = stat_device_minor(*inode);
    data.ino = inode->ino;
    data.links = inode->nlink;
    data.mode = inode_mode(inode->type) | (inode->mode & fs::MINIOS_FS_PERMISSION_MODE_MASK);
    data.uid = stat_uid(*inode);
    data.gid = stat_gid(*inode);
    const auto geometry = file_geometry(*inode);
    data.size = static_cast<i64>(geometry.size);
    data.block_size = static_cast<i32>(geometry.block_bytes);
    data.blocks = static_cast<i64>(geometry.blocks);
    fill_stat_times(data, *inode);
    return copy_to_user(dst, &data, sizeof(data)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

class FullPath {
public:
    FullPath() : data_(new char[abi::MINIOS_ABI_FILE_PATH_BYTES]) {}
    ~FullPath() { delete[] this->data_; }
    FullPath(const FullPath&) = delete;
    FullPath& operator=(const FullPath&) = delete;
    char* data() { return this->data_; }
    const char* get() const { return this->data_; }

private:
    char* data_;
};

i64 current_directory(const sched::Task& task, const char*& out) {
    if (task.process) {
        out = task.process->fs->cwd;
        return 0;
    }
    out = "/";
    return 0;
}

i64 resolve_loaded_path(sched::Task& task, i32 dirfd, const char* path, FullPath& out) {
    if (!out.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    if (path[0] == '/') {
        if (!paths::absolute("/", path, out.data(), abi::MINIOS_ABI_FILE_PATH_BYTES)) {
            return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
        }
        return 0;
    }
    if (static_cast<u32>(dirfd) == MINIOS_PROC_LINUX_AT_FDCWD) {
        const char* base = "/";
        (void)current_directory(task, base);
        if (!paths::absolute(base, path, out.data(), abi::MINIOS_ABI_FILE_PATH_BYTES)) {
            return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
        }
        return 0;
    }
    if (dirfd < 0) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const auto directory = detail::lookup(static_cast<u64>(dirfd));
    if (!directory) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (!directory->inode || directory->inode->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_ENOTDIR_CODE;
    }
    if (!directory->dentry) {
        return MINIOS_PROC_LINUX_ENOTDIR_CODE;
    }
    FullPath base;
    if (!base.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    if (!fs::get_dentry_path(directory->dentry.get(), base.data(), abi::MINIOS_ABI_FILE_PATH_BYTES,
                             directory->mount.id)) {
        return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
    }
    if (!paths::absolute(base.get(), path, out.data(), abi::MINIOS_ABI_FILE_PATH_BYTES)) {
        return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
    }
    return 0;
}

i64 resolve_path(sched::Task& task, i32 dirfd, vaddr_t address, FullPath& out, bool require_name = false) {
    syscall::detail::UserPath path;
    if (!out.data() || !path.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    bool truncated = false;
    if (!path.load(address, &truncated)) {
        return truncated ? MINIOS_PROC_LINUX_ENAMETOOLONG_CODE : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (require_name && !path.data()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    return resolve_loaded_path(task, dirfd, path.data(), out);
}

i64 normalize_mount_argument(sched::Task& task, vaddr_t address, FullPath& out) {
    if (!out.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    FullPath raw;
    if (!raw.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto resolved = resolve_path(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), address, raw);
    if (resolved) {
        return resolved;
    }
    if (!paths::normalize("/", raw.get(), out.data(), abi::MINIOS_ABI_FILE_PATH_BYTES)) {
        return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
    }
    return 0;
}

fs::Inode* lookup_xattr_inode_at(sched::Task& task, i32 dirfd, vaddr_t source, bool follow, i64& error) {
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        error = resolved;
        return nullptr;
    }
    if (!path.get()[0]) {
        error = MINIOS_PROC_LINUX_ENOENT_CODE;
        return nullptr;
    }
    fs::FileError failure{};
    auto* const inode = fs::lookup_inode(path.get(), &failure, follow);
    if (!inode) {
        error = static_cast<i64>(failure);
    }
    return inode;
}

fs::Inode* lookup_xattr_inode_fd(u64 number, i64& error) {
    const auto file = detail::lookup(number);
    if (!file || !file->inode) {
        error = MINIOS_PROC_LINUX_EBADF_CODE;
        return nullptr;
    }
    fs::inode_get_ref(file->inode);
    return file->inode;
}

i64 copy_xattr_name(vaddr_t address, char* out) {
    const auto loaded = syscall::copy_str_from_user(out, address, fs::detail::MINIOS_FS_XATTR_NAME_LIMIT + 1);
    if (!loaded) {
        return MINIOS_PROC_LINUX_ERANGE_CODE;
    }
    if (!out[0]) {
        return MINIOS_PROC_LINUX_ERANGE_CODE;
    }
    return 0;
}

i64 setxattr_inode(fs::Inode* inode, vaddr_t name_address, vaddr_t value_address, u64 size, u64 flags) {
    char name[fs::detail::MINIOS_FS_XATTR_NAME_LIMIT + 1]{};
    const auto named = copy_xattr_name(name_address, name);
    if (named) {
        return named;
    }
    if (size > fs::detail::MINIOS_FS_XATTR_VALUE_LIMIT) {
        return MINIOS_PROC_LINUX_E2BIG_CODE;
    }
    if (!size) {
        return fs::set_xattr(inode, name, nullptr, 0, static_cast<u32>(flags));
    }
    if (!value_address) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    auto* const value = new u8[static_cast<usize>(size)];
    if (!value) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    if (!copy_from_user(value, value_address, static_cast<usize>(size))) {
        delete[] value;
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    const auto result = fs::set_xattr(inode, name, value, static_cast<usize>(size), static_cast<u32>(flags));
    delete[] value;
    return result;
}

i64 setxattr_path(sched::Task& task, vaddr_t path_address, vaddr_t name_address, vaddr_t value_address, u64 size,
                  u64 flags, bool follow) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(
        lookup_xattr_inode_at(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), path_address, follow, error));
    if (!inode) {
        return error;
    }
    return setxattr_inode(inode.get(), name_address, value_address, size, flags);
}

i64 setxattr_fd(u64 fd, vaddr_t name_address, vaddr_t value_address, u64 size, u64 flags) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(lookup_xattr_inode_fd(fd, error));
    if (!inode) {
        return error;
    }
    return setxattr_inode(inode.get(), name_address, value_address, size, flags);
}

i64 getxattr_inode(fs::Inode& inode, vaddr_t name_address, vaddr_t value_address, u64 size) {
    char name[fs::detail::MINIOS_FS_XATTR_NAME_LIMIT + 1]{};
    const auto named = copy_xattr_name(name_address, name);
    if (named) {
        return named;
    }
    const auto length = fs::get_xattr(inode, name, nullptr, 0);
    if (length < 0) {
        return length;
    }
    if (!size) {
        return length;
    }
    if (size < static_cast<u64>(length)) {
        return MINIOS_PROC_LINUX_ERANGE_CODE;
    }
    if (!length) {
        return 0;
    }
    auto* const value = new u8[static_cast<usize>(length)];
    if (!value) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto copied = fs::get_xattr(inode, name, value, static_cast<usize>(length));
    if (copied != length) {
        delete[] value;
        return copied < 0 ? copied : MINIOS_PROC_LINUX_EIO_CODE;
    }
    if (!copy_to_user(value_address, value, static_cast<usize>(length))) {
        delete[] value;
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    delete[] value;
    return length;
}

i64 getxattr_path(sched::Task& task, vaddr_t path_address, vaddr_t name_address, vaddr_t value_address, u64 size,
                  bool follow) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(
        lookup_xattr_inode_at(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), path_address, follow, error));
    if (!inode) {
        return error;
    }
    return getxattr_inode(*inode, name_address, value_address, size);
}

i64 getxattr_fd(u64 fd, vaddr_t name_address, vaddr_t value_address, u64 size) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(lookup_xattr_inode_fd(fd, error));
    if (!inode) {
        return error;
    }
    return getxattr_inode(*inode, name_address, value_address, size);
}

i64 listxattr_inode(fs::Inode& inode, vaddr_t list_address, u64 size) {
    const auto total = fs::list_xattrs(inode, nullptr, 0);
    if (total < 0) {
        return total;
    }
    if (!size) {
        return total;
    }
    if (size < static_cast<u64>(total)) {
        return MINIOS_PROC_LINUX_ERANGE_CODE;
    }
    if (!total) {
        return 0;
    }
    auto* const names = new char[static_cast<usize>(total)];
    if (!names) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto copied = fs::list_xattrs(inode, names, static_cast<usize>(total));
    if (copied < 0) {
        delete[] names;
        return copied;
    }
    if (!copy_to_user(list_address, names, static_cast<usize>(copied))) {
        delete[] names;
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    delete[] names;
    return copied;
}

i64 listxattr_path(sched::Task& task, vaddr_t path_address, vaddr_t list_address, u64 size, bool follow) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(
        lookup_xattr_inode_at(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), path_address, follow, error));
    if (!inode) {
        return error;
    }
    return listxattr_inode(*inode, list_address, size);
}

i64 listxattr_fd(u64 fd, vaddr_t list_address, u64 size) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(lookup_xattr_inode_fd(fd, error));
    if (!inode) {
        return error;
    }
    return listxattr_inode(*inode, list_address, size);
}

i64 removexattr_inode(fs::Inode* inode, vaddr_t name_address) {
    char name[fs::detail::MINIOS_FS_XATTR_NAME_LIMIT + 1]{};
    const auto named = copy_xattr_name(name_address, name);
    if (named) {
        return named;
    }
    return fs::remove_xattr(inode, name);
}

i64 removexattr_path(sched::Task& task, vaddr_t path_address, vaddr_t name_address, bool follow) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(
        lookup_xattr_inode_at(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), path_address, follow, error));
    if (!inode) {
        return error;
    }
    return removexattr_inode(inode.get(), name_address);
}

i64 removexattr_fd(u64 fd, vaddr_t name_address) {
    i64 error = 0;
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(lookup_xattr_inode_fd(fd, error));
    if (!inode) {
        return error;
    }
    return removexattr_inode(inode.get(), name_address);
}

bool valid_ambient_capability(u64 capability) {
    return capability <= sched::MINIOS_SCHED_CAPABILITY_FULL_CAPABILITY_INDEX;
}

struct LinuxSockFprog {
    u16 len;
    u16 padding[3];
    u64 filter;
};
static_assert(sizeof(LinuxSockFprog) == 16);

struct LinuxSeccompNotifSizes {
    u16 seccomp_notif;
    u16 seccomp_notif_resp;
    u16 seccomp_data;
};
static_assert(sizeof(LinuxSeccompNotifSizes) == 6);

i64 install_seccomp_strict(sched::Task& task) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(proc::seccomp::state_lock());
    if (task.seccomp.mode == proc::seccomp::MINIOS_PROC_SECCOMP_MODE_STRICT) {
        return 0;
    }
    if (task.seccomp.mode != proc::seccomp::MINIOS_PROC_SECCOMP_MODE_DISABLED) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    task.seccomp.mode = proc::seccomp::MINIOS_PROC_SECCOMP_MODE_STRICT;
    return 0;
}

i64 install_seccomp_filter(sched::Task& task, u64 flags, vaddr_t address) {
    if ((flags & ~proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_KNOWN_MASK) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto tsync_flag = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC) != 0;
    const auto listener_flag = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0;
    const auto esrch_flag = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0;
    const auto killable_flag = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) != 0;
    const auto restart_flag = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV) != 0;
    if (tsync_flag && listener_flag) {
        if (!esrch_flag) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (killable_flag && !listener_flag) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (restart_flag && !listener_flag) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!task.process) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    const auto& cred = task.credentials;
    LinuxSockFprog program{};
    if (!copy_from_user(&program, address, sizeof(program))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!program.len || program.len > proc::seccomp::MINIOS_PROC_SECCOMP_MAX_INSNS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto allowed = proc::userns::capable(cred, cred.user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
    if (!task.no_new_privs && !allowed) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    if (!program.filter) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    auto* const insns = new proc::seccomp::SockFilter[program.len];
    if (!insns) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto bytes = static_cast<usize>(program.len) * sizeof(proc::seccomp::SockFilter);
    if (!copy_from_user(insns, program.filter, bytes)) {
        delete[] insns;
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    i64 error = 0;
    auto* const filter = proc::seccomp::create(program.len, insns, error);
    delete[] insns;
    if (!filter) {
        return error;
    }
    filter->log_requested = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_LOG) != 0;
    filter->wait_killable_recv = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV) != 0;
    filter->restart_before_recv = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV) != 0;
    const auto tsync = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC) != 0;
    const auto tsync_esrch = (flags & proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0;
    if (!listener_flag) {
        const auto attached = sched::seccomp_attach_filter(task, filter, tsync, tsync_esrch);
        if (attached != 0) {
            proc::seccomp::put(filter);
            return attached;
        }
        return 0;
    }
    {
        sync::IrqLockGuard guard(proc::seccomp::state_lock());
        for (auto* cursor = task.seccomp.filter; cursor; cursor = cursor->next) {
            if (proc::seccomp::notify_active(cursor->notify)) {
                proc::seccomp::put(filter);
                return MINIOS_PROC_LINUX_EBUSY_CODE;
            }
        }
    }
    filter->notify = proc::seccomp::notify_create();
    if (!filter->notify) {
        proc::seccomp::put(filter);
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto listener_fd = proc::seccomp::install_listener(task, filter);
    if (listener_fd < 0) {
        proc::seccomp::put(filter);
        return listener_fd;
    }
    const auto attached = sched::seccomp_attach_filter(task, filter, tsync, tsync_esrch);
    if (attached != 0) {
        if (task.fd_table) {
            (void)task.fd_table->close(static_cast<i32>(listener_fd));
        }
        proc::seccomp::put(filter);
        return attached;
    }
    return listener_fd;
}

i64 seccomp_action_available(vaddr_t address) {
    u32 action = 0;
    if (!copy_from_user(&action, address, sizeof(action))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    switch (action) {
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_ALLOW:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_ERRNO:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_TRAP:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_TRACE:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_LOG:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_USER_NOTIF:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_KILL_PROCESS:
        case proc::seccomp::MINIOS_PROC_SECCOMP_RET_KILL_THREAD: {
            return 0;
        }
        default: {
            return MINIOS_PROC_LINUX_EOPNOTSUPP_CODE;
        }
    }
}

i64 seccomp_notif_sizes(vaddr_t address) {
    LinuxSeccompNotifSizes sizes{};
    sizes.seccomp_notif = MINIOS_PROC_LINUX_SECCOMP_NOTIF_BYTES;
    sizes.seccomp_notif_resp = MINIOS_PROC_LINUX_SECCOMP_NOTIF_RESP_BYTES;
    sizes.seccomp_data = MINIOS_PROC_LINUX_SECCOMP_DATA_BYTES;
    if (!copy_to_user(address, &sizes, sizeof(sizes))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 seccomp_call(sched::Task& task, u64 operation, u64 flags, vaddr_t args) {
    if (operation == MINIOS_PROC_LINUX_SECCOMP_OP_STRICT) {
        if (flags || args) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return install_seccomp_strict(task);
    }
    if (operation == MINIOS_PROC_LINUX_SECCOMP_OP_FILTER) {
        return install_seccomp_filter(task, flags, args);
    }
    if (operation == MINIOS_PROC_LINUX_SECCOMP_OP_GET_ACTION_AVAIL) {
        if (flags) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return seccomp_action_available(args);
    }
    if (operation == MINIOS_PROC_LINUX_SECCOMP_OP_GET_NOTIF_SIZES) {
        if (flags) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return seccomp_notif_sizes(args);
    }
    return MINIOS_PROC_LINUX_EINVAL_CODE;
}

bool valid_vma_name_char(char ch) {
    if (ch <= 0x1f || ch >= 0x7f) {
        return false;
    }
    for (const char* p = MINIOS_PROC_LINUX_PRCTL_VMA_INVALID_CHARS; *p; ++p) {
        if (*p == ch) {
            return false;
        }
    }
    return true;
}

i64 prctl_set_vma_call(sched::Task& task, u64 option, u64 address, u64 length_in, u64 name_address) {
    if (option != MINIOS_PROC_LINUX_PRCTL_SET_VMA_ANON_NAME) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!task.mm) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (address % mm::MINIOS_MM_PAGE_SIZE_BYTES != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto page = static_cast<u64>(mm::MINIOS_MM_PAGE_SIZE_BYTES);
    if (length_in > UINT64_MAX - (page - 1)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto length = (length_in + page - 1) & ~(page - 1);
    if (length_in && !length) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (address > UINT64_MAX - length) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    char name[MINIOS_PROC_LINUX_PRCTL_VMA_NAME_BYTES]{};
    const char* name_ptr = nullptr;
    if (name_address) {
        bool terminated = false;
        for (usize i = 0; i <= MINIOS_PROC_LINUX_PRCTL_VMA_NAME_MAX_CHARS; ++i) {
            char byte = 0;
            if (!copy_from_user(&byte, name_address + i, 1)) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            if (!byte) {
                terminated = true;
                break;
            }
            if (i == MINIOS_PROC_LINUX_PRCTL_VMA_NAME_MAX_CHARS) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            if (!valid_vma_name_char(byte)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            name[i] = byte;
        }
        if (!terminated) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        name_ptr = name;
    }
    if (!length) {
        return 0;
    }
    return mm::mm_set_vma_anon_name(task.mm, static_cast<vaddr_t>(address), static_cast<usize>(length), name_ptr);
}

static i64 mdwe_control(mm::MmStruct& space, u64 option, u64 flags) {
    sync::IrqLockGuard guard(space.lock);
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_MDWE) {
        return flags ? MINIOS_PROC_LINUX_EINVAL_CODE : static_cast<i64>(space.mdwe_flags);
    }
    constexpr u64 MINIOS_PROC_LINUX_MDWE_FLAGS_MASK =
        mm::MINIOS_MM_MDWE_REFUSE_EXEC_GAIN | mm::MINIOS_MM_MDWE_NO_INHERIT_MASK;
    if ((flags & ~MINIOS_PROC_LINUX_MDWE_FLAGS_MASK) || flags == mm::MINIOS_MM_MDWE_NO_INHERIT_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (space.mdwe_flags && space.mdwe_flags != flags) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    space.mdwe_flags = flags;
    return 0;
}

static i64 thp_control(mm::MmStruct* space, u64 option, u64 disable, u64 flags) {
    if (!space) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sync::IrqLockGuard guard(space->lock);
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_THP_DISABLE) {
        if (disable || flags) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return static_cast<i64>(space->thp_disable_flags);
    }
    if (flags & ~mm::MINIOS_MM_THP_POLICY_EXCEPT_ADVISED) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!disable && flags) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    space->thp_disable_flags = disable ? mm::MINIOS_MM_THP_POLICY_DISABLE | flags : 0;
    return 0;
}

// Snapshot before user access in either direction. User memory may fault
// and a partial copy must not publish a partially updated vector.
__attribute__((noinline)) i64 auxv_control(sched::Task& task, bool replace, vaddr_t address, usize length) {
    if (!task.mm || !task.mm->auxv) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    auto& vector = *task.mm->auxv;
    u64 words[abi::MINIOS_ABI_EXEC_AUXV_WORDS]{};
    if (!replace) {
        const auto bytes = vector.read(words, length, 0, true);
        if (bytes && !copy_to_user(address, words, bytes)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return sizeof(words);
    }
    if (!userns::capable(task.credentials, nullptr, userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (length > sizeof(words)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (length && !copy_from_user(words, address, length)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    sync::IrqLockGuard guard(task.mm->lock);
    return vector.replace(words, length) ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
}

i64 set_image_address(sched::Task& task, u64 field, vaddr_t address) {
    struct LayoutField {
        vaddr_t mm::ImageLayout::* member;
        bool needs_vma;
    };
    // Linux PR_SET_MM fields 1 through 11. Their order differs from the
    // structure used by PR_SET_MM_MAP, notably for stack and heap.
    using Layout = mm::ImageLayout;
    constexpr LayoutField MINIOS_PROC_LINUX_MM_FIELDS[] = {
        {nullptr, false},
        {&Layout::start_code, false},
        {&Layout::end_code, false},
        {&Layout::start_data, false},
        {&Layout::end_data, false},
        {&Layout::start_stack, true},
        {&Layout::start_brk, false},
        {&Layout::brk, false},
        {&Layout::arg_start, true},
        {&Layout::arg_end, true},
        {&Layout::env_start, true},
        {&Layout::env_end, true},
    };
    static_assert(sizeof(MINIOS_PROC_LINUX_MM_FIELDS) / sizeof(LayoutField) == MINIOS_PROC_LINUX_PRCTL_MM_AUXV);
    if (!userns::capable(task.credentials, nullptr, userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!task.mm || (!field || field >= MINIOS_PROC_LINUX_PRCTL_MM_AUXV)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto& entry = MINIOS_PROC_LINUX_MM_FIELDS[field];
    auto& space = *task.mm;
    sync::IrqLockGuard guard(space.lock);
    auto proposed = space.layout;
    proposed.*entry.member = address;
    if (!proposed.valid()) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (entry.needs_vma) {
        // Linux find_vma accepts the next VMA after a gap. The last end
        // in the sorted list is sufficient to answer this existence query.
        if (space.vmas.empty() || address >= lib::container_of(space.vmas.prev, &mm::VmArea::link)->end) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    space.layout = proposed;
    return 0;
}

i64 check_image_file(const fs::File* file) {
    if (!file || !file->inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const auto& inode = *file->inode;
    if (inode.type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE || fs::mount_noexec(inode)) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    return fs::permission_allowed(inode, fs::MINIOS_FS_PERMISSION_EXECUTE_MASK) ? 0 : MINIOS_PROC_LINUX_EACCES_CODE;
}

using SavedAuxv = u64[abi::MINIOS_ABI_EXEC_AUXV_WORDS];
struct ImageMap {
    mm::ImageLayout layout;
    vaddr_t auxv;
    u32 auxv_bytes;
    u32 exe_fd;
};
constexpr u32 MINIOS_PROC_LINUX_MM_MAP_BYTES = 104;
constexpr usize MINIOS_PROC_LINUX_MM_MAP_AUXV_OFFSET = 88;
constexpr u32 MINIOS_PROC_LINUX_MM_MAP_KEEP_FILE = UINT32_MAX;
static_assert(sizeof(ImageMap) == MINIOS_PROC_LINUX_MM_MAP_BYTES);
static_assert(offsetof(ImageMap, auxv) == MINIOS_PROC_LINUX_MM_MAP_AUXV_OFFSET);

// All user inputs and any file reference have been acquired. Serialize
// the last mapping check and publication with fork, mmap and brk. Drop
// the displaced file only after releasing the address space lock.
i64 publish_image(mm::MmStruct& space, detail::FileRef& file, const mm::ImageLayout* layout, const SavedAuxv* auxv) {
    detail::FileRef old(nullptr);
    sync::IrqLockGuard guard(space.lock);
    if (file && space.executable_mapped_locked()) {
        return MINIOS_PROC_LINUX_EBUSY_CODE;
    }
    if (auxv && (!space.auxv || !space.auxv->replace(*auxv, sizeof(*auxv)))) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (file) {
        old.reset(space.executable.release());
        space.executable.reset(file.release());
    }
    if (layout) {
        space.layout = *layout;
    }
    return 0;
}

i64 set_image_file(sched::Task& task, u32 fd) {
    if (!userns::capable(task.credentials, nullptr, userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    auto file = detail::lookup(fd);
    const auto error = check_image_file(file.get());
    return error ? error : publish_image(*task.mm, file, nullptr, nullptr);
}

__attribute__((noinline)) i64 restore_image_map(sched::Task& task, vaddr_t address, usize bytes) {
    if (bytes != sizeof(ImageMap) || !task.mm) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    ImageMap request{};
    if (!copy_from_user(&request, address, sizeof(request))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!request.layout.valid()) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    // Unlike PR_SET_MM_AUXV, a short vector here replaces the entire saved
    // vector. Its unused suffix and final AT_NULL pair must be zero.
    SavedAuxv words{};
    if (request.auxv_bytes) {
        if (!request.auxv || request.auxv_bytes > sizeof(words)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!copy_from_user(words, request.auxv, request.auxv_bytes)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    detail::FileRef file(nullptr);
    if (request.exe_fd != MINIOS_PROC_LINUX_MM_MAP_KEEP_FILE) {
        const auto& cred = task.credentials;
        constexpr u64 MINIOS_PROC_LINUX_MM_RESTORE_CAPS =
            userns::MINIOS_PROC_USERNS_CAP_CHECKPOINT_RESTORE | userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN;
        if (!userns::capable(cred, cred.user_ns, MINIOS_PROC_LINUX_MM_RESTORE_CAPS)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        file.reset(detail::lookup(request.exe_fd).release());
        const auto error = check_image_file(file.get());
        if (error) {
            return error;
        }
    }
    return publish_image(*task.mm, file, &request.layout, request.auxv_bytes ? &words : nullptr);
}

i64 set_mm_control(sched::Task& task, u64 field, vaddr_t address, usize bytes, u64 reserved) {
    if (reserved) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (field == MINIOS_PROC_LINUX_PRCTL_MM_MAP_SIZE) {
        const auto copied =
            copy_to_user(address, &MINIOS_PROC_LINUX_MM_MAP_BYTES, sizeof(MINIOS_PROC_LINUX_MM_MAP_BYTES));
        return copied ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (field == MINIOS_PROC_LINUX_PRCTL_MM_MAP) {
        return restore_image_map(task, address, bytes);
    }
    if (field == MINIOS_PROC_LINUX_PRCTL_MM_AUXV) {
        return auxv_control(task, true, address, bytes);
    }
    if (bytes || !task.mm) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (field == MINIOS_PROC_LINUX_PRCTL_MM_EXE_FILE) {
        return set_image_file(task, static_cast<u32>(address));
    }
    return set_image_address(task, field, address);
}

i64 prctl_call(sched::Task& task, u64 option, u64 arg2, u64 arg3, u64 arg4, u64 arg5) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_VMA) {
        return prctl_set_vma_call(task, arg2, arg3, arg4, arg5);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_PTRACER) {
        return proc::ptrace::yama_set_ptracer(task, arg2);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_MM) {
        return set_mm_control(task, arg2, arg3, arg4, arg5);
    }
    if (arg4 || arg5) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    auto& process = *task.process;
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_MDWE || option == MINIOS_PROC_LINUX_PRCTL_SET_MDWE) {
        if (!task.mm || arg3) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return mdwe_control(*task.mm, option, arg2);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_DUMPABLE) {
        return process.dumpable.load() ? 1 : 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_DUMPABLE) {
        if (arg2 > 1) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        process.dumpable.store(arg2 != 0);
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_CHILD_SUBREAPER) {
        process.child_subreaper = arg2 != 0;
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_CHILD_SUBREAPER) {
        i32 value = process.child_subreaper ? 1 : 0;
        return copy_to_user(arg2, &value, sizeof(value)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_TIMERSLACK) {
        return static_cast<i64>(task.timer_slack_ns.load());
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_TIMERSLACK) {
        task.timer_slack_ns.store(arg2 ? arg2 : sched::MINIOS_SCHED_TIMER_SLACK_DEFAULT_NS);
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_TIMING) {
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_TIMING) {
        return arg2 == 0 ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_SECCOMP) {
        u32 mode = 0;
        u32 filter_count = 0;
        proc::seccomp::snapshot_status(task.seccomp, mode, filter_count);
        return static_cast<i64>(mode);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_SECCOMP) {
        if (arg2 == proc::seccomp::MINIOS_PROC_SECCOMP_MODE_STRICT) {
            return install_seccomp_strict(task);
        }
        if (arg2 == proc::seccomp::MINIOS_PROC_SECCOMP_MODE_FILTER) {
            return install_seccomp_filter(task, 0, arg3);
        }
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_THP_DISABLE || option == MINIOS_PROC_LINUX_PRCTL_SET_THP_DISABLE) {
        return thp_control(task.mm, option, arg2, arg3);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_IO_FLUSHER) {
        const auto allowed =
            proc::userns::capable(task.credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE);
        if (!allowed || arg3) {
            return allowed ? MINIOS_PROC_LINUX_EINVAL_CODE : MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (arg2 > 1) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        task.io_flusher = arg2 != 0;
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_IO_FLUSHER) {
        const auto allowed =
            proc::userns::capable(task.credentials, nullptr, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE);
        if (!allowed) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (arg2 || arg3) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return task.io_flusher ? 1 : 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_AUXV) {
        return auxv_control(task, false, arg2, arg3);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_TID_ADDRESS) {
        if (arg3) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        u64 address = task.clear_child_tid;
        return copy_to_user(arg2, &address, sizeof(address)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_NO_NEW_PRIVS) {
        if (arg2 != 1 || arg3 != 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        task.no_new_privs = true;
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_NO_NEW_PRIVS) {
        return task.no_new_privs ? 1 : 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_PDEATHSIG) {
        if (arg2 > sched::MINIOS_SCHED_SIGNAL_NUMBER_LIMIT) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        task.pdeath_signal.store(static_cast<u32>(arg2));
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_PDEATHSIG) {
        const auto signal = task.pdeath_signal.load();
        return copy_to_user(arg2, &signal, sizeof(signal)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_NAME) {
        char name[MINIOS_PROC_LINUX_PRCTL_NAME_BYTES]{};
        for (usize i = 0; i < MINIOS_PROC_LINUX_PRCTL_NAME_CHARS; ++i) {
            char byte = 0;
            if (!copy_from_user(&byte, arg2 + i, 1)) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            name[i] = byte;
            if (!byte) {
                break;
            }
        }
        task.set_comm(name, MINIOS_PROC_LINUX_PRCTL_NAME_CHARS);
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_NAME) {
        char name[MINIOS_PROC_LINUX_PRCTL_NAME_BYTES]{};
        (void)task.snapshot_name(name, sizeof(name));
        return copy_to_user(arg2, name, sizeof(name)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    sync::IrqLockGuard capabilities(task.credential_lock);
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_KEEPCAPS) {
        return (task.credentials.securebits & sched::MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK) != 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_KEEPCAPS) {
        if (arg2 > 1) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (task.credentials.securebits & sched::MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK_LOCKED) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (arg2) {
            task.credentials.securebits |= sched::MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK;
        } else {
            task.credentials.securebits &= ~sched::MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK;
        }
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_GET_SECUREBITS) {
        return static_cast<i64>(task.credentials.securebits);
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_SET_SECUREBITS) {
        const auto lock_change = ((task.credentials.securebits & sched::MINIOS_SCHED_SECUREBITS_LOCK_MASK) >> 1) &
                                 (task.credentials.securebits ^ arg2);
        if (lock_change != 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if ((task.credentials.securebits & sched::MINIOS_SCHED_SECUREBITS_LOCK_MASK & ~arg2) != 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if ((arg2 & ~sched::MINIOS_SCHED_SECUREBITS_ALL_MASK) != 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if ((task.credentials.cap_effective & sched::MINIOS_SCHED_CAPABILITY_BIT_SETPCAP) == 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        task.credentials.securebits = arg2;
        return 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_CAPBSET_READ) {
        if (arg3 || !valid_ambient_capability(arg2)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        return (task.credentials.cap_bounding & (1ULL << arg2)) != 0;
    }
    if (option == MINIOS_PROC_LINUX_PRCTL_CAPBSET_DROP) {
        if (arg3) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!valid_ambient_capability(arg2)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if ((task.credentials.cap_effective & sched::MINIOS_SCHED_CAPABILITY_BIT_SETPCAP) == 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        task.credentials.cap_bounding &= ~(1ULL << arg2);
        return 0;
    }
    if (option != MINIOS_PROC_LINUX_PRCTL_CAP_AMBIENT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (arg2 == MINIOS_PROC_LINUX_CAP_AMBIENT_CLEAR_ALL) {
        if (arg3) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        task.credentials.cap_ambient = 0;
        return 0;
    }
    if (!valid_ambient_capability(arg3)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto mask = 1ULL << arg3;
    if (arg2 == MINIOS_PROC_LINUX_CAP_AMBIENT_IS_SET) {
        return (task.credentials.cap_ambient & mask) != 0;
    }
    if (arg2 == MINIOS_PROC_LINUX_CAP_AMBIENT_RAISE) {
        const auto ambient_blocked =
            (task.credentials.securebits & sched::MINIOS_SCHED_SECUREBITS_NO_CAP_AMBIENT_RAISE_MASK) != 0;
        if (ambient_blocked || (task.credentials.cap_permitted & mask) == 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if ((task.credentials.cap_inheritable & mask) == 0) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        task.credentials.cap_ambient |= mask;
        return 0;
    }
    if (arg2 == MINIOS_PROC_LINUX_CAP_AMBIENT_LOWER) {
        task.credentials.cap_ambient &= ~mask;
        return 0;
    }
    return MINIOS_PROC_LINUX_EINVAL_CODE;
}

i64 open_at(sched::Task& task, i32 dirfd, vaddr_t source, u64 flags, u64 mode) {
    const auto access = flags & MINIOS_PROC_LINUX_ACCESS_MASK;
    if (access == MINIOS_PROC_LINUX_ACCESS_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    if (flags & MINIOS_PROC_LINUX_O_PATH_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (flags & MINIOS_PROC_LINUX_O_NOFOLLOW_FLAG) {
        fs::FileError error = fs::FileError::MINIOS_FS_ERROR_NONE_CODE;
        lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, false));
        if (inode && inode->type == fs::InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
            return MINIOS_PROC_LINUX_ELOOP_CODE;
        }
        if (!inode && error != fs::FileError::MINIOS_FS_ERROR_MISSING_CODE) {
            return static_cast<i64>(error);
        }
    }
    const auto requested = static_cast<u32>(flags & MINIOS_PROC_LINUX_OPEN_MASK);
    const auto opened = task.fd_table->open_fd(path.get(), requested, 0, fs::OpenPolicy::MINIOS_FS_OPEN_LINUX_POLICY,
                                               flags & MINIOS_PROC_LINUX_CLOEXEC_FLAG,
                                               static_cast<u32>(mode & fs::MINIOS_FS_PERMISSION_MODE_MASK));
    if (opened < 0) {
        return opened;
    }
    if ((flags & MINIOS_PROC_LINUX_O_NOCTTY_FLAG) == 0) {
        const auto file = detail::lookup(static_cast<u64>(opened));
        if (file) {
            fs::tty_auto_acquire(*file);
        }
    }
    return opened;
}

i64 name_to_handle_at_call(sched::Task& task, i32 dirfd, vaddr_t source, u64 handle, u64 mount_id, u64 flags) {
    constexpr u64 MINIOS_PROC_LINUX_HANDLE_ALLOWED_FLAGS =
        MINIOS_PROC_LINUX_AT_SYMLINK_FOLLOW_FLAG | MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG |
        MINIOS_PROC_LINUX_AT_HANDLE_UNIQUE_FLAG | MINIOS_PROC_LINUX_AT_HANDLE_FID_FLAG;
    if (flags & ~MINIOS_PROC_LINUX_HANDLE_ALLOWED_FLAGS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto unique = (flags & MINIOS_PROC_LINUX_AT_HANDLE_UNIQUE_FLAG) != 0;
    syscall::detail::UserPath raw;
    if (!raw.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    bool truncated = false;
    if (!raw.load(source, &truncated)) {
        return truncated ? MINIOS_PROC_LINUX_ENAMETOOLONG_CODE : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!raw.data()[0] && !(flags & MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG)) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    if (!raw.data()[0] && static_cast<u32>(dirfd) != MINIOS_PROC_LINUX_AT_FDCWD) {
        if (dirfd < 0) {
            return MINIOS_PROC_LINUX_EBADF_CODE;
        }
        const auto file = detail::lookup(static_cast<u64>(dirfd));
        if (!file || !file->inode) {
            return MINIOS_PROC_LINUX_EBADF_CODE;
        }
        return fs::name_to_handle_at_file(*file, handle, mount_id, unique);
    }
    FullPath path;
    const auto resolved = resolve_loaded_path(task, dirfd, raw.data(), path);
    if (resolved) {
        return resolved;
    }
    const bool follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_FOLLOW_FLAG) != 0;
    return fs::name_to_handle_at_path(path.get(), follow, handle, mount_id, unique);
}

i64 open_by_handle_at_call(sched::Task& task, i32 mount_fd, u64 handle, u64 flags) {
    if (!task.fd_table) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const auto mount_file = detail::lookup(static_cast<u64>(mount_fd));
    if (!mount_file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!proc::userns::capable(task.credentials, nullptr, MINIOS_PROC_LINUX_CAP_DAC_READ_SEARCH)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    fs::File* opened = nullptr;
    bool close_exec = false;
    const auto result =
        fs::open_by_handle_at_file(mount_file.get(), handle, static_cast<u32>(flags), close_exec, opened);
    if (result < 0) {
        return result;
    }
    const auto fd = task.fd_table->alloc_fd_from(opened, 0, close_exec);
    if (fd < 0) {
        fs::close(opened);
        return fd;
    }
    return fd;
}

i64 rename_paths(sched::Task& task, i32 olddirfd, vaddr_t first, i32 newdirfd, vaddr_t second, u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_RENAME_NOREPLACE_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath source;
    FullPath destination;
    const auto src = resolve_path(task, olddirfd, first, source);
    if (src) {
        return src;
    }
    const auto dst = resolve_path(task, newdirfd, second, destination);
    if (dst) {
        return dst;
    }
    if (!source.get()[0] || !destination.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto renamed = fs::rename(source.get(), destination.get(), flags != 0);
    return static_cast<i64>(renamed);
}

struct StatxTimestamp {
    i64 seconds;
    u32 nanos;
    u32 reserved;
};
constexpr usize MINIOS_PROC_LINUX_STATX_SPARE_WORDS = 13;
constexpr usize MINIOS_PROC_LINUX_STATX_MOUNT_OFFSET = 144;
struct Statx {
    u32 mask;
    u32 block_size;
    u64 attributes;
    u32 links;
    u32 uid;
    u32 gid;
    u16 mode;
    u16 reserved0;
    u64 ino;
    u64 size;
    u64 blocks;
    u64 attributes_mask;
    StatxTimestamp atime;
    StatxTimestamp btime;
    StatxTimestamp ctime;
    StatxTimestamp mtime;
    u32 rdevice_major;
    u32 rdevice_minor;
    u32 device_major;
    u32 device_minor;
    u64 mount_id;
    u64 reserved[MINIOS_PROC_LINUX_STATX_SPARE_WORDS];
};
static_assert(sizeof(Statx) == 256);
static_assert(offsetof(Statx, mount_id) == MINIOS_PROC_LINUX_STATX_MOUNT_OFFSET);

void fill_statx_times(Statx& data, const fs::Inode& inode) {
    i64 seconds = 0;
    u64 nanoseconds = 0;
    split_time_ns(effective_inode_time(inode.atime_ns), seconds, nanoseconds);
    data.atime = {seconds, static_cast<u32>(nanoseconds), 0};
    split_time_ns(effective_inode_time(inode.ctime_ns), seconds, nanoseconds);
    data.ctime = {seconds, static_cast<u32>(nanoseconds), 0};
    split_time_ns(effective_inode_time(inode.mtime_ns), seconds, nanoseconds);
    data.mtime = {seconds, static_cast<u32>(nanoseconds), 0};
}

void fill_statx_attributes(Statx& data, const fs::Inode& inode) {
    if (!inode.verity_active) {
        return;
    }
    data.attributes |= MINIOS_PROC_LINUX_STATX_ATTR_VERITY;
    data.attributes_mask |= MINIOS_PROC_LINUX_STATX_ATTR_VERITY;
}

constexpr usize MINIOS_PROC_LINUX_STATFS_SPARE_WORDS = 4;
constexpr usize MINIOS_PROC_LINUX_STATFS_RESULT_BYTES = 120;
constexpr usize MINIOS_PROC_LINUX_STATFS_FLAGS_OFFSET = 80;
struct Statfs {
    u64 type;
    u64 block_bytes;
    u64 blocks;
    u64 free_blocks;
    u64 available_blocks;
    u64 files;
    u64 free_files;
    u64 id;  // RV64 little-endian pair of 32-bit fsid words.
    u64 name_limit;
    u64 fragment_bytes;
    u64 flags;
    u64 spare[MINIOS_PROC_LINUX_STATFS_SPARE_WORDS];
};
static_assert(sizeof(Statfs) == MINIOS_PROC_LINUX_STATFS_RESULT_BYTES);
static_assert(offsetof(Statfs, flags) == MINIOS_PROC_LINUX_STATFS_FLAGS_OFFSET);

u64 statfs_flags(u64 mount_flags) {
    constexpr u64 MINIOS_PROC_LINUX_STATFS_VALID = 0x20;
    constexpr u64 MINIOS_PROC_LINUX_STATFS_RELATIME = 0x1000;
    constexpr u64 MINIOS_PROC_LINUX_STATFS_NOSYMFOLLOW = 0x2000;
    constexpr u64 MINIOS_PROC_LINUX_STATFS_DIRECT_FLAGS =
        fs::MINIOS_FS_MOUNT_READONLY_FLAG | fs::MINIOS_FS_MOUNT_NOSUID_FLAG | fs::MINIOS_FS_MOUNT_NODEV_FLAG |
        fs::MINIOS_FS_MOUNT_NOEXEC_FLAG | fs::MINIOS_FS_MOUNT_SYNCHRONOUS_FLAG | fs::MINIOS_FS_MOUNT_NOATIME_FLAG |
        fs::MINIOS_FS_MOUNT_NODIRATIME_FLAG;
    auto flags = MINIOS_PROC_LINUX_STATFS_VALID | (mount_flags & MINIOS_PROC_LINUX_STATFS_DIRECT_FLAGS);
    if (!(mount_flags & (fs::MINIOS_FS_MOUNT_STRICTATIME_FLAG | fs::MINIOS_FS_MOUNT_NOATIME_FLAG))) {
        flags |= MINIOS_PROC_LINUX_STATFS_RELATIME;
    }
    if (mount_flags & fs::MINIOS_FS_MOUNT_NOSYMFOLLOW_FLAG) {
        flags |= MINIOS_PROC_LINUX_STATFS_NOSYMFOLLOW;
    }
    return flags;
}

i64 describe_filesystem(const fs::Inode* inode, vaddr_t destination) {
    if (!inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    fs::FilesystemStats stats{};
    const auto error = fs::filesystem_stats(*inode, stats);
    if (error != fs::FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return static_cast<i64>(error);
    }
    const auto& usage = stats.usage;
    const Statfs result{.type = stats.magic,
                        .block_bytes = usage.block_bytes,
                        .blocks = usage.blocks,
                        .free_blocks = usage.free_blocks,
                        .available_blocks = usage.free_blocks,
                        .files = usage.files,
                        .free_files = usage.free_files,
                        .id = stats.id,
                        .name_limit = abi::MINIOS_ABI_FILE_NAME_LIMIT,
                        .fragment_bytes = usage.block_bytes,
                        .flags = statfs_flags(stats.mount_flags),
                        .spare = {}};
    return copy_to_user(destination, &result, sizeof(result)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 statfs_call(sched::Task& task, vaddr_t source, vaddr_t destination) {
    FullPath path;
    const auto resolved = resolve_path(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), source, path, true);
    if (resolved) {
        return resolved;
    }
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, true));
    return inode ? describe_filesystem(inode.get(), destination) : static_cast<i64>(error);
}

i64 stat_at(sched::Task& task, i32 dirfd, vaddr_t source, vaddr_t stat_address, u64 flags) {
    if (flags & ~(MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG | MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (flags & MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG) {
        syscall::detail::UserPath raw;
        if (!raw.data()) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        const auto loaded = raw.load(source);
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!raw.data()[0]) {
            if (dirfd < 0) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            const auto file = detail::lookup(static_cast<u64>(dirfd));
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            return describe(file->inode, stat_address);
        }
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) == 0;
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, follow));
    if (!inode) {
        return static_cast<i64>(error);
    }
    return describe(inode.get(), stat_address);
}

i64 describe_statx(fs::Inode& inode, const fs::MountIdentity& mount, u64 mask, vaddr_t dst) {
    Statx data{};
    data.mask = MINIOS_PROC_LINUX_STATX_BASIC_MASK;
    const auto geometry = file_geometry(inode);
    data.block_size = geometry.block_bytes;
    data.links = inode.nlink;
    data.uid = stat_uid(inode);
    data.gid = stat_gid(inode);
    data.mode = static_cast<u16>(inode_mode(inode.type) | (inode.mode & fs::MINIOS_FS_PERMISSION_MODE_MASK));
    data.ino = inode.ino;
    data.size = geometry.size;
    data.blocks = geometry.blocks;
    data.device_minor = stat_device_minor(inode);
    fill_statx_times(data, inode);
    fill_statx_attributes(data, inode);
    if (mount.id) {
        const auto unique = (mask & MINIOS_PROC_LINUX_STATX_MOUNT_ID_UNIQUE) != 0;
        data.mask |= unique ? MINIOS_PROC_LINUX_STATX_MOUNT_ID_UNIQUE : MINIOS_PROC_LINUX_STATX_MOUNT_ID;
        data.mount_id = unique ? mount.unique_id() : mount.id;
        data.attributes_mask |= MINIOS_PROC_LINUX_STATX_ATTR_MOUNT_ROOT;
        if (mount.root_ino == inode.ino) {
            data.attributes |= MINIOS_PROC_LINUX_STATX_ATTR_MOUNT_ROOT;
        }
    }
    return copy_to_user(dst, &data, sizeof(data)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 statx_at(sched::Task& task, i32 dirfd, vaddr_t source, u64 flags, u64 mask, vaddr_t dst) {
    constexpr u64 MINIOS_PROC_LINUX_STATX_ALLOWED_FLAGS =
        MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG | MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG |
        MINIOS_PROC_LINUX_AT_NO_AUTOMOUNT_FLAG | MINIOS_PROC_LINUX_STATX_SYNC_TYPE_MASK;
    if ((flags & ~MINIOS_PROC_LINUX_STATX_ALLOWED_FLAGS) || (mask & MINIOS_PROC_LINUX_STATX_RESERVED_MASK)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if ((flags & MINIOS_PROC_LINUX_STATX_SYNC_TYPE_MASK) == MINIOS_PROC_LINUX_STATX_SYNC_TYPE_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    syscall::detail::UserPath raw;
    if (!raw.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto allow_empty = (flags & MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG) != 0;
    if (source || !allow_empty) {
        bool truncated = false;
        if (!raw.load(source, &truncated)) {
            return truncated ? MINIOS_PROC_LINUX_ENAMETOOLONG_CODE : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    const auto empty = !source || !raw.data()[0];
    if (empty && !allow_empty) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    if (empty && static_cast<u32>(dirfd) != MINIOS_PROC_LINUX_AT_FDCWD) {
        const auto file = detail::lookup(static_cast<u32>(dirfd));
        if (!file || !file->inode) {
            return MINIOS_PROC_LINUX_EBADF_CODE;
        }
        return describe_statx(*file->inode, file->mount, mask, dst);
    }
    FullPath path;
    constexpr char MINIOS_PROC_LINUX_STATX_CURRENT_DIR[] = ".";
    const auto resolved =
        resolve_loaded_path(task, dirfd, empty ? MINIOS_PROC_LINUX_STATX_CURRENT_DIR : raw.data(), path);
    if (resolved) {
        return resolved;
    }
    const auto follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) == 0;
    fs::FileError error{};
    fs::MountIdentity mount{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, follow, &mount));
    return inode ? describe_statx(*inode, mount, mask, dst) : static_cast<i64>(error);
}

bool has_capability(const sched::Credentials& cred, u64 capability);
bool has_inode_capability(const sched::Credentials& cred, const fs::Inode& inode, u64 capability);

i64 utimensat_call(sched::Task& task, i32 dirfd, vaddr_t source, vaddr_t times_address, u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) == 0;
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, follow));
    if (!inode) {
        return static_cast<i64>(error);
    }
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (fs::mount_readonly(*inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    if (!has_inode_capability(task.credentials, *inode, sched::MINIOS_SCHED_CAPABILITY_BIT_FOWNER) &&
        task.credentials.fsuid != inode->uid) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    const auto now = fs::current_time_ns();
    auto atime = effective_inode_time(inode->atime_ns);
    auto mtime = effective_inode_time(inode->mtime_ns);
    if (times_address) {
        struct UserTimespec {
            i64 seconds;
            i64 nanoseconds;
        };
        UserTimespec times[2]{};
        if (!copy_from_user(times, times_address, sizeof(times))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        const auto convert = [now](const UserTimespec& value, u64 current, u64& out) -> bool {
            if (value.nanoseconds == MINIOS_PROC_LINUX_UTIME_NOW_VALUE) {
                out = now;
                return true;
            }
            if (value.nanoseconds == MINIOS_PROC_LINUX_UTIME_OMIT_VALUE) {
                out = current;
                return true;
            }
            if (value.seconds < 0 || value.nanoseconds < 0) {
                return false;
            }
            if (value.nanoseconds >= static_cast<i64>(fs::MINIOS_FS_TIME_NS_PER_SECOND)) {
                return false;
            }
            const auto seconds = static_cast<u64>(value.seconds);
            const auto nanos = static_cast<u64>(value.nanoseconds);
            if (seconds > (UINT64_MAX - nanos) / fs::MINIOS_FS_TIME_NS_PER_SECOND) {
                return false;
            }
            out = seconds * fs::MINIOS_FS_TIME_NS_PER_SECOND + nanos;
            return true;
        };
        if (!convert(times[0], atime, atime) || !convert(times[1], mtime, mtime)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    return fs::change_times(inode.get(), atime, mtime) ? 0 : MINIOS_PROC_LINUX_EIO_CODE;
}

i64 mkdir_at(sched::Task& task, i32 dirfd, vaddr_t source, u64 mode) {
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto created = fs::make_directory(path.get(), static_cast<u32>(mode & fs::MINIOS_FS_PERMISSION_MODE_MASK));
    return static_cast<i64>(created);
}

i64 unlink_at(sched::Task& task, i32 dirfd, vaddr_t source, u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_AT_REMOVEDIR_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto removed = fs::unlink_path(path.get(), (flags & MINIOS_PROC_LINUX_AT_REMOVEDIR_FLAG) != 0, nullptr);
    return static_cast<i64>(removed);
}

i64 symlink_at(sched::Task& task, vaddr_t target_address, i32 dirfd, vaddr_t link_address) {
    syscall::detail::UserPath target;
    if (!target.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto loaded = target.load(target_address);
    if (!loaded) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!target.data()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    FullPath link;
    const auto resolved = resolve_path(task, dirfd, link_address, link);
    if (resolved) {
        return resolved;
    }
    if (!link.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto created = fs::create_symlink(target.data(), link.get());
    return static_cast<i64>(created);
}

i64 readlink_at(sched::Task& task, i32 dirfd, vaddr_t source, vaddr_t dst, u64 capacity) {
    if (!capacity) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    FullPath target;
    if (!target.data()) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto length = fs::readlink(path.get(), target.data(), abi::MINIOS_ABI_FILE_PATH_BYTES);
    if (length < 0) {
        return length;
    }
    const auto copied =
        static_cast<usize>(length) < capacity ? static_cast<usize>(length) : static_cast<usize>(capacity);
    if (!copied) {
        return 0;
    }
    if (!copy_to_user(dst, target.data(), copied)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return static_cast<i64>(copied);
}

i64 link_at(sched::Task& task, i32 olddirfd, vaddr_t old_address, i32 newdirfd, vaddr_t new_address, u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_AT_SYMLINK_FOLLOW_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath source;
    FullPath destination;
    const auto src = resolve_path(task, olddirfd, old_address, source);
    if (src) {
        return src;
    }
    const auto dst = resolve_path(task, newdirfd, new_address, destination);
    if (dst) {
        return dst;
    }
    if (!source.get()[0] || !destination.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto linked =
        fs::create_link(source.get(), destination.get(), (flags & MINIOS_PROC_LINUX_AT_SYMLINK_FOLLOW_FLAG) != 0);
    return static_cast<i64>(linked);
}

i64 access_at(sched::Task& task, i32 dirfd, vaddr_t source, u64 mode, u64 flags) {
    if (mode & ~MINIOS_PROC_LINUX_ACCESS_MODE_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (flags & ~(MINIOS_PROC_LINUX_AT_EACCESS_FLAG | MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) == 0;
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, follow));
    if (!inode) {
        return static_cast<i64>(error);
    }
    if (!mode) {
        return 0;
    }
    return fs::access_allowed(*inode, static_cast<u32>(mode)) ? 0 : MINIOS_PROC_LINUX_EACCES_CODE;
}

i64 getcwd_call(sched::Task& task, vaddr_t dst, u64 size) {
    if (!size) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const char* cwd = "/";
    (void)current_directory(task, cwd);
    const auto length = strlen(cwd) + 1;
    if (length > size) {
        return MINIOS_PROC_LINUX_ERANGE_CODE;
    }
    if (!copy_to_user(dst, cwd, length)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return static_cast<i64>(length);
}

i64 chdir_call(sched::Task& task, vaddr_t source) {
    FullPath path;
    const auto resolved = resolve_path(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    fs::FileError error{};
    const auto entry = fs::path_lookup(path.get(), false, &error);
    if (!entry) {
        return static_cast<i64>(error);
    }
    const auto* const inode = entry->inode.load();
    if (!inode || inode->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_ENOTDIR_CODE;
    }
    if (!fs::permission_allowed(*inode, fs::MINIOS_FS_PERMISSION_EXECUTE_MASK)) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    if (!fs::get_dentry_path(entry.get(), task.process->fs->cwd, abi::MINIOS_ABI_FILE_PATH_BYTES)) {
        return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
    }
    return 0;
}

i64 fchdir_call(sched::Task& task, u64 number) {
    const auto file = detail::lookup(number);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (!file->inode || file->inode->type != fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_ENOTDIR_CODE;
    }
    if (!file->dentry || !fs::get_dentry_path(file->dentry.get(), task.process->fs->cwd,
                                              abi::MINIOS_ABI_FILE_PATH_BYTES, file->mount.id)) {
        return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
    }
    return 0;
}

i64 chmod_call(sched::Task& task, i32 dirfd, vaddr_t source, u64 mode, u64 flags) {
    if (flags & ~MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) == 0;
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, follow));
    if (!inode) {
        return static_cast<i64>(error);
    }
    if (inode->type == fs::InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (fs::mount_readonly(*inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    return fs::change_mode(inode.get(), static_cast<u32>(mode & fs::MINIOS_FS_PERMISSION_MODE_MASK))
               ? 0
               : MINIOS_PROC_LINUX_EPERM_CODE;
}

i64 fchmod_call(u64 number, u64 mode) {
    const auto file = detail::lookup(number);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (fs::mount_readonly(*file->inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    return fs::change_mode(file->inode, static_cast<u32>(mode & fs::MINIOS_FS_PERMISSION_MODE_MASK))
               ? 0
               : MINIOS_PROC_LINUX_EPERM_CODE;
}

i64 chown_call(sched::Task& task, i32 dirfd, vaddr_t source, u64 uid_arg, u64 gid_arg, u64 flags) {
    if (flags & ~(MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG | MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (flags & MINIOS_PROC_LINUX_AT_EMPTY_PATH_FLAG) {
        syscall::detail::UserPath raw;
        if (!raw.data()) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        const auto loaded = raw.load(source);
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!raw.data()[0]) {
            if (dirfd < 0) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            const auto file = detail::lookup(static_cast<u64>(dirfd));
            if (!file || !file->inode) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            if (fs::mount_readonly(*file->inode)) {
                return MINIOS_PROC_LINUX_EROFS_CODE;
            }
            u32 uid = 0;
            u32 gid = 0;
            const auto mapped =
                map_chown_ids(task.credentials, uid_arg, gid_arg, file->inode->uid, file->inode->gid, uid, gid);
            if (mapped) {
                return mapped;
            }
            return fs::change_owner(file->inode, uid, gid) ? 0 : MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    FullPath path;
    const auto resolved = resolve_path(task, dirfd, source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    const auto follow = (flags & MINIOS_PROC_LINUX_AT_SYMLINK_NOFOLLOW_FLAG) == 0;
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, follow));
    if (!inode) {
        return static_cast<i64>(error);
    }
    if (fs::mount_readonly(*inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    u32 uid = 0;
    u32 gid = 0;
    const auto mapped = map_chown_ids(task.credentials, uid_arg, gid_arg, inode->uid, inode->gid, uid, gid);
    if (mapped) {
        return mapped;
    }
    return fs::change_owner(inode.get(), uid, gid) ? 0 : MINIOS_PROC_LINUX_EPERM_CODE;
}

i64 fchown_call(sched::Task& task, u64 number, u64 uid_arg, u64 gid_arg) {
    const auto file = detail::lookup(number);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (fs::mount_readonly(*file->inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    u32 uid = 0;
    u32 gid = 0;
    const auto mapped = map_chown_ids(task.credentials, uid_arg, gid_arg, file->inode->uid, file->inode->gid, uid, gid);
    if (mapped) {
        return mapped;
    }
    return fs::change_owner(file->inode, uid, gid) ? 0 : MINIOS_PROC_LINUX_EPERM_CODE;
}

i64 umask_call(sched::Task& task, u64 mask) {
    auto& process = *task.process;
    const auto previous = process.fs->umask;
    process.fs->umask = static_cast<u32>(mask) & fs::MINIOS_FS_PERMISSION_UMASK_MASK;
    return previous;
}

struct CapabilityUserHeader {
    u32 version;
    i32 pid;
};
struct CapabilityUserData {
    u32 effective;
    u32 permitted;
    u32 inheritable;
};

bool has_capability(const sched::Credentials& cred, u64 capability) {
    return (cred.cap_effective & capability) != 0;
}

bool has_inode_capability(const sched::Credentials& cred, const fs::Inode& inode, u64 capability) {
    if ((cred.cap_effective & capability) == 0) {
        return false;
    }
    if (!cred.user_ns) {
        return true;
    }
    u32 mapped = 0;
    if (!userns::from_kernel(cred.user_ns, inode.uid, userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, mapped)) {
        return false;
    }
    return userns::from_kernel(cred.user_ns, inode.gid, userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND, mapped);
}

bool credential_ids_changed(const sched::Credentials& cred, u32 old_euid, u32 old_egid, u32 old_fsuid, u32 old_fsgid) {
    if (cred.euid != old_euid) {
        return true;
    }
    if (cred.egid != old_egid) {
        return true;
    }
    if (cred.fsuid != old_fsuid) {
        return true;
    }
    return cred.fsgid != old_fsgid;
}

void reset_dumpable_on_credentials(sched::Task& task, u32 old_euid, u32 old_egid, u32 old_fsuid, u32 old_fsgid) {
    if (credential_ids_changed(task.credentials, old_euid, old_egid, old_fsuid, old_fsgid)) {
        task.process->dumpable.store(false);
        task.pdeath_signal.store(0);
    }
}

// The caller publishes UID changes and capability fixups under one lock.
void apply_uid_capability_fixup(sched::Credentials& cred, u32 old_uid, u32 old_euid, u32 old_suid) {
    if ((cred.securebits & sched::MINIOS_SCHED_SECUREBITS_NO_SETUID_FIXUP_MASK) != 0) {
        return;
    }
    u32 root_uid = 0;
    if (!userns::to_kernel(cred.user_ns, 0, userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, root_uid)) {
        return;
    }
    const auto old_root = old_uid == root_uid || old_euid == root_uid || old_suid == root_uid;
    const auto new_nonroot = cred.uid != root_uid && cred.euid != root_uid && cred.suid != root_uid;
    if (old_root && new_nonroot) {
        if ((cred.securebits & sched::MINIOS_SCHED_SECUREBITS_KEEP_CAPS_MASK) == 0) {
            cred.cap_permitted = 0;
            cred.cap_effective = 0;
        }
        cred.cap_ambient = 0;
    }
    if (old_euid == root_uid && cred.euid != root_uid) {
        cred.cap_effective = 0;
    }
    if (old_euid != root_uid && cred.euid == root_uid) {
        cred.cap_effective = cred.cap_permitted;
    }
}

// Probe only the version word. In particular a null data pointer does
// not require a readable PID, and an unknown version writes back v3.
i64 capability_version(vaddr_t address, usize& entries) {
    if (!address) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    u32 version = 0;
    if (!copy_from_user(&version, address, sizeof(version))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (version == MINIOS_PROC_LINUX_CAP_VERSION_1) {
        entries = 1;
        return 0;
    }
    if (version == MINIOS_PROC_LINUX_CAP_VERSION_2 || version == MINIOS_PROC_LINUX_CAP_VERSION_3) {
        entries = MINIOS_PROC_LINUX_CAP_DATA_WORDS;
        return 0;
    }
    version = MINIOS_PROC_LINUX_CAP_VERSION_3;
    return copy_to_user(address, &version, sizeof(version)) ? MINIOS_PROC_LINUX_EINVAL_CODE
                                                            : MINIOS_PROC_LINUX_EFAULT_CODE;
}

struct CapabilityLookup {
    const sched::Task& caller;
    u32 tid;
    CapabilityUserData data[MINIOS_PROC_LINUX_CAP_DATA_WORDS]{};
    bool found = false;
};

void collect_capabilities(sched::Task* candidate, void* raw) {
    auto& lookup = *static_cast<CapabilityLookup*>(raw);
    if (lookup.found || !candidate->process) {
        return;
    }
    if (lookup.tid && container::pid_in_namespace(*candidate, lookup.caller.pid_ns) != lookup.tid) {
        return;
    }
    const auto& cred = candidate->credentials;
    sync::IrqLockGuard guard(candidate->credential_lock);
    for (usize i = 0; i < MINIOS_PROC_LINUX_CAP_DATA_WORDS; ++i) {
        const auto shift = i * MINIOS_PROC_LINUX_CAP_WORD_BITS;
        lookup.data[i].effective = static_cast<u32>(cred.cap_effective >> shift);
        lookup.data[i].permitted = static_cast<u32>(cred.cap_permitted >> shift);
        lookup.data[i].inheritable = static_cast<u32>(cred.cap_inheritable >> shift);
    }
    lookup.found = true;
}

bool capability_pid(vaddr_t address, i32& pid) {
    constexpr usize MINIOS_PROC_LINUX_CAP_PID_OFFSET = __builtin_offsetof(CapabilityUserHeader, pid);
    if (address > UINT64_MAX - MINIOS_PROC_LINUX_CAP_PID_OFFSET) {
        return false;
    }
    return copy_from_user(&pid, address + MINIOS_PROC_LINUX_CAP_PID_OFFSET, sizeof(pid));
}

i64 capget_call(sched::Task& task, vaddr_t header_address, vaddr_t data_address) {
    usize entries = 0;
    const auto result = capability_version(header_address, entries);
    if (!data_address) {
        return result == MINIOS_PROC_LINUX_EINVAL_CODE ? 0 : result;
    }
    if (result) {
        return result;
    }
    i32 pid = 0;
    if (!capability_pid(header_address, pid)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (pid < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    CapabilityLookup lookup{task, static_cast<u32>(pid)};
    if (!pid || lookup.tid == task.visible_pid()) {
        collect_capabilities(&task, &lookup);
    } else {
        sched::for_each_task(collect_capabilities, &lookup);
    }
    if (!lookup.found) {
        return MINIOS_PROC_LINUX_ESRCH_CODE;
    }
    return copy_to_user(data_address, lookup.data, entries * sizeof(CapabilityUserData))
               ? 0
               : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 capset_call(sched::Task& task, vaddr_t header_address, vaddr_t data_address) {
    usize entries = 0;
    const auto result = capability_version(header_address, entries);
    if (result) {
        return result;
    }
    i32 pid = 0;
    if (!capability_pid(header_address, pid)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (pid != 0 && pid != static_cast<i32>(task.visible_pid())) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!data_address) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    CapabilityUserData data[MINIOS_PROC_LINUX_CAP_DATA_WORDS]{};
    if (!copy_from_user(data, data_address, entries * sizeof(CapabilityUserData))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    u64 effective = data[0].effective;
    u64 permitted = data[0].permitted;
    u64 inheritable = data[0].inheritable;
    if (entries == MINIOS_PROC_LINUX_CAP_DATA_WORDS) {
        effective |= static_cast<u64>(data[1].effective) << MINIOS_PROC_LINUX_CAP_WORD_BITS;
        permitted |= static_cast<u64>(data[1].permitted) << MINIOS_PROC_LINUX_CAP_WORD_BITS;
        inheritable |= static_cast<u64>(data[1].inheritable) << MINIOS_PROC_LINUX_CAP_WORD_BITS;
    }
    effective &= sched::MINIOS_SCHED_CAPABILITY_FULL_MASK;
    permitted &= sched::MINIOS_SCHED_CAPABILITY_FULL_MASK;
    inheritable &= sched::MINIOS_SCHED_CAPABILITY_FULL_MASK;
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    const auto old_permitted = cred.cap_permitted;
    const auto old_inheritable = cred.cap_inheritable;
    const auto setpcap_allowed = (cred.cap_effective & sched::MINIOS_SCHED_CAPABILITY_BIT_SETPCAP) != 0;
    if (effective & ~permitted) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (permitted & ~old_permitted) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!setpcap_allowed && (inheritable & ~(old_inheritable | old_permitted)) != 0) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (inheritable & ~(old_inheritable | cred.cap_bounding)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    cred.cap_effective = effective;
    cred.cap_permitted = permitted;
    cred.cap_inheritable = inheritable;
    cred.cap_ambient &= permitted & inheritable;
    return 0;
}

bool map_optional_uid(const sched::Credentials& cred, u32 inside, u32& global) {
    if (inside == UINT32_MAX) {
        global = UINT32_MAX;
        return true;
    }
    return map_uid_input(cred, inside, global);
}

bool map_optional_gid(const sched::Credentials& cred, u32 inside, u32& global) {
    if (inside == UINT32_MAX) {
        global = UINT32_MAX;
        return true;
    }
    return map_gid_input(cred, inside, global);
}

i64 set_uid_call(sched::Task& task, u32 inside_id) {
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    u32 id = 0;
    if (!map_uid_input(cred, inside_id, id)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto old_uid = cred.uid;
    const auto old_euid = cred.euid;
    const auto old_suid = cred.suid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETUID)) {
        const auto valid_uid = id == cred.uid || id == cred.euid || id == cred.suid;
        if (!valid_uid) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        cred.euid = id;
        cred.fsuid = cred.euid;
        apply_uid_capability_fixup(cred, old_uid, old_euid, old_suid);
        reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
        return 0;
    }
    cred.uid = id;
    cred.euid = id;
    cred.suid = id;
    cred.fsuid = cred.euid;
    apply_uid_capability_fixup(cred, old_uid, old_euid, old_suid);
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return 0;
}

i64 set_gid_call(sched::Task& task, u32 inside_id) {
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    u32 id = 0;
    if (!map_gid_input(cred, inside_id, id)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto old_euid = cred.euid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETGID)) {
        if (id != cred.gid && id != cred.egid) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        cred.egid = id;
        cred.fsgid = cred.egid;
        reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
        return 0;
    }
    cred.gid = id;
    cred.egid = id;
    cred.sgid = id;
    cred.fsgid = cred.egid;
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return 0;
}

bool valid_id(u32 id, u32 a, u32 b, u32 c) {
    return id == a || id == b || id == c;
}

i64 setreuid_call(sched::Task& task, u32 inside_ruid, u32 inside_euid) {
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    u32 ruid = 0;
    u32 euid = 0;
    if (!map_optional_uid(cred, inside_ruid, ruid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!map_optional_uid(cred, inside_euid, euid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto old_uid = cred.uid;
    const auto old_euid = cred.euid;
    const auto old_suid = cred.suid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETUID)) {
        if (ruid != UINT32_MAX && !valid_id(ruid, cred.uid, cred.euid, cred.suid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (euid != UINT32_MAX && !valid_id(euid, cred.uid, cred.euid, cred.suid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    if (ruid != UINT32_MAX) {
        cred.uid = ruid;
    }
    if (euid != UINT32_MAX) {
        cred.euid = euid;
        cred.suid = euid;
    }
    cred.fsuid = cred.euid;
    apply_uid_capability_fixup(cred, old_uid, old_euid, old_suid);
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return 0;
}

i64 setregid_call(sched::Task& task, u32 inside_rgid, u32 inside_egid) {
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    u32 rgid = 0;
    u32 egid = 0;
    if (!map_optional_gid(cred, inside_rgid, rgid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!map_optional_gid(cred, inside_egid, egid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto old_euid = cred.euid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETGID)) {
        if (rgid != UINT32_MAX && !valid_id(rgid, cred.gid, cred.egid, cred.sgid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (egid != UINT32_MAX && !valid_id(egid, cred.gid, cred.egid, cred.sgid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    if (rgid != UINT32_MAX) {
        cred.gid = rgid;
    }
    if (egid != UINT32_MAX) {
        cred.egid = egid;
        cred.sgid = egid;
    }
    cred.fsgid = cred.egid;
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return 0;
}

i64 setresuid_call(sched::Task& task, u32 inside_ruid, u32 inside_euid, u32 inside_suid) {
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    u32 ruid = 0;
    u32 euid = 0;
    u32 suid = 0;
    if (!map_optional_uid(cred, inside_ruid, ruid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!map_optional_uid(cred, inside_euid, euid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!map_optional_uid(cred, inside_suid, suid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto old_uid = cred.uid;
    const auto old_euid = cred.euid;
    const auto old_suid = cred.suid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETUID)) {
        if (ruid != UINT32_MAX && !valid_id(ruid, cred.uid, cred.euid, cred.suid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (euid != UINT32_MAX && !valid_id(euid, cred.uid, cred.euid, cred.suid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (suid != UINT32_MAX && !valid_id(suid, cred.uid, cred.euid, cred.suid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    if (ruid != UINT32_MAX) {
        cred.uid = ruid;
    }
    if (euid != UINT32_MAX) {
        cred.euid = euid;
    }
    if (suid != UINT32_MAX) {
        cred.suid = suid;
    }
    cred.fsuid = cred.euid;
    apply_uid_capability_fixup(cred, old_uid, old_euid, old_suid);
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return 0;
}

i64 setresgid_call(sched::Task& task, u32 inside_rgid, u32 inside_egid, u32 inside_sgid) {
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    u32 rgid = 0;
    u32 egid = 0;
    u32 sgid = 0;
    if (!map_optional_gid(cred, inside_rgid, rgid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!map_optional_gid(cred, inside_egid, egid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!map_optional_gid(cred, inside_sgid, sgid)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto old_euid = cred.euid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETGID)) {
        if (rgid != UINT32_MAX && !valid_id(rgid, cred.gid, cred.egid, cred.sgid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (egid != UINT32_MAX && !valid_id(egid, cred.gid, cred.egid, cred.sgid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (sgid != UINT32_MAX && !valid_id(sgid, cred.gid, cred.egid, cred.sgid)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    if (rgid != UINT32_MAX) {
        cred.gid = rgid;
    }
    if (egid != UINT32_MAX) {
        cred.egid = egid;
    }
    if (sgid != UINT32_MAX) {
        cred.sgid = sgid;
    }
    cred.fsgid = cred.egid;
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return 0;
}

i64 setfsuid_call(sched::Task& task, u32 inside_id) {
    if (!task.process) {
        return 0;
    }
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    const auto old_euid = cred.euid;
    const auto old_egid = cred.egid;
    const auto old_fsgid = cred.fsgid;
    const auto old_fsuid = cred.fsuid;
    const auto result = namespace_uid(cred, old_fsuid);
    u32 id = 0;
    if (!map_uid_input(cred, inside_id, id)) {
        return result;
    }
    const auto capability = (cred.cap_effective & sched::MINIOS_SCHED_CAPABILITY_BIT_SETUID) != 0;
    const auto allowed = id == cred.uid || id == cred.euid || id == cred.suid || id == old_fsuid || capability;
    if (!allowed || id == old_fsuid) {
        return result;
    }
    cred.fsuid = id;
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    if ((cred.securebits & sched::MINIOS_SCHED_SECUREBITS_NO_SETUID_FIXUP_MASK) != 0) {
        return result;
    }
    u32 root_uid = 0;
    if (!userns::to_kernel(cred.user_ns, 0, userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, root_uid)) {
        return result;
    }
    if (old_fsuid == root_uid && id != root_uid) {
        cred.cap_effective &= ~sched::MINIOS_SCHED_CAPABILITY_FS_MASK;
    } else if (old_fsuid != root_uid && id == root_uid) {
        cred.cap_effective |= cred.cap_permitted & sched::MINIOS_SCHED_CAPABILITY_FS_MASK;
    }
    return result;
}

i64 setfsgid_call(sched::Task& task, u32 inside_id) {
    if (!task.process) {
        return 0;
    }
    auto& cred = task.credentials;
    sync::IrqLockGuard guard(task.credential_lock);
    const auto old_euid = cred.euid;
    const auto old_egid = cred.egid;
    const auto old_fsuid = cred.fsuid;
    const auto old_fsgid = cred.fsgid;
    const auto result = namespace_gid(cred, old_fsgid);
    u32 id = 0;
    if (!map_gid_input(cred, inside_id, id)) {
        return result;
    }
    const auto capability = (cred.cap_effective & sched::MINIOS_SCHED_CAPABILITY_BIT_SETGID) != 0;
    const auto allowed = id == cred.gid || id == cred.egid || id == cred.sgid || id == old_fsgid || capability;
    if (!allowed || id == old_fsgid) {
        return result;
    }
    cred.fsgid = id;
    reset_dumpable_on_credentials(task, old_euid, old_egid, old_fsuid, old_fsgid);
    return result;
}

i64 getgroups_call(sched::Task& task, u64 size, vaddr_t list) {
    const auto& cred = task.credentials;
    if (size == 0) {
        return cred.group_count;
    }
    if (size < cred.group_count) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (list == 0) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (cred.group_count == 0) {
        return 0;
    }
    u32 mapped[sched::MINIOS_PROC_CRED_GROUP_LIMIT]{};
    for (u32 i = 0; i < cred.group_count; ++i) {
        mapped[i] = namespace_gid(cred, cred.groups[i]);
    }
    const auto bytes = cred.group_count * sizeof(u32);
    return copy_to_user(list, mapped, bytes) ? static_cast<i64>(cred.group_count) : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 setgroups_call(sched::Task& task, u64 size, vaddr_t list) {
    auto& cred = task.credentials;
    if (!has_capability(cred, sched::MINIOS_SCHED_CAPABILITY_BIT_SETGID)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!userns::setgroups_allowed(cred.user_ns)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (size > sched::MINIOS_PROC_CRED_GROUP_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    u32 inside_groups[sched::MINIOS_PROC_CRED_GROUP_LIMIT]{};
    if (size) {
        if (list == 0) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!copy_from_user(inside_groups, list, size * sizeof(u32))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    u32 global_groups[sched::MINIOS_PROC_CRED_GROUP_LIMIT]{};
    for (u64 i = 0; i < size; ++i) {
        if (!map_gid_input(cred, inside_groups[i], global_groups[i])) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    sync::IrqLockGuard guard(task.credential_lock);
    memcpy(cred.groups, global_groups, size * sizeof(u32));
    cred.group_count = static_cast<u32>(size);
    return 0;
}

i64 getresuid_call(sched::Task& task, vaddr_t r, vaddr_t e, vaddr_t s) {
    const auto& cred = task.credentials;
    const u32 values[3]{namespace_uid(cred, cred.uid), namespace_uid(cred, cred.euid), namespace_uid(cred, cred.suid)};
    if (!copy_to_user(r, &values[0], sizeof(u32))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!copy_to_user(e, &values[1], sizeof(u32))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!copy_to_user(s, &values[2], sizeof(u32))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 getresgid_call(sched::Task& task, vaddr_t r, vaddr_t e, vaddr_t s) {
    const auto& cred = task.credentials;
    const u32 values[3]{namespace_gid(cred, cred.gid), namespace_gid(cred, cred.egid), namespace_gid(cred, cred.sgid)};
    if (!copy_to_user(r, &values[0], sizeof(u32))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!copy_to_user(e, &values[1], sizeof(u32))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!copy_to_user(s, &values[2], sizeof(u32))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 mount_call(sched::Task& task, vaddr_t source, vaddr_t target, vaddr_t fs_type, u64 flags, vaddr_t data) {
    if (!target) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath target_path;
    const auto target_result = normalize_mount_argument(task, target, target_path);
    if (target_result) {
        return target_result;
    }
    FullPath source_path;
    const char* source_text = "";
    if (source) {
        char first = 0;
        if (!copy_from_user(&first, source, 1)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (first != '\0') {
            const auto source_result = normalize_mount_argument(task, source, source_path);
            if (source_result) {
                return source_result;
            }
            source_text = source_path.get();
        }
    }
    char filesystem[32]{};
    if (fs_type) {
        if (!syscall::copy_str_from_user(filesystem, fs_type, sizeof(filesystem))) {
            return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
        }
    }
    syscall::detail::UserPath data_path;
    if (data) {
        if (!data_path.load(data)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    const auto result =
        fs::mount_filesystem(source_text, target_path.get(), filesystem, flags, data ? data_path.data() : "");
    return static_cast<i64>(result);
}

i64 umount2_call(sched::Task& task, vaddr_t target, u32 flags) {
    if (!target) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    FullPath target_path;
    const auto target_result = normalize_mount_argument(task, target, target_path);
    if (target_result) {
        return target_result;
    }
    return static_cast<i64>(fs::unmount_filesystem(target_path.get(), flags));
}

i64 uname_call(sched::Task& task, vaddr_t destination) {
    LinuxUtsName name{};
    copy_uts_field(name.sysname, MINIOS_PROC_LINUX_UTS_SYSNAME);
    const auto legacy = task.personality.load() & sched::MINIOS_SCHED_PERSONALITY_UNAME26_FLAG;
    copy_uts_field(name.release, legacy ? MINIOS_PROC_LINUX_UTS_LEGACY_RELEASE : MINIOS_PROC_LINUX_UTS_RELEASE);
    copy_uts_field(name.version, MINIOS_PROC_LINUX_UTS_VERSION);
    copy_uts_field(name.machine, MINIOS_PROC_LINUX_UTS_MACHINE);
    auto* const ns = task.uts_ns ? task.uts_ns : proc::container::root_uts_namespace();
    {
        sync::IrqLockGuard guard(ns->lock);
        memcpy(name.nodename, ns->hostname, sizeof(name.nodename));
        memcpy(name.domainname, ns->domainname, sizeof(name.domainname));
    }
    return copy_to_user(destination, &name, sizeof(name)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 set_uts_name_call(sched::Task& task, vaddr_t address, u64 length, bool domain) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    const auto& cred = task.credentials;
    auto* const ns = task.uts_ns ? task.uts_ns : proc::container::root_uts_namespace();
    if (!proc::userns::capable(cred, ns->user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (length > MINIOS_PROC_CONTAINER_UTS_NAME_CHARS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    char value[MINIOS_PROC_CONTAINER_UTS_NAME_BYTES]{};
    if (length) {
        if (!copy_from_user(value, address, static_cast<usize>(length))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    sync::IrqLockGuard guard(ns->lock);
    if (domain) {
        memcpy(ns->domainname, value, sizeof(value));
    } else {
        memcpy(ns->hostname, value, sizeof(value));
    }
    return 0;
}

// A namespace fd borrows its object from the pinned file. A pidfd borrows
// the target's objects only inside the registry. Both paths retain the exact
// selection before validation and discard it on any error.
struct NamespaceJoin {
    proc::container::CloneNamespaces targets{};
    u64 flags = 0;

    NamespaceJoin() = default;
    NamespaceJoin(const NamespaceJoin&) = delete;
    NamespaceJoin& operator=(const NamespaceJoin&) = delete;
    ~NamespaceJoin() { proc::container::release_clone_namespaces(this->targets); }

    void retain() const {
        const auto& ns = this->targets;
        userns::get(ns.user_ns);
        proc::container::get_pid_ns(ns.pid_ns);
        proc::container::get_mnt_ns(ns.mnt_ns);
        proc::container::get_uts_ns(ns.uts_ns);
        proc::ipc::get(ns.ipc_ns);
        proc::container::get_net_ns(ns.net_ns);
        proc::container::get_time_ns(ns.time_ns);
        proc::container::get_cgroup_namespace(ns.cgroup_ns);
    }

    void capture(const sched::Task& task) {
        auto& ns = this->targets;
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG) {
            ns.user_ns = task.credentials.user_ns;
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG) {
            ns.pid_ns = task.pid_ns ? task.pid_ns : proc::container::root_pid_namespace();
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG) {
            ns.mnt_ns = task.mnt_ns ? task.mnt_ns : proc::container::root_mnt_namespace();
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG) {
            ns.uts_ns = task.uts_ns ? task.uts_ns : proc::container::root_uts_namespace();
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG) {
            ns.ipc_ns = task.ipc_ns ? task.ipc_ns : proc::ipc::root();
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG) {
            ns.net_ns = task.net_ns ? task.net_ns : proc::container::root_net_namespace();
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG) {
            ns.time_ns = proc::container::task_time_namespace(&task);
        }
        if (this->flags & MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG) {
            ns.cgroup_ns = proc::container::task_cgroup_namespace(&task);
        }
        this->retain();
    }

    [[nodiscard]] bool from_file(fs::File& file, u64 requested) {
        this->flags = detail::borrow_namespace(file, this->targets);
        if (!this->flags) {
            return false;
        }
        this->retain();
        return !requested || requested == this->flags;
    }
};

i64 capture_pidfd_namespaces(const sched::Task& caller, const sched::PidIdentity& identity, NamespaceJoin& join) {
    struct Query {
        const sched::Task& caller;
        const sched::PidIdentity& identity;
        NamespaceJoin& join;
        i64 error = MINIOS_PROC_LINUX_ESRCH_CODE;
    } query{caller, identity, join};
    sched::for_each_task(
        [](sched::Task* task, void* raw) {
            auto& request = *static_cast<Query*>(raw);
            if (task->pid_identity != &request.identity || !task->process) {
                return;
            }
            if (task->reap_ready) {
                return;
            }
            if (!proc::ptrace::ptrace_may_access(request.caller, *task, false, false)) {
                request.error = MINIOS_PROC_LINUX_EPERM_CODE;
                return;
            }
            request.join.capture(*task);
            request.error = 0;
        },
        &query);
    return query.error;
}

i64 validate_namespace_join(const sched::Task& task, const NamespaceJoin& join) {
    const auto& ns = join.targets;
    const auto& caller = task.credentials;
    const auto user = (join.flags & MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG) != 0;
    if (user && ns.user_ns == caller.user_ns) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (user || ns.mnt_ns) {
        if (task.process->fs->refs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    const auto admin = [&](const userns::UserNamespace* target) {
        return userns::capable(caller, target, userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
    };
    const auto* const scope = user ? ns.user_ns : caller.user_ns;
    if (!admin(scope)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (ns.mnt_ns && !userns::capable(caller, scope, userns::MINIOS_PROC_USERNS_CAP_SYS_CHROOT)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    const auto allowed = [&](const auto* target) { return !target || admin(target->user_ns); };
    if (!allowed(ns.mnt_ns) || !allowed(ns.uts_ns)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!allowed(ns.ipc_ns) || !allowed(ns.pid_ns)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (ns.pid_ns) {
        const auto* const active = task.pid_ns ? task.pid_ns : proc::container::root_pid_namespace();
        if (!proc::container::pid_namespace_descendant_of(ns.pid_ns, active)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (!allowed(ns.cgroup_ns) || !allowed(ns.net_ns)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    return allowed(ns.time_ns) ? 0 : MINIOS_PROC_LINUX_EPERM_CODE;
}

i64 setns_call(sched::Task& task, i32 fd, u64 nstype) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (fd < 0) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const auto file = detail::lookup(static_cast<u64>(fd));
    if (!file || !file->inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (nstype & ~MINIOS_PROC_LINUX_CLONE3_NAMESPACE_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (task.group_leader().workers.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    NamespaceJoin join;
    if (const auto* const identity = proc::pidfd::identity(*file)) {
        if (!nstype) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        join.flags = nstype;
        const auto error = capture_pidfd_namespaces(task, *identity, join);
        if (error) {
            return error;
        }
    } else if (!join.from_file(*file, nstype)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto validation = validate_namespace_join(task, join);
    if (validation) {
        return validation;
    }
    if (join.targets.ipc_ns) {
        const auto error = detail::unshare_process_sysvipc(task.process);
        if (error) {
            return error;
        }
    }
    sched::install_namespaces(join.targets, sched::NamespaceChange::kJoin);
    return 0;
}

i64 validate_namespace_creation(const sched::Credentials& cred, u64 flags) {
    const auto create_user = (flags & MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG) != 0;
    if (create_user && cred.user_ns) {
        u32 mapped = 0;
        if (!userns::from_kernel(cred.user_ns, cred.euid, userns::MapKind::MINIOS_PROC_USERNS_UID_MAP_KIND, mapped)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        if (!userns::from_kernel(cred.user_ns, cred.egid, userns::MapKind::MINIOS_PROC_USERNS_GID_MAP_KIND, mapped)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG) != 0 && !create_user) {
        const auto allowed = proc::userns::capable(cred, cred.user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    constexpr u64 MINIOS_PROC_LINUX_OTHER_NAMESPACE_MASK =
        MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG | MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG | MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG |
        MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG | MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG |
        MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG;
    if (!create_user && (flags & MINIOS_PROC_LINUX_OTHER_NAMESPACE_MASK) != 0) {
        const auto allowed = proc::userns::capable(cred, cred.user_ns, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    }
    return 0;
}

i64 create_clone_namespaces(sched::Task& task, u64 flags, proc::container::CloneNamespaces& namespaces) {
    const auto& cred = task.credentials;
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG) != 0) {
        const auto can_setfcap = (cred.cap_effective & userns::MINIOS_PROC_USERNS_CAP_SETFCAP) != 0;
        namespaces.user_ns = userns::create(cred.user_ns, cred.euid, cred.egid, can_setfcap,
                                            task.process->resource_limits().memlock.soft_bytes);
        if (!namespaces.user_ns) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    auto* const owner = namespaces.user_ns ? namespaces.user_ns : cred.user_ns;
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG) != 0) {
        auto* const active = task.pid_ns ? task.pid_ns : proc::container::root_pid_namespace();
        if (task.process->child_pid_ns && task.process->child_pid_ns != active) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        namespaces.pid_ns = proc::container::create_pid_ns("pid", active, owner);
        if (!namespaces.pid_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG) != 0) {
        namespaces.mnt_ns = proc::container::clone_mnt_ns(task.mnt_ns, owner);
        if (!namespaces.mnt_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWUTS_FLAG) != 0) {
        namespaces.uts_ns = proc::container::clone_uts_ns(task.uts_ns, owner);
        if (!namespaces.uts_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG) != 0) {
        namespaces.ipc_ns = proc::ipc::clone(task.ipc_ns, owner);
        if (!namespaces.ipc_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWNET_FLAG) != 0) {
        namespaces.net_ns = proc::container::create_net_ns("net", owner);
        if (!namespaces.net_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG) != 0) {
        auto* const source = proc::container::task_time_for_children_namespace(&task);
        namespaces.time_ns = proc::container::clone_time_ns(source, owner);
        if (!namespaces.time_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_NEWCGROUP_FLAG) != 0) {
        lib::ScopedOwner<Cgroup, proc::container::destroy_cgroup> root(nullptr);
        {
            sync::IrqLockGuard guard(task.cgroup_membership_lock);
            const auto group = task.cgroup ? task.cgroup : proc::container::root_cgroup();
            proc::container::get_cgroup(group);
            root.reset(group);
        }
        namespaces.cgroup_ns = proc::container::create_cgroup_namespace(root.get(), owner);
        if (!namespaces.cgroup_ns) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    return 0;
}

i64 clone3_thread_call(arch::trap::TrapFrame& frame, const Clone3Arguments& args, vaddr_t stack_top,
                       const sched::PidfdOutput& output, Cgroup* group, const sched::PidRequest* pids) {
    const auto flags = args.flags & ~(MINIOS_PROC_LINUX_CLONE_PIDFD_FLAG | MINIOS_PROC_LINUX_CLONE_INTO_CGROUP_FLAG);
    if ((flags & ~MINIOS_PROC_LINUX_CLONE_THREAD_ALLOWED_MASK) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if ((flags & MINIOS_PROC_LINUX_CLONE_THREAD_REQUIRED_MASK) != MINIOS_PROC_LINUX_CLONE_THREAD_REQUIRED_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (args.exit_signal != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!stack_top || stack_top % MINIOS_PROC_LINUX_CLONE_STACK_ALIGNMENT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto parent = (flags & MINIOS_PROC_LINUX_CLONE_PARENT_SETTID_FLAG) != 0 ? args.parent_tid : 0;
    const auto child_set = (flags & MINIOS_PROC_LINUX_CLONE_CHILD_SETTID_FLAG) != 0 ? args.child_tid : 0;
    const auto child_clear = (flags & MINIOS_PROC_LINUX_CLONE_CHILD_CLEARTID_FLAG) != 0 ? args.child_tid : 0;
    const vaddr_t tid_addresses[] = {parent, child_set, child_clear};
    for (const auto address : tid_addresses) {
        if (!address) {
            continue;
        }
        if (address % alignof(u32) != 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!syscall::prepare_user_write(address, sizeof(u32))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    const sched::ThreadStart start{
        .stack = stack_top,
        .tls = (flags & MINIOS_PROC_LINUX_CLONE_SETTLS_FLAG) != 0 ? args.tls
                                                                  : frame.regs[arch::MINIOS_ARCH_ECALL_TLS_REGISTER],
        .parent_tid = parent,
        .child_tid = child_set,
        .clear_tid = child_clear,
        .pidfd = output,
        .cgroup = group,
        .requested_pids = pids,
    };
    return sched::spawn_user_thread(frame, start);
}

struct SetTidArray {
    u32 values[MINIOS_PROC_LINUX_SET_TID_MAX_COUNT]{};
    usize count = 0;
};

bool validate_clone_parent(const sched::Task& task, u64 flags) {
    if ((flags & MINIOS_PROC_LINUX_CLONE_PARENT_FLAG) == 0) {
        return true;
    }
    if (!task.process) {
        return false;
    }
    return task.process->parent != nullptr;
}

sched::ForkOptions clone_fork_options(u64 flags, u64 exit_signal) {
    sched::ForkOptions options{};
    options.exit_signal = static_cast<u32>(exit_signal);
    options.same_parent = (flags & MINIOS_PROC_LINUX_CLONE_PARENT_FLAG) != 0;
    options.inherit_ptrace = (flags & MINIOS_PROC_LINUX_CLONE_PTRACE_FLAG) != 0;
    options.untraced = (flags & MINIOS_PROC_LINUX_CLONE_UNTRACED_FLAG) != 0;
    options.vfork = (flags & MINIOS_PROC_LINUX_CLONE_VFORK_FLAG) != 0;
    return options;
}

u32 fork_ptrace_event(const sched::ForkOptions& options) {
    if (options.vfork) {
        return proc::ptrace::MINIOS_PROC_PTRACE_EVENT_VFORK;
    }
    if (options.exit_signal == MINIOS_PROC_LINUX_SIGNAL_CHILD_NUMBER) {
        return proc::ptrace::MINIOS_PROC_PTRACE_EVENT_FORK;
    }
    return proc::ptrace::MINIOS_PROC_PTRACE_EVENT_CLONE;
}

// Keep the slot invisible until the PID binding has been published. Every
// failure path, including failed thread setup, cancels the reservation.
class ClonePidfd {
public:
    ClonePidfd() = default;
    ClonePidfd(const ClonePidfd&) = delete;
    ClonePidfd& operator=(const ClonePidfd&) = delete;
    ClonePidfd(ClonePidfd&&) = delete;
    ClonePidfd& operator=(ClonePidfd&&) = delete;
    ~ClonePidfd() {
        if (this->slot_ >= 0) {
            this->table_->finish_fd(this->slot_, nullptr, false);
        }
    }

    [[nodiscard]] i64 prepare(const sched::Task& task, vaddr_t address, bool thread) {
        if (address % alignof(u32)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!syscall::prepare_user_write(address, sizeof(u32))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (!task.fd_table) {
            return MINIOS_PROC_LINUX_EBADF_CODE;
        }
        this->file_.reset(proc::pidfd::create(thread));
        if (!this->file_) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        this->table_ = task.fd_table;
        this->slot_ = this->table_->reserve_fd();
        if (this->slot_ < 0) {
            return this->slot_;
        }
        this->output_ = {proc::pidfd::identity(*this->file_), address, static_cast<u32>(this->slot_)};
        return 0;
    }

    [[nodiscard]] const sched::PidfdOutput& output() const { return this->output_; }

    [[nodiscard]] i64 finish(i64 result) {
        if (result > 0 && this->slot_ >= 0) {
            this->table_->finish_fd(this->slot_, this->file_.release(), true);
            this->slot_ = -1;
        }
        return result;
    }

private:
    detail::FileRef file_{nullptr};
    fs::FdTable* table_ = nullptr;
    i32 slot_ = -1;
    sched::PidfdOutput output_{};
};

i64 clone3_call(sched::Task& task, arch::trap::TrapFrame& frame, vaddr_t address, u64 size) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (size < MINIOS_PROC_LINUX_CLONE3_ARGS_MIN_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (size > MINIOS_PROC_LINUX_CLONE3_ARGS_MAX_BYTES) {
        return MINIOS_PROC_LINUX_E2BIG_CODE;
    }
    Clone3Arguments args{};
    const auto copy_bytes = size < sizeof(args) ? static_cast<usize>(size) : sizeof(args);
    if (!copy_from_user(&args, address, copy_bytes)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (args.exit_signal > MINIOS_PROC_LINUX_CLONE_SIGNAL_LIMIT) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto pidfd_requested = (args.flags & MINIOS_PROC_LINUX_CLONE_PIDFD_FLAG) != 0;
    const auto cgroup_requested = (args.flags & MINIOS_PROC_LINUX_CLONE_INTO_CGROUP_FLAG) != 0;
    const auto effective_flags =
        args.flags & ~(MINIOS_PROC_LINUX_CLONE_PIDFD_FLAG | MINIOS_PROC_LINUX_CLONE_INTO_CGROUP_FLAG);
    const auto namespace_flags = effective_flags & MINIOS_PROC_LINUX_CLONE3_NAMESPACE_MASK;
    const auto fork_flags = effective_flags & MINIOS_PROC_LINUX_CLONE_FORK_OPTIONAL_MASK;
    const auto thread_mode = (effective_flags & MINIOS_PROC_LINUX_CLONE_THREAD_FLAG) != 0;
    if (cgroup_requested && size < MINIOS_PROC_LINUX_CLONE3_ARGS_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (args.flags & MINIOS_PROC_LINUX_CLONE_DETACHED_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto writes_parent_tid = (args.flags & MINIOS_PROC_LINUX_CLONE_PARENT_SETTID_FLAG) != 0;
    const auto shared_output = writes_parent_tid && args.pidfd == args.parent_tid;
    if (pidfd_requested && shared_output) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if ((args.flags & ~(MINIOS_PROC_LINUX_CLONE3_NAMESPACE_MASK | MINIOS_PROC_LINUX_CLONE_FORK_OPTIONAL_MASK |
                        MINIOS_PROC_LINUX_CLONE_THREAD_ALLOWED_MASK | MINIOS_PROC_LINUX_CLONE_PIDFD_FLAG |
                        MINIOS_PROC_LINUX_CLONE_INTO_CGROUP_FLAG | MINIOS_PROC_LINUX_CLONE_CLEAR_SIGHAND_FLAG |
                        MINIOS_PROC_LINUX_CLONE_IO_FLAG)) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto clear_sighand_requested = (effective_flags & MINIOS_PROC_LINUX_CLONE_CLEAR_SIGHAND_FLAG) != 0;
    if (clear_sighand_requested) {
        if ((effective_flags & MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG) != 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (thread_mode && (namespace_flags || fork_flags)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto non_thread_allowed = MINIOS_PROC_LINUX_CLONE3_NAMESPACE_MASK |
                                    MINIOS_PROC_LINUX_CLONE_FORK_OPTIONAL_MASK | MINIOS_PROC_LINUX_CLONE_VM_FLAG |
                                    MINIOS_PROC_LINUX_CLONE_FILES_FLAG | MINIOS_PROC_LINUX_CLONE_FS_FLAG |
                                    MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG | MINIOS_PROC_LINUX_CLONE_CLEAR_SIGHAND_FLAG |
                                    MINIOS_PROC_LINUX_CLONE_IO_FLAG | MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG;
    if (!thread_mode && (effective_flags & ~non_thread_allowed)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if ((effective_flags & MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG) != 0) {
        if ((effective_flags & MINIOS_PROC_LINUX_CLONE_VM_FLAG) == 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if ((effective_flags & MINIOS_PROC_LINUX_CLONE_FS_FLAG) != 0) {
        const auto namespace_with_fs = MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG | MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG;
        if ((effective_flags & namespace_with_fs) != 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    vaddr_t user_stack = 0;
    if (args.stack != 0 || args.stack_size != 0) {
        if (!args.stack || !args.stack_size) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto stack_top = args.stack + args.stack_size;
        if (stack_top <= args.stack) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (!syscall::prepare_user_write(stack_top - 1, 1)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        user_stack = stack_top;
    }
    if (!validate_clone_parent(task, fork_flags)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if ((fork_flags & MINIOS_PROC_LINUX_CLONE_PARENT_FLAG) != 0) {
        if (args.exit_signal != 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    const auto* const active_pid_ns = task.pid_ns ? task.pid_ns : proc::container::root_pid_namespace();
    const auto* const pending = task.process->child_pid_ns;
    const auto* const base = thread_mode || !pending ? active_pid_ns : pending;
    const auto new_pid_namespace_requested = (namespace_flags & MINIOS_PROC_LINUX_CLONE_NEWPID_FLAG) != 0;
    const auto target_level = base->level + (new_pid_namespace_requested ? 1U : 0U);
    SetTidArray requested_tids{};
    if (args.set_tid_size != 0) {
        if (!args.set_tid) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (args.set_tid_size > static_cast<u64>(target_level) + 1 ||
            args.set_tid_size > MINIOS_PROC_LINUX_SET_TID_MAX_COUNT) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto bytes = static_cast<usize>(args.set_tid_size) * sizeof(u32);
        if (!copy_from_user(requested_tids.values, args.set_tid, bytes)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        requested_tids.count = static_cast<usize>(args.set_tid_size);
        for (usize i = 0; i < requested_tids.count; ++i) {
            const auto value = requested_tids.values[i];
            if (!value || value >= sched::MINIOS_SCHED_PID_NUMBER_LIMIT) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
        }
    } else if (args.set_tid != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!cgroup_requested && args.cgroup != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    detail::FileRef cgroup_file(nullptr);
    proc::Cgroup* target_cgroup = nullptr;
    if (cgroup_requested) {
        auto loaded = detail::lookup(args.cgroup);
        if (!loaded) {
            return MINIOS_PROC_LINUX_EBADF_CODE;
        }
        if (!fs::cgroup_from_file(*loaded, target_cgroup)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto* const owner = loaded->inode && loaded->inode->sb ? loaded->inode->sb->user_ns : nullptr;
        if (!proc::userns::capable(task.credentials, owner, proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN)) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
        cgroup_file.reset(loaded.release());
    }
    ClonePidfd pidfd;
    if (pidfd_requested) {
        const auto error = pidfd.prepare(task, args.pidfd, thread_mode);
        if (error) {
            return error;
        }
    }
    const sched::PidRequest pid_request{requested_tids.values, requested_tids.count};
    const sched::PidRequest* const request = requested_tids.count != 0 ? &pid_request : nullptr;
    const auto validation = validate_namespace_creation(task.credentials, namespace_flags);
    if (validation) {
        return validation;
    }
    proc::container::CloneNamespaces namespaces{};
    const auto created = create_clone_namespaces(task, namespace_flags, namespaces);
    if (created) {
        return created;
    }
    if (thread_mode) {
        return pidfd.finish(clone3_thread_call(frame, args, user_stack, pidfd.output(), target_cgroup, request));
    }
    auto options = clone_fork_options(fork_flags, args.exit_signal);
    options.pidfd = pidfd.output();
    options.share_vm = (effective_flags & MINIOS_PROC_LINUX_CLONE_VM_FLAG) != 0;
    options.share_files = (effective_flags & MINIOS_PROC_LINUX_CLONE_FILES_FLAG) != 0;
    options.share_fs = (effective_flags & MINIOS_PROC_LINUX_CLONE_FS_FLAG) != 0;
    options.share_sighand = (effective_flags & MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG) != 0;
    options.share_io = (effective_flags & MINIOS_PROC_LINUX_CLONE_IO_FLAG) != 0;
    options.share_sysvsem = (effective_flags & MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG) != 0;
    options.clear_sighand = clear_sighand_requested;
    options.user_stack = user_stack;
    const auto event = fork_ptrace_event(options);
    if (!namespace_flags) {
        return pidfd.finish(sched::fork_current_task(&frame, false, target_cgroup, request, event, options));
    }
    const auto child =
        sched::fork_current_task_with_namespaces(&frame, namespaces, target_cgroup, request, event, options);
    if (child < 0) {
        proc::container::release_clone_namespaces(namespaces);
    }
    return pidfd.finish(child);
}

i64 unshare_call(sched::Task& task, u64 flags) {
    constexpr u64 MINIOS_PROC_LINUX_UNSHARE_KNOWN_FLAGS =
        MINIOS_PROC_LINUX_CLONE_NAMESPACE_MASK | MINIOS_PROC_LINUX_CLONE_NEWTIME_FLAG |
        MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG | MINIOS_PROC_LINUX_CLONE_FS_FLAG | MINIOS_PROC_LINUX_CLONE_FILES_FLAG |
        MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG | MINIOS_PROC_LINUX_CLONE_VM_FLAG | MINIOS_PROC_LINUX_CLONE_THREAD_FLAG;
    if ((flags & ~MINIOS_PROC_LINUX_UNSHARE_KNOWN_FLAGS) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!task.process) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (!flags) {
        return 0;
    }
    auto& process = *task.process;
    if (task.group_leader().workers.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto shared_vm_flags = flags & (MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG | MINIOS_PROC_LINUX_CLONE_VM_FLAG |
                                          MINIOS_PROC_LINUX_CLONE_THREAD_FLAG);
    const auto mm_shared = task.mm && task.mm->refs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1;
    if (shared_vm_flags != 0 && mm_shared) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto validation = validate_namespace_creation(task.credentials, flags);
    if (validation) {
        return validation;
    }
    proc::container::CloneNamespaces namespaces{};
    const auto created = create_clone_namespaces(task, flags, namespaces);
    if (created) {
        return created;
    }
    const auto fs_requested = (flags & (MINIOS_PROC_LINUX_CLONE_FS_FLAG | MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG |
                                        MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG)) != 0;
    lib::ScopedOwner<sched::FsContext, sched::put_fs_context> unshared_fs(nullptr);
    const auto fs_shared = process.fs && process.fs->refs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1;
    if (fs_requested && fs_shared) {
        unshared_fs.reset(sched::clone_fs_context(process.fs));
        if (!unshared_fs) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    lib::ScopedOwner<fs::FdTable, fs::fd_table_put> unshared_files(nullptr);
    const auto files_shared = task.fd_table && task.fd_table->shared();
    if ((flags & MINIOS_PROC_LINUX_CLONE_FILES_FLAG) != 0 && files_shared) {
        unshared_files.reset(task.fd_table->clone());
        if (!unshared_files) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    lib::ScopedOwner<sched::SignalHandlers, sched::put_signal_handlers> unshared_handlers(nullptr);
    const auto handlers_shared =
        process.handlers && process.handlers->refs.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER) > 1;
    if ((flags & MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG) != 0 && handlers_shared) {
        unshared_handlers.reset(sched::clone_signal_handlers(process.handlers));
        if (!unshared_handlers) {
            proc::container::release_clone_namespaces(namespaces);
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
    }
    const auto sysvsem_requested =
        (flags & (MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG | MINIOS_PROC_LINUX_CLONE_NEWIPC_FLAG)) != 0;
    if (sysvsem_requested) {
        const auto reset = detail::unshare_process_sysvipc(&process);
        if (reset) {
            proc::container::release_clone_namespaces(namespaces);
            return reset;
        }
    }
    if (unshared_fs || unshared_handlers) {
        sched::install_process_contexts(unshared_fs.release(), unshared_handlers.release());
    }
    if (unshared_files) {
        auto* const replacement = unshared_files.release();
        fs::fd_table_put(task.exchange_fd_table(replacement));
    }
    sched::install_namespaces(namespaces, sched::NamespaceChange::kUnshare);
    return 0;
}

i64 mmap_hugetlb(sched::Task& task, u64 address, u64 length, u64 prot, u64 flags, u64 offset,
                 fs::File* file = nullptr) {
    const auto size = flags & MINIOS_PROC_LINUX_MAP_HUGE_MASK;
    if (size && size != MINIOS_PROC_LINUX_MAP_HUGE_2MB) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!file && offset) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    constexpr u64 MINIOS_PROC_LINUX_HUGETLB_ALLOWED_FLAGS =
        MINIOS_PROC_LINUX_MAP_PRIVATE_FLAG | MINIOS_PROC_LINUX_MAP_SHARED_FLAG | MINIOS_PROC_LINUX_MAP_ANONYMOUS_FLAG |
        MINIOS_PROC_LINUX_MAP_HUGETLB_FLAG | MINIOS_PROC_LINUX_MAP_HUGE_MASK | MINIOS_PROC_LINUX_MAP_NORESERVE_FLAG |
        MINIOS_PROC_LINUX_MAP_FIXED_FLAG | MINIOS_PROC_LINUX_MAP_FIXED_NOREPLACE_FLAG;
    if (flags & ~MINIOS_PROC_LINUX_HUGETLB_ALLOWED_FLAGS) {
        return MINIOS_PROC_LINUX_EOPNOTSUPP_CODE;
    }
    if (!file && !userns::capable(task.credentials, nullptr, userns::MINIOS_PROC_USERNS_CAP_IPC_LOCK)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    const auto reserve = !(flags & MINIOS_PROC_LINUX_MAP_NORESERVE_FLAG);
    mm::HugeMapRequest request{length, static_cast<u32>(prot), reserve, address};
    request.shared = (flags & MINIOS_PROC_LINUX_MAP_TYPE_MASK) == MINIOS_PROC_LINUX_MAP_SHARED_FLAG;
    if (flags & MINIOS_PROC_LINUX_MAP_FIXED_NOREPLACE_FLAG) {
        request.placement = mm::HugePlacement::MINIOS_MM_HUGETLB_PLACEMENT_EXCLUSIVE;
    } else if (flags & MINIOS_PROC_LINUX_MAP_FIXED_FLAG) {
        request.placement = mm::HugePlacement::MINIOS_MM_HUGETLB_PLACEMENT_REPLACE;
    }
    if (!file) {
        return mm::mm_mmap_hugetlb(*task.mm, request);
    }
    if ((prot & mm::MINIOS_MM_VMA_EXEC_MASK) && fs::mount_noexec(*file->inode)) {
        return MINIOS_PROC_LINUX_EPERM_CODE;
    }
    if (request.shared && (prot & mm::MINIOS_MM_VMA_WRITE_MASK)) {
        if (fs::mount_readonly(*file->inode)) {
            return MINIOS_PROC_LINUX_EROFS_CODE;
        }
    }
    request.file = file;
    request.offset = offset;
    FullPath path;
    if (path.data() &&
        fs::get_dentry_path(file->dentry.get(), path.data(), abi::MINIOS_ABI_FILE_PATH_BYTES, file->mount.id)) {
        request.path = path.get();
    }
    sync::IrqLockGuard mutation(file->inode->mutation_lock);
    return mm::mm_mmap_hugetlb(*task.mm, request);
}

bool implicit_exec(const sched::Task& task, u64 prot) {
    constexpr u64 MINIOS_PROC_LINUX_IMPLICIT_EXEC_MASK = mm::MINIOS_MM_VMA_READ_MASK | mm::MINIOS_MM_VMA_EXEC_MASK;
    return (prot & MINIOS_PROC_LINUX_IMPLICIT_EXEC_MASK) == mm::MINIOS_MM_VMA_READ_MASK &&
           (task.personality.load() & sched::MINIOS_SCHED_PERSONALITY_READ_EXEC_FLAG);
}

i64 mmap_call(sched::Task& task, u64 address, u64 length, u64 prot, u64 flags, i64 fd, u64 offset) {
    if (!length) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (prot & ~MINIOS_PROC_LINUX_PROTECTION_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    constexpr u64 MINIOS_PROC_LINUX_MMAP_WX_MASK = mm::MINIOS_MM_VMA_WRITE_MASK | mm::MINIOS_MM_VMA_EXEC_MASK;
    if ((prot & MINIOS_PROC_LINUX_MMAP_WX_MASK) == MINIOS_PROC_LINUX_MMAP_WX_MASK) {
        sync::IrqLockGuard guard(task.mm->lock);
        if (task.mm->mdwe_flags & mm::MINIOS_MM_MDWE_REFUSE_EXEC_GAIN) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
    }
    const auto type = flags & MINIOS_PROC_LINUX_MAP_TYPE_MASK;
    if (type != MINIOS_PROC_LINUX_MAP_SHARED_FLAG && type != MINIOS_PROC_LINUX_MAP_PRIVATE_FLAG) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto explicit_huge = (flags & MINIOS_PROC_LINUX_MAP_HUGETLB_FLAG) != 0;
    const auto anonymous = (flags & MINIOS_PROC_LINUX_MAP_ANONYMOUS_FLAG) != 0;
    const auto imply_exec = implicit_exec(task, prot);
    if (anonymous && imply_exec) {
        if (prot & mm::MINIOS_MM_VMA_WRITE_MASK) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        prot |= mm::MINIOS_MM_VMA_EXEC_MASK;
    }
    if (explicit_huge && anonymous) {
        return mmap_hugetlb(task, address, length, prot, flags, offset);
    }
    if (!explicit_huge && (flags & ~MINIOS_PROC_LINUX_MAP_ALLOWED_FLAGS)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto shared = type == MINIOS_PROC_LINUX_MAP_SHARED_FLAG;
    const auto fixed = (flags & MINIOS_PROC_LINUX_MAP_FIXED_FLAG) != 0;
    const auto no_replace = (flags & MINIOS_PROC_LINUX_MAP_FIXED_NOREPLACE_FLAG) != 0;
    const auto growsdown = (flags & MINIOS_PROC_LINUX_MAP_GROWSDOWN_FLAG) != 0;
    if (fixed && no_replace) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (offset % mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (fixed || no_replace) {
        if (!address || address % mm::MINIOS_MM_PAGE_SIZE_BYTES) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (length > static_cast<u64>(INTPTR_MAX)) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    const auto hint = static_cast<vaddr_t>(address);
    if (anonymous) {
        const auto vm_flags = static_cast<u32>(prot) | (shared ? mm::MINIOS_MM_VMA_SHARED_MASK : 0U);
        auto mapped =
            mm::mm_mmap_anon(task.mm, hint, static_cast<usize>(length), vm_flags, fixed, no_replace, growsdown);
        bool retry_hint = false;
        if (!mapped && !fixed) {
            retry_hint = !no_replace && hint != 0;
        }
        if (retry_hint) {
            mapped = mm::mm_mmap_anon(task.mm, 0, static_cast<usize>(length), vm_flags, false, false, growsdown);
        }
        if (!mapped) {
            if (no_replace && mm::mm_range_overlaps(task.mm, hint, static_cast<usize>(length))) {
                return static_cast<i64>(fs::FileError::MINIOS_FS_ERROR_EXISTS_CODE);
            }
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        return static_cast<i64>(mapped);
    }
    if (fd < 0) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    const auto file = detail::lookup(static_cast<u64>(fd));
    if (!file || !file->inode) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_ENODEV_CODE;
    }
    if (file->flags & fs::MINIOS_FS_OPEN_WRONLY_MODE) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    if (fs::mount_noexec(*file->inode)) {
        if (prot & mm::MINIOS_MM_VMA_EXEC_MASK) {
            return MINIOS_PROC_LINUX_EPERM_CODE;
        }
    } else if (imply_exec) {
        if (prot & mm::MINIOS_MM_VMA_WRITE_MASK) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        prot |= mm::MINIOS_MM_VMA_EXEC_MASK;
    }
    const auto prot_flags = static_cast<u32>(prot);
    if (shared) {
        if ((prot_flags & mm::MINIOS_MM_VMA_WRITE_MASK) != 0) {
            if ((file->flags & fs::MINIOS_FS_OPEN_RDWR_MODE) == 0) {
                return MINIOS_PROC_LINUX_EACCES_CODE;
            }
        }
    }
    if (fs::detail::hugetlb_storage(*file->inode)) {
        return mmap_hugetlb(task, address, length, prot, flags, offset, file.get());
    }
    if (explicit_huge) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    auto mapped = mm::mm_mmap_file(task.mm, file.get(), offset, static_cast<usize>(length), prot_flags, shared, hint,
                                   fixed, no_replace);
    bool retry_hint = false;
    if (!mapped && !fixed) {
        retry_hint = !no_replace && hint != 0;
    }
    if (retry_hint) {
        mapped = mm::mm_mmap_file(task.mm, file.get(), offset, static_cast<usize>(length), prot_flags, shared);
    }
    if (!mapped) {
        if (no_replace && mm::mm_range_overlaps(task.mm, hint, static_cast<usize>(length))) {
            return static_cast<i64>(fs::FileError::MINIOS_FS_ERROR_EXISTS_CODE);
        }
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    return static_cast<i64>(mapped);
}

bool valid_madvise_advice(u64 advice) {
    constexpr u64 MINIOS_PROC_LINUX_MADVISE_SUPPORTED[] = {
        MINIOS_PROC_LINUX_MADVISE_NORMAL,   MINIOS_PROC_LINUX_MADVISE_RANDOM,     MINIOS_PROC_LINUX_MADVISE_SEQUENTIAL,
        MINIOS_PROC_LINUX_MADVISE_WILLNEED, MINIOS_PROC_LINUX_MADVISE_DONTNEED,   MINIOS_PROC_LINUX_MADVISE_FREE,
        MINIOS_PROC_LINUX_MADVISE_HUGEPAGE, MINIOS_PROC_LINUX_MADVISE_NOHUGEPAGE,
    };
    for (const auto supported : MINIOS_PROC_LINUX_MADVISE_SUPPORTED) {
        if (advice == supported) {
            return true;
        }
    }
    return false;
}

i64 madvise_call(sched::Task& task, u64 address, u64 length_in, u64 advice) {
    if (!valid_madvise_advice(advice)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto page = static_cast<u64>(mm::MINIOS_MM_PAGE_SIZE_BYTES);
    if (address % page != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (length_in > UINT64_MAX - (page - 1)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto length = (length_in + page - 1) & ~(page - 1);
    if (length_in && !length) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (address > UINT64_MAX - length) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!length) {
        return 0;
    }
    if (advice == MINIOS_PROC_LINUX_MADVISE_DONTNEED) {
        const auto dropped =
            mm::mm_madvise_dontneed(task.mm, static_cast<vaddr_t>(address), static_cast<usize>(length));
        return dropped ? 0 : MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    if (advice == MINIOS_PROC_LINUX_MADVISE_HUGEPAGE || advice == MINIOS_PROC_LINUX_MADVISE_NOHUGEPAGE) {
        const auto enabled = advice == MINIOS_PROC_LINUX_MADVISE_HUGEPAGE;
        const auto updated =
            mm::mm_madvise_hugepage(task.mm, static_cast<vaddr_t>(address), static_cast<usize>(length), enabled);
        return updated ? 0 : MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    return 0;
}

i64 mprotect_call(sched::Task& task, u64 address, u64 length, u64 prot) {
    if (!length || prot & ~MINIOS_PROC_LINUX_PROTECTION_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (address % mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    bool denied = false;
    const auto changed = mm::mm_mprotect(task.mm, static_cast<vaddr_t>(address), static_cast<usize>(length),
                                         static_cast<u32>(prot), &denied, implicit_exec(task, prot));
    if (denied) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    return changed ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
}

i64 munmap_call(sched::Task& task, u64 address, u64 length) {
    if (!length || address % mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto removed = mm::mm_munmap(task.mm, static_cast<vaddr_t>(address), static_cast<usize>(length));
    return removed ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
}

i64 msync_call(sched::Task& task, u64 address, u64 length, u64 flags) {
    if (!length || address % mm::MINIOS_MM_PAGE_SIZE_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto allowed = MINIOS_PROC_LINUX_MSYNC_SYNC_FLAG | MINIOS_PROC_LINUX_MSYNC_ASYNC_FLAG |
                         MINIOS_PROC_LINUX_MSYNC_INVALIDATE_FLAG;
    if (flags & ~allowed) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (!mm::mm_range_mapped(task.mm, static_cast<vaddr_t>(address), static_cast<usize>(length))) {
        return MINIOS_PROC_LINUX_ENOMEM_CODE;
    }
    return 0;
}

struct Timespec {
    i64 seconds;
    i64 nanoseconds;
};
struct Timeval {
    i64 seconds;
    i64 microseconds;
};
struct Flock {
    u8 bytes[32];
};

i64 fsync_fd(u64 number) {
    const auto file = detail::lookup(number);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    return fs::fsync(file.get()) ? 0 : MINIOS_PROC_LINUX_EIO_CODE;
}

i64 truncate_path(sched::Task& task, vaddr_t source, u64 length) {
    FullPath path;
    const auto resolved = resolve_path(task, static_cast<i32>(MINIOS_PROC_LINUX_AT_FDCWD), source, path);
    if (resolved) {
        return resolved;
    }
    if (!path.get()[0]) {
        return MINIOS_PROC_LINUX_ENOENT_CODE;
    }
    fs::FileError error{};
    lib::ScopedOwner<fs::Inode, fs::inode_put_ref> inode(fs::lookup_inode(path.get(), &error, true));
    if (!inode) {
        return static_cast<i64>(error);
    }
    if (inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE ? MINIOS_PROC_LINUX_EISDIR_CODE
                                                                            : MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (fs::mount_readonly(*inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    if (!fs::permission_allowed(*inode, fs::MINIOS_FS_PERMISSION_WRITE_MASK)) {
        return MINIOS_PROC_LINUX_EACCES_CODE;
    }
    if (!inode->iops || !inode->iops->truncate) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (fs::detail::hugetlb_storage(*inode) && length % mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sync::IrqLockGuard mutation(inode->mutation_lock);
    if (!inode->iops->truncate(inode.get(), length)) {
        return MINIOS_PROC_LINUX_EIO_CODE;
    }
    fs::inode_touch_write(inode.get());
    return 0;
}

i64 ftruncate_call(u64 number, u64 length) {
    const auto file = detail::lookup(number);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (!(file->flags & (fs::MINIOS_FS_OPEN_WRONLY_MODE | fs::MINIOS_FS_OPEN_RDWR_MODE))) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (file->inode->type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (fs::mount_readonly(*file->inode)) {
        return MINIOS_PROC_LINUX_EROFS_CODE;
    }
    if (!file->inode->iops || !file->inode->iops->truncate) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (fs::detail::hugetlb_storage(*file->inode) && length % mm::sv39::MINIOS_MM_SV39_MEGAPAGE_BYTES) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sync::IrqLockGuard mutation(file->inode->mutation_lock);
    if (!file->inode->iops->truncate(file->inode, length)) {
        return MINIOS_PROC_LINUX_EIO_CODE;
    }
    fs::inode_touch_write(file->inode);
    return 0;
}

i64 fallocate_call(u64 number, u32 mode, u64 offset, u64 length) {
    constexpr u32 MINIOS_PROC_LINUX_FALLOCATE_KEEP_SIZE = 1;
    constexpr u32 MINIOS_PROC_LINUX_FALLOCATE_PUNCH_HOLE = 2;
    constexpr u32 MINIOS_PROC_LINUX_FALLOCATE_PUNCH_FLAGS =
        MINIOS_PROC_LINUX_FALLOCATE_PUNCH_HOLE | MINIOS_PROC_LINUX_FALLOCATE_KEEP_SIZE;
    const auto file = detail::lookup(number);
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    if (!length || (offset | length) > INT64_MAX) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    auto operation = fs::RangeOperation::MINIOS_FS_RANGE_ALLOCATE;
    if (mode == MINIOS_PROC_LINUX_FALLOCATE_KEEP_SIZE) {
        operation = fs::RangeOperation::MINIOS_FS_RANGE_KEEP_SIZE;
    } else if (mode == MINIOS_PROC_LINUX_FALLOCATE_PUNCH_FLAGS) {
        operation = fs::RangeOperation::MINIOS_FS_RANGE_PUNCH_HOLE;
    } else if (mode) {
        return MINIOS_PROC_LINUX_EOPNOTSUPP_CODE;
    }
    if (!(file->flags & (fs::MINIOS_FS_OPEN_WRONLY_MODE | fs::MINIOS_FS_OPEN_RDWR_MODE))) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    auto& inode = *file->inode;
    if (inode.type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
        return MINIOS_PROC_LINUX_ESPIPE_CODE;
    }
    if (inode.type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
        return MINIOS_PROC_LINUX_EISDIR_CODE;
    }
    if (inode.type != fs::InodeType::MINIOS_FS_INODE_REGULAR_TYPE) {
        return MINIOS_PROC_LINUX_ENODEV_CODE;
    }
    // Both arguments fit signed 64 bits. Their unsigned sum cannot wrap.
    return static_cast<i64>(fs::allocate_range(inode, operation, offset, offset + length));
}

bool clock_is_monotonic(u64 clock) {
    if (clock == MINIOS_PROC_LINUX_CLOCK_MONOTONIC || clock == MINIOS_PROC_LINUX_CLOCK_MONOTONIC_RAW) {
        return true;
    }
    return clock == MINIOS_PROC_LINUX_CLOCK_MONOTONIC_COARSE;
}

bool clock_is_boottime(u64 clock) {
    if (clock == MINIOS_PROC_LINUX_CLOCK_BOOTTIME) {
        return true;
    }
    return clock == MINIOS_PROC_LINUX_CLOCK_BOOTTIME_ALARM;
}

bool clock_is_realtime(u64 clock) {
    if (clock == MINIOS_PROC_LINUX_CLOCK_REALTIME || clock == MINIOS_PROC_LINUX_CLOCK_REALTIME_ALARM) {
        return true;
    }
    return clock == MINIOS_PROC_LINUX_CLOCK_TAI;
}

i64 clock_gettime_call(sched::Task& task, u64 clock, vaddr_t dst) {
    if (clock == MINIOS_PROC_LINUX_CLOCK_PROCESS_CPUTIME || clock == MINIOS_PROC_LINUX_CLOCK_THREAD_CPUTIME) {
        u64 ticks = 0;
        if (clock == MINIOS_PROC_LINUX_CLOCK_PROCESS_CPUTIME) {
            if (task.process) {
                ticks = task.process->cpu_ticks.load(lib::MemoryOrder::MINIOS_LIB_ATOMIC_ACQUIRE_ORDER);
            }
        } else {
            ticks = task.runtime_ticks();
        }
        const auto ns_value = ticks > UINT64_MAX / MINIOS_PROC_LINUX_CPU_CLOCK_TICK_NS
                                  ? UINT64_MAX
                                  : ticks * MINIOS_PROC_LINUX_CPU_CLOCK_TICK_NS;
        Timespec value{};
        value.seconds = static_cast<i64>(ns_value / MINIOS_PROC_LINUX_NANOS_PER_SECOND);
        value.nanoseconds = static_cast<i64>(ns_value % MINIOS_PROC_LINUX_NANOS_PER_SECOND);
        return copy_to_user(dst, &value, sizeof(value)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    auto* const ns = proc::container::task_time_namespace(&task);
    i64 offset = 0;
    if (clock_is_monotonic(clock)) {
        offset = proc::container::read_time_namespace_offsets(ns, false);
    } else if (clock_is_boottime(clock)) {
        offset = proc::container::read_time_namespace_offsets(ns, true);
    } else if (clock_is_realtime(clock)) {
        offset = proc::container::realtime_clock_offset_ns();
    }
    const auto base = proc::container::time_namespace_base_ns();
    const auto adjusted = proc::container::time_namespace_apply_offset(base, offset);
    Timespec value{};
    value.seconds = static_cast<i64>(adjusted / MINIOS_PROC_LINUX_NANOS_PER_SECOND);
    value.nanoseconds = static_cast<i64>(adjusted % MINIOS_PROC_LINUX_NANOS_PER_SECOND);
    return copy_to_user(dst, &value, sizeof(value)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i64 gettimeofday_call(vaddr_t tv, vaddr_t tz) {
    if (tv) {
        const auto now = proc::container::realtime_clock_ns();
        Timeval value{};
        value.seconds = static_cast<i64>(now / MINIOS_PROC_LINUX_NANOS_PER_SECOND);
        value.microseconds =
            static_cast<i64>((now % MINIOS_PROC_LINUX_NANOS_PER_SECOND) / MINIOS_PROC_LINUX_MICROS_PER_SECOND);
        if (!copy_to_user(tv, &value, sizeof(value))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    if (tz) {
        i32 zone[2]{};
        if (!copy_to_user(tz, zone, sizeof(zone))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    return 0;
}

i64 getrandom_call(vaddr_t dst, u64 length, u64 flags) {
    constexpr u64 MINIOS_PROC_LINUX_GRND_NONBLOCK_FLAG = 1;
    constexpr u64 MINIOS_PROC_LINUX_GRND_RANDOM_FLAG = 2;
    constexpr u64 MINIOS_PROC_LINUX_GRND_INSECURE_FLAG = 4;
    constexpr u64 MINIOS_PROC_LINUX_GRND_CONFLICT_MASK =
        MINIOS_PROC_LINUX_GRND_RANDOM_FLAG | MINIOS_PROC_LINUX_GRND_INSECURE_FLAG;
    constexpr u64 MINIOS_PROC_LINUX_GRND_ALLOWED_MASK =
        MINIOS_PROC_LINUX_GRND_NONBLOCK_FLAG | MINIOS_PROC_LINUX_GRND_CONFLICT_MASK;
    constexpr usize MINIOS_PROC_LINUX_GRND_CHUNK_BYTES = 256;
    constexpr usize MINIOS_PROC_LINUX_GRND_CALL_BYTES = 1024;
    if ((flags & ~MINIOS_PROC_LINUX_GRND_ALLOWED_MASK) ||
        (flags & MINIOS_PROC_LINUX_GRND_CONFLICT_MASK) == MINIOS_PROC_LINUX_GRND_CONFLICT_MASK) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (length > MINIOS_PROC_LINUX_GRND_CALL_BYTES) {
        length = MINIOS_PROC_LINUX_GRND_CALL_BYTES;
    }
    u8 buffer[MINIOS_PROC_LINUX_GRND_CHUNK_BYTES]{};
    usize done = 0;
    while (done < length) {
        const auto count = length - done < sizeof(buffer) ? length - done : sizeof(buffer);
        if (!drivers::random::fill(buffer, count)) {
            const auto error = flags & MINIOS_PROC_LINUX_GRND_NONBLOCK_FLAG ? MINIOS_PROC_LINUX_EAGAIN_CODE
                                                                            : MINIOS_PROC_LINUX_EIO_CODE;
            return done ? static_cast<i64>(done) : error;
        }
        const auto copied = copy_to_user(dst + done, buffer, count);
        lib::erase_bytes(buffer, count);
        if (!copied) {
            return done ? static_cast<i64>(done) : MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        done += count;
    }
    return static_cast<i64>(done);
}

i64 read_directory(fs::File* file, vaddr_t dst, usize capacity) {
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    sync::IrqLockGuard position(file->position_lock);
    const auto snapshot = fs::snapshot_directory(*file);
    if (snapshot != fs::FileError::MINIOS_FS_ERROR_NONE_CODE) {
        return static_cast<i64>(snapshot);
    }
    usize used = 0;
    i64 error = 0;
    // linux_dirent64 的名称从第 19 字节开始，记录长度按 8 字节对齐。
    while (file->offset < file->directory.count) {
        const auto& entry = file->directory.entries[file->offset];
        const auto next = file->offset + 1;
        const auto name_bytes = strlen(entry.name) + 1;
        const auto size = static_cast<u16>((19 + name_bytes + 7) & ~7ULL);
        if (size > capacity - used) {
            error = MINIOS_PROC_LINUX_EINVAL_CODE;
            break;
        }
        u8 record[280]{};
        memcpy(record, &entry.ino, 8);
        memcpy(record + 8, &next, 8);
        memcpy(record + 16, &size, 2);
        constexpr usize MINIOS_PROC_LINUX_DIRENT_TYPE_OFFSET = 18;
        constexpr u8 MINIOS_PROC_LINUX_DIRENT_DIRECTORY_TYPE = 4;
        constexpr u8 MINIOS_PROC_LINUX_DIRENT_FILE_TYPE = 8;
        constexpr u8 MINIOS_PROC_LINUX_DIRENT_LINK_TYPE = 10;
        constexpr u8 MINIOS_PROC_LINUX_DIRENT_SOCKET_TYPE = 12;
        auto type = MINIOS_PROC_LINUX_DIRENT_FILE_TYPE;
        if (entry.type == fs::InodeType::MINIOS_FS_INODE_DIRECTORY_TYPE) {
            type = MINIOS_PROC_LINUX_DIRENT_DIRECTORY_TYPE;
        } else if (entry.type == fs::InodeType::MINIOS_FS_INODE_SYMLINK_TYPE) {
            type = MINIOS_PROC_LINUX_DIRENT_LINK_TYPE;
        } else if (entry.type == fs::InodeType::MINIOS_FS_INODE_SOCKET_TYPE) {
            type = MINIOS_PROC_LINUX_DIRENT_SOCKET_TYPE;
        }
        record[MINIOS_PROC_LINUX_DIRENT_TYPE_OFFSET] = type;
        memcpy(record + 19, entry.name, name_bytes);
        const auto stored = copy_to_user(dst + used, record, size);
        if (!stored) {
            error = MINIOS_PROC_LINUX_EFAULT_CODE;
            break;
        }
        file->offset = next;
        used += size;
    }
    return used ? static_cast<i64>(used) : error;
}

// Linux RV64 struct rusage: two __kernel_old_timeval values and fourteen
// signed machine words. Unmaintained compatibility fields are always zero.
struct LinuxRusage {
    Timeval user{};
    Timeval system{};
    i64 max_rss_kib = 0;
    i64 shared_integral = 0;
    i64 data_integral = 0;
    i64 stack_integral = 0;
    i64 minor_faults = 0;
    i64 major_faults = 0;
    i64 swaps = 0;
    i64 input_blocks = 0;
    i64 output_blocks = 0;
    i64 messages_sent = 0;
    i64 messages_received = 0;
    i64 signals = 0;
    i64 voluntary = 0;
    i64 involuntary = 0;
};
constexpr usize MINIOS_PROC_LINUX_RUSAGE_ABI_BYTES = 144;
static_assert(sizeof(LinuxRusage) == MINIOS_PROC_LINUX_RUSAGE_ABI_BYTES);

Timeval usage_time(u64 ticks) {
    constexpr auto MINIOS_PROC_LINUX_RUSAGE_HZ = arch::timer::MINIOS_ARCH_TIMER_TICK_HZ;
    constexpr auto MINIOS_PROC_LINUX_RUSAGE_TICK_US = MINIOS_PROC_LINUX_MICROS_PER_SECOND / MINIOS_PROC_LINUX_RUSAGE_HZ;
    return {static_cast<i64>(ticks / MINIOS_PROC_LINUX_RUSAGE_HZ),
            static_cast<i64>((ticks % MINIOS_PROC_LINUX_RUSAGE_HZ) * MINIOS_PROC_LINUX_RUSAGE_TICK_US)};
}

bool store_usage(vaddr_t address, const sched::ResourceUsage& usage) {
    constexpr u64 MINIOS_PROC_LINUX_RUSAGE_KIB_BYTES = 1024;
    constexpr u64 MINIOS_PROC_LINUX_RUSAGE_PAGE_KIB =
        mm::MINIOS_MM_PAGE_SIZE_BYTES / MINIOS_PROC_LINUX_RUSAGE_KIB_BYTES;
    LinuxRusage result{};
    result.user = usage_time(usage.user_ticks);
    result.system = usage_time(usage.system_ticks);
    result.max_rss_kib = static_cast<i64>(usage.max_rss_pages * MINIOS_PROC_LINUX_RUSAGE_PAGE_KIB);
    result.minor_faults = static_cast<i64>(usage.minor_faults);
    result.major_faults = static_cast<i64>(usage.major_faults);
    result.input_blocks = static_cast<i64>(usage.input_blocks);
    result.output_blocks = static_cast<i64>(usage.output_blocks);
    result.voluntary = static_cast<i64>(usage.voluntary);
    result.involuntary = static_cast<i64>(usage.involuntary);
    return copy_to_user(address, &result, sizeof(result));
}

i64 times_call(vaddr_t address) {
    constexpr usize MINIOS_PROC_LINUX_TIMES_ABI_BYTES = 32;
    constexpr u64 MINIOS_PROC_LINUX_TIMES_USER_HZ = 100;
    static_assert(sizeof(sched::ProcessTimes) == MINIOS_PROC_LINUX_TIMES_ABI_BYTES);
    static_assert(arch::timer::MINIOS_ARCH_TIMER_TICK_HZ == MINIOS_PROC_LINUX_TIMES_USER_HZ);
    if (address) {
        const auto sample = sched::current_times();
        if (!copy_to_user(address, &sample, sizeof(sample))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    return static_cast<i64>(arch::timer::ticks());
}

i64 getrusage_call(i32 who, vaddr_t address) {
    constexpr i32 MINIOS_PROC_LINUX_RUSAGE_CHILDREN_ID = -1;
    constexpr i32 MINIOS_PROC_LINUX_RUSAGE_THREAD_ID = 1;
    using enum sched::UsageScope;
    auto scope = MINIOS_SCHED_USAGE_SCOPE_SELF;
    if (who == MINIOS_PROC_LINUX_RUSAGE_CHILDREN_ID) {
        scope = MINIOS_SCHED_USAGE_SCOPE_CHILDREN;
    } else if (who == MINIOS_PROC_LINUX_RUSAGE_THREAD_ID) {
        scope = MINIOS_SCHED_USAGE_SCOPE_THREAD;
    } else if (who) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    return store_usage(address, sched::current_usage(scope)) ? 0 : MINIOS_PROC_LINUX_EFAULT_CODE;
}

i32 wait4_status(const sched::WaitEvent& event) {
    constexpr i32 MINIOS_PROC_LINUX_WAIT_STATUS_SHIFT = 8;
    constexpr i32 MINIOS_PROC_LINUX_WAIT_STOP_BYTE = 0x7f;
    constexpr i32 MINIOS_PROC_LINUX_WAIT_CORE_FLAG = 0x80;
    constexpr i32 MINIOS_PROC_LINUX_WAIT_CONTINUED_STATUS = 0xffff;
    using enum sched::WaitCause;
    switch (event.cause) {
        case MINIOS_SCHED_WAIT_CAUSE_EXITED: {
            return event.status << MINIOS_PROC_LINUX_WAIT_STATUS_SHIFT;
        }
        case MINIOS_SCHED_WAIT_CAUSE_KILLED: {
            return event.status;
        }
        case MINIOS_SCHED_WAIT_CAUSE_DUMPED: {
            return event.status | MINIOS_PROC_LINUX_WAIT_CORE_FLAG;
        }
        case MINIOS_SCHED_WAIT_CAUSE_TRAPPED:
        case MINIOS_SCHED_WAIT_CAUSE_STOPPED: {
            return (event.status << MINIOS_PROC_LINUX_WAIT_STATUS_SHIFT) | MINIOS_PROC_LINUX_WAIT_STOP_BYTE;
        }
        case MINIOS_SCHED_WAIT_CAUSE_CONTINUED: {
            return MINIOS_PROC_LINUX_WAIT_CONTINUED_STATUS;
        }
    }
    return 0;
}

sched::WaitOptions wait_selection(u64 options, sched::ResourceUsage* usage) {
    sched::WaitOptions selection{};
    selection.nonblocking = (options & MINIOS_PROC_LINUX_WAIT_NOHANG) != 0;
    selection.stopped = (options & MINIOS_PROC_LINUX_WAIT_UNTRACED) != 0;
    selection.continued = (options & MINIOS_PROC_LINUX_WAIT_CONTINUED) != 0;
    selection.clone_only = (options & MINIOS_PROC_LINUX_WAIT_CLONE) != 0;
    selection.all_children = (options & MINIOS_PROC_LINUX_WAIT_ALL) != 0;
    selection.own_thread = (options & MINIOS_PROC_LINUX_WAIT_NOTHREAD) != 0;
    selection.usage = usage;
    return selection;
}

i64 wait_process(i32 pid, vaddr_t dst, u64 options, vaddr_t usage) {
    constexpr u64 MINIOS_PROC_LINUX_WAIT_FLAGS = MINIOS_PROC_LINUX_WAIT_NOHANG | MINIOS_PROC_LINUX_WAIT_UNTRACED |
                                                 MINIOS_PROC_LINUX_WAIT_CONTINUED |
                                                 MINIOS_PROC_LINUX_WAIT_SELECTION_MASK;
    if (options & ~MINIOS_PROC_LINUX_WAIT_FLAGS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (pid == INT32_MIN) {
        return MINIOS_PROC_LINUX_ESRCH_CODE;
    }
    if (dst) {
        const auto ready = syscall::prepare_user_write(dst, sizeof(i32));
        if (!ready) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    sched::ResourceUsage reported{};
    sched::WaitEvent event{};
    auto selection = wait_selection(options, usage ? &reported : nullptr);
    selection.pid = pid;
    const auto result = sched::wait_process(selection, event);
    if (result <= 0) {
        return result;
    }
    if (dst) {
        const auto status = wait4_status(event);
        const auto stored = copy_to_user(dst, &status, sizeof(status));
        if (!stored) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    // Linux copies rusage after consuming the event. WNOHANG with no
    // report above leaves even an invalid rusage pointer untouched.
    if (usage && !store_usage(usage, reported)) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return result;
}

// Only write the SIGCHLD fields touched by Linux, leaving the rest of the
// siginfo union (including si_utime/si_stime) alone.
struct WaitIdInfo {
    i32 number = 0;
    i32 error = 0;
    i32 cause = 0;
    u32 padding = 0;
    i32 pid = 0;
    u32 uid = 0;
    i32 status = 0;
};
constexpr usize MINIOS_PROC_LINUX_WAITID_PREFIX_BYTES = 28;
static_assert(sizeof(WaitIdInfo) == MINIOS_PROC_LINUX_WAITID_PREFIX_BYTES);

i64 select_wait_id(i32 which, i32 id, sched::WaitOptions& selection, detail::FileRef& file) {
    constexpr i32 MINIOS_PROC_LINUX_WAITID_ALL_ID = 0;
    constexpr i32 MINIOS_PROC_LINUX_WAITID_PID_ID = 1;
    constexpr i32 MINIOS_PROC_LINUX_WAITID_PGID_ID = 2;
    constexpr i32 MINIOS_PROC_LINUX_WAITID_PIDFD_ID = 3;
    if (which == MINIOS_PROC_LINUX_WAITID_ALL_ID) {
        return 0;
    }
    if (id < 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (which == MINIOS_PROC_LINUX_WAITID_PID_ID) {
        selection.pid = id;
        return id ? 0 : MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    if (which == MINIOS_PROC_LINUX_WAITID_PGID_ID) {
        if (id) {
            selection.explicit_pgid = static_cast<u32>(id);
        } else {
            selection.pid = 0;
        }
        return 0;
    }
    if (which != MINIOS_PROC_LINUX_WAITID_PIDFD_ID) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    file.reset(detail::lookup(static_cast<u32>(id)).release());
    if (!file) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    selection.identity = proc::pidfd::identity(*file);
    if (!selection.identity) {
        return MINIOS_PROC_LINUX_EBADF_CODE;
    }
    sync::IrqLockGuard guard(file->position_lock);
    if (file->flags & fs::MINIOS_FS_PIPE_NONBLOCK_MASK) {
        selection.nonblocking = true;
    }
    return 0;
}

i64 waitid_call(i32 which, i32 id, vaddr_t dst, u64 options, vaddr_t usage) {
    constexpr u64 MINIOS_PROC_LINUX_WAITID_EVENTS =
        MINIOS_PROC_LINUX_WAIT_EXITED | MINIOS_PROC_LINUX_WAIT_UNTRACED | MINIOS_PROC_LINUX_WAIT_CONTINUED;
    constexpr u64 MINIOS_PROC_LINUX_WAITID_FLAGS = MINIOS_PROC_LINUX_WAITID_EVENTS | MINIOS_PROC_LINUX_WAIT_NOHANG |
                                                   MINIOS_PROC_LINUX_WAIT_NOWAIT |
                                                   MINIOS_PROC_LINUX_WAIT_SELECTION_MASK;
    if (!(options & MINIOS_PROC_LINUX_WAITID_EVENTS) || (options & ~MINIOS_PROC_LINUX_WAITID_FLAGS)) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    sched::ResourceUsage reported{};
    auto selection = wait_selection(options, usage ? &reported : nullptr);
    selection.exited = (options & MINIOS_PROC_LINUX_WAIT_EXITED) != 0;
    selection.keep = (options & MINIOS_PROC_LINUX_WAIT_NOWAIT) != 0;
    detail::FileRef file(nullptr);
    const auto error = select_wait_id(which, id, selection, file);
    if (error) {
        return error;
    }
    sched::WaitEvent event{};
    const auto pid = sched::wait_process(selection, event);
    WaitIdInfo info{};
    if (pid > 0) {
        if (usage && !store_usage(usage, reported)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        info.number = sched::MINIOS_SCHED_SIGNAL_CHILD_NUMBER;
        info.cause = static_cast<i32>(event.cause);
        info.pid = static_cast<i32>(pid);
        info.uid = event.uid;
        info.status = event.status;
    }
    if (dst && !copy_to_user(dst, &info, sizeof(info))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!pid && !(options & MINIOS_PROC_LINUX_WAIT_NOHANG)) {
        return MINIOS_PROC_LINUX_EAGAIN_CODE;
    }
    return pid < 0 ? pid : 0;
}

// Linux commits a valid change before reporting a fault in the old-limit
// output. Copy the request first so aliased input and output are safe.
i64 update_byte_limit(sched::Task& task, u64 resource, vaddr_t input, vaddr_t output) {
    auto& process = *task.process;
    Limit requested{};
    if (input && !copy_from_user(&requested, input, sizeof(requested))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (requested.soft > requested.hard) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    Limit old{};
    {
        sync::IrqLockGuard guard(process.limits_lock);
        auto& pair = resource == MINIOS_PROC_LINUX_CORE_RESOURCE ? process.limits.core : process.limits.memlock;
        old = {pair.soft_bytes, pair.hard_bytes};
        if (input) {
            if (requested.hard > old.hard &&
                !userns::capable(task.credentials, nullptr, userns::MINIOS_PROC_USERNS_CAP_SYS_RESOURCE)) {
                return MINIOS_PROC_LINUX_EPERM_CODE;
            }
            pair = {requested.soft, requested.hard};
        }
    }
    if (output && !copy_to_user(output, &old, sizeof(old))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

// NOFILE keeps the file table's fixed hard limit and commit order.
// 新旧指针可以相同。先复制并校验请求，再复制旧值，最后提交，失败时保留原上限。
i64 update_limit(sched::Task& task, u64 pid, u64 resource, vaddr_t input, vaddr_t output) {
    const auto own = pid == 0 || pid == task.visible_pid();
    if (!own && pid != task.group_leader().visible_pid()) {
        return MINIOS_PROC_LINUX_ESRCH_CODE;
    }
    const auto byte_limit =
        resource == MINIOS_PROC_LINUX_MEMLOCK_RESOURCE || resource == MINIOS_PROC_LINUX_CORE_RESOURCE;
    if (byte_limit && task.process) {
        return update_byte_limit(task, resource, input, output);
    }
    if (resource != MINIOS_PROC_LINUX_NOFILE_RESOURCE) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const Limit old{task.fd_table->limit(), fs::FdTable::MINIOS_FS_FD_HARD_LIMIT};
    Limit requested{};
    if (input) {
        const auto loaded = copy_from_user(&requested, input, sizeof(requested));
        if (!loaded) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if (requested.hard != old.hard || requested.soft > requested.hard) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    if (output) {
        const auto stored = copy_to_user(output, &old, sizeof(old));
        if (!stored) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    if (input) {
        const auto updated = task.fd_table->set_limit(requested.soft);
        if (!updated) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
    }
    return 0;
}

struct PtraceIovec {
    vaddr_t base;
    usize length;
};
static_assert(sizeof(PtraceIovec) == 2 * sizeof(u64));

struct PtracePeeksiginfoArgs {
    u64 offset;
    u32 flags;
    i32 nr;
};
static_assert(sizeof(PtracePeeksiginfoArgs) == 16);

struct PtraceSeccompMetadata {
    u64 filter_off;
    u64 flags;
};
static_assert(sizeof(PtraceSeccompMetadata) == 16);

i64 ptrace_regset_get(sched::Task& task, i32 pid, vaddr_t note, vaddr_t iovec_address) {
    const auto fpregset = note == proc::ptrace::MINIOS_PROC_PTRACE_NOTE_PRFPREG;
    if (!fpregset && note != proc::ptrace::MINIOS_PROC_PTRACE_NOTE_PRSTATUS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    PtraceIovec iovec{};
    if (!copy_from_user(&iovec, iovec_address, sizeof(iovec))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (iovec.length % sizeof(u64) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    u64 regs[proc::ptrace::MINIOS_PROC_PTRACE_REGISTER_COUNT]{};
    proc::ptrace::Fpregset fp{};
    i64 result = 0;
    const void* source = regs;
    usize total = sizeof(regs);
    if (fpregset) {
        result = sched::ptrace_get_fpregs(task, pid, fp);
        source = &fp;
        total = sizeof(fp);
    } else {
        result = sched::ptrace_get_regs(task, pid, regs);
    }
    if (result < 0) {
        return result;
    }
    const auto copied = iovec.length < total ? static_cast<usize>(iovec.length) : total;
    if (copied != 0) {
        if (!copy_to_user(iovec.base, source, copied)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    iovec.length = copied;
    if (!copy_to_user(iovec_address, &iovec, sizeof(iovec))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 ptrace_regset_set(sched::Task& task, i32 pid, vaddr_t note, vaddr_t iovec_address) {
    const auto fpregset = note == proc::ptrace::MINIOS_PROC_PTRACE_NOTE_PRFPREG;
    if (!fpregset && note != proc::ptrace::MINIOS_PROC_PTRACE_NOTE_PRSTATUS) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    PtraceIovec iovec{};
    if (!copy_from_user(&iovec, iovec_address, sizeof(iovec))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (iovec.length % sizeof(u64) != 0) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    u64 regs[proc::ptrace::MINIOS_PROC_PTRACE_REGISTER_COUNT]{};
    proc::ptrace::Fpregset fp{};
    i64 result = 0;
    void* destination = regs;
    usize total = sizeof(regs);
    if (fpregset) {
        result = sched::ptrace_get_fpregs(task, pid, fp);
        destination = &fp;
        total = sizeof(fp);
    } else {
        result = sched::ptrace_get_regs(task, pid, regs);
    }
    if (result < 0) {
        return result;
    }
    const auto copied = iovec.length < total ? static_cast<usize>(iovec.length) : total;
    if (copied != 0) {
        if (!copy_from_user(destination, iovec.base, copied)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    const auto updated = fpregset ? sched::ptrace_set_fpregs(task, pid, fp) : sched::ptrace_set_regs(task, pid, regs);
    if (updated < 0) {
        return updated;
    }
    iovec.length = copied;
    if (!copy_to_user(iovec_address, &iovec, sizeof(iovec))) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    return 0;
}

i64 ptrace_call(sched::Task& task, u64 request, u64 pid_arg, u64 address, u64 data) {
    if (!task.process) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto pid = static_cast<i32>(pid_arg);
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_TRACEME) {
        return sched::ptrace_traceme(task);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_CONT) {
        return sched::ptrace_continue(task, pid, static_cast<u32>(data));
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_KILL) {
        return sched::ptrace_kill(task, pid);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_PEEKTEXT ||
        request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_PEEKDATA) {
        u64 value = 0;
        const auto result = sched::ptrace_peek(task, pid, address, value);
        if (result < 0) {
            return result;
        }
        if (!copy_to_user(data, &value, sizeof(value))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_POKETEXT ||
        request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_POKEDATA) {
        return sched::ptrace_poke(task, pid, address, data);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_ATTACH) {
        return sched::ptrace_attach(task, pid, false, 0, 0);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SEIZE) {
        return sched::ptrace_attach(task, pid, true, data, address);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_DETACH) {
        return sched::ptrace_detach(task, pid, static_cast<u32>(data));
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_INTERRUPT) {
        return sched::ptrace_interrupt(task, pid);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_LISTEN) {
        return sched::ptrace_listen(task, pid);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SYSCALL) {
        return sched::ptrace_resume(task, pid, static_cast<u32>(data), proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SYSCALL);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SINGLESTEP) {
        return sched::ptrace_resume(task, pid, static_cast<u32>(data),
                                    proc::ptrace::MINIOS_PROC_PTRACE_RESUME_SINGLESTEP);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_GETREGS ||
        request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SETREGS) {
        u64 regs[proc::ptrace::MINIOS_PROC_PTRACE_REGISTER_COUNT]{};
        if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SETREGS) {
            if (!copy_from_user(regs, address, sizeof(regs))) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            return sched::ptrace_set_regs(task, pid, regs);
        }
        const auto result = sched::ptrace_get_regs(task, pid, regs);
        if (result < 0) {
            return result;
        }
        if (!copy_to_user(address, regs, sizeof(regs))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SETOPTIONS) {
        return sched::ptrace_set_options(task, pid, data);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_GETEVENTMSG) {
        u64 message = 0;
        const auto result = sched::ptrace_get_eventmsg(task, pid, message);
        if (result < 0) {
            return result;
        }
        if (!copy_to_user(data, &message, sizeof(message))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_GETSIGINFO) {
        sched::SignalInfo info{};
        const auto result = sched::ptrace_get_siginfo(task, pid, info);
        if (result < 0) {
            return result;
        }
        if (!copy_to_user(data, &info, sizeof(info))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SETSIGINFO) {
        sched::SignalInfo info{};
        if (!copy_from_user(&info, data, sizeof(info))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return sched::ptrace_set_siginfo(task, pid, info);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_PEEKSIGINFO) {
        PtracePeeksiginfoArgs arguments{};
        if (!copy_from_user(&arguments, address, sizeof(arguments))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        if ((arguments.flags & ~proc::ptrace::MINIOS_PROC_PTRACE_PEEKSIGINFO_FLAG_SHARED) != 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        if (arguments.nr < 0) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        const auto shared = (arguments.flags & proc::ptrace::MINIOS_PROC_PTRACE_PEEKSIGINFO_FLAG_SHARED) != 0;
        if (arguments.nr == 0) {
            sched::SignalInfo ignored{};
            bool found = false;
            const auto result = sched::ptrace_peek_siginfo(task, pid, shared, arguments.offset, ignored, found);
            return result < 0 ? result : 0;
        }
        i32 written = 0;
        for (i32 i = 0; i < arguments.nr; ++i) {
            sched::SignalInfo info{};
            bool found = false;
            const auto offset = arguments.offset + static_cast<u64>(i);
            const auto result = sched::ptrace_peek_siginfo(task, pid, shared, offset, info, found);
            if (result < 0) {
                return written > 0 ? written : result;
            }
            if (!found) {
                break;
            }
            const auto slot = static_cast<u64>(i) * static_cast<u64>(sizeof(info));
            if (slot > UINT64_MAX - data) {
                return written > 0 ? written : MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            if (!copy_to_user(data + slot, &info, sizeof(info))) {
                return written > 0 ? written : MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            ++written;
        }
        return written;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_GETSIGMASK) {
        if (address != sizeof(u64)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        u64 mask = 0;
        const auto result = sched::ptrace_get_sigmask(task, pid, mask);
        if (result < 0) {
            return result;
        }
        if (!copy_to_user(data, &mask, sizeof(mask))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return 0;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SETSIGMASK) {
        if (address != sizeof(u64)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        u64 mask = 0;
        if (!copy_from_user(&mask, data, sizeof(mask))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return sched::ptrace_set_sigmask(task, pid, mask);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_GET_SYSCALL_INFO) {
        proc::ptrace::SyscallInfo info{};
        usize actual_size = 0;
        const auto result = sched::ptrace_get_syscall_info(task, pid, info, actual_size);
        if (result < 0) {
            return result;
        }
        const auto requested = static_cast<usize>(address);
        const auto write_size = requested < actual_size ? requested : actual_size;
        if (write_size != 0) {
            if (!copy_to_user(data, &info, write_size)) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        return static_cast<i64>(actual_size);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SECCOMP_GET_FILTER) {
        u32 mode = 0;
        u32 filter_count = 0;
        proc::seccomp::snapshot_status(task.seccomp, mode, filter_count);
        if (mode != proc::seccomp::MINIOS_PROC_SECCOMP_MODE_DISABLED) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        if (!task.process) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        const auto allowed = proc::userns::capable(task.credentials, task.credentials.user_ns,
                                                   proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        proc::seccomp::Filter* filter = nullptr;
        const auto result = sched::ptrace_get_seccomp_filter(task, pid, address, filter);
        if (result < 0) {
            return result;
        }
        const auto length = static_cast<i64>(filter->count);
        if (data) {
            const auto bytes = filter->count * sizeof(proc::seccomp::SockFilter);
            if (!copy_to_user(data, filter->insns, bytes)) {
                proc::seccomp::put(filter);
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        proc::seccomp::put(filter);
        return length;
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SECCOMP_GET_METADATA) {
        u32 mode = 0;
        u32 filter_count = 0;
        proc::seccomp::snapshot_status(task.seccomp, mode, filter_count);
        if (mode != proc::seccomp::MINIOS_PROC_SECCOMP_MODE_DISABLED) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        if (!task.process) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        const auto allowed = proc::userns::capable(task.credentials, task.credentials.user_ns,
                                                   proc::userns::MINIOS_PROC_USERNS_CAP_SYS_ADMIN);
        if (!allowed) {
            return MINIOS_PROC_LINUX_EACCES_CODE;
        }
        const auto size =
            address < sizeof(PtraceSeccompMetadata) ? static_cast<usize>(address) : sizeof(PtraceSeccompMetadata);
        if (size < sizeof(u64)) {
            return MINIOS_PROC_LINUX_EINVAL_CODE;
        }
        PtraceSeccompMetadata metadata{};
        if (!copy_from_user(&metadata.filter_off, data, sizeof(metadata.filter_off))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        proc::seccomp::Filter* filter = nullptr;
        const auto result = sched::ptrace_get_seccomp_filter(task, pid, metadata.filter_off, filter);
        if (result < 0) {
            return result;
        }
        if (filter->log_requested) {
            metadata.flags |= proc::seccomp::MINIOS_PROC_SECCOMP_FILTER_FLAG_LOG;
        }
        proc::seccomp::put(filter);
        if (!copy_to_user(data, &metadata, size)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return static_cast<i64>(size);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_GETREGSET) {
        return ptrace_regset_get(task, pid, address, data);
    }
    if (request == proc::ptrace::MINIOS_PROC_PTRACE_REQUEST_SETREGSET) {
        return ptrace_regset_set(task, pid, address, data);
    }
    return MINIOS_PROC_LINUX_EIO_CODE;
}
}  // namespace

bool can_restart(u64 nr) {
    switch (nr) {
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_READV_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_PREADV2_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_PWRITEV2_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WAITID_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_WAIT4_NUMBER: {
            return true;
        }
        default: {
            return detail::is_socket_call(nr);
        }
    }
}

i64 copy_key_cstring(vaddr_t source, char* out, usize max_bytes) {
    if (!source || !out) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    if (!max_bytes) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    for (usize i = 0; i < max_bytes; ++i) {
        u8 byte = 0;
        if (!copy_from_user(&byte, source + i, 1)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        out[i] = static_cast<char>(byte);
        if (!byte) {
            return 0;
        }
    }
    return MINIOS_PROC_LINUX_ENAMETOOLONG_CODE;
}

i64 add_key_call(sched::Task& task, u64 type_address, u64 description_address, u64 payload_address, u64 payload_size,
                 u64 ring_id) {
    char type[MINIOS_PROC_LINUX_KEY_TYPE_BYTES]{};
    auto copied = copy_key_cstring(type_address, type, sizeof(type));
    if (copied) {
        return copied;
    }
    char description[MINIOS_PROC_LINUX_KEY_DESC_BYTES]{};
    copied = copy_key_cstring(description_address, description, sizeof(description));
    if (copied) {
        return copied;
    }
    if (payload_size > fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
        return MINIOS_PROC_LINUX_EMSGSIZE_CODE;
    }
    if (payload_size && !payload_address) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    auto* payload = static_cast<u8*>(nullptr);
    if (payload_size) {
        payload = new u8[static_cast<usize>(payload_size)]();
        if (!payload) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        if (!copy_from_user(payload, payload_address, static_cast<usize>(payload_size))) {
            delete[] payload;
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    const auto result = fs::keyring_add_key(task, type, description, payload, static_cast<usize>(payload_size),
                                            static_cast<i64>(ring_id));
    delete[] payload;
    return result;
}

i64 request_key_call(sched::Task& task, u64 type_address, u64 description_address, u64 callout_address,
                     u64 destination_ring) {
    char type[MINIOS_PROC_LINUX_KEY_TYPE_BYTES]{};
    auto copied = copy_key_cstring(type_address, type, sizeof(type));
    if (copied) {
        return copied;
    }
    char description[MINIOS_PROC_LINUX_KEY_DESC_BYTES]{};
    copied = copy_key_cstring(description_address, description, sizeof(description));
    if (copied) {
        return copied;
    }
    char* callout = nullptr;
    if (callout_address) {
        callout = new char[MINIOS_PROC_LINUX_KEY_CALLOUT_BYTES]();
        if (!callout) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        copied = copy_key_cstring(callout_address, callout, MINIOS_PROC_LINUX_KEY_CALLOUT_BYTES);
        if (copied) {
            delete[] callout;
            return copied;
        }
    }
    const auto result = fs::keyring_request_key(task, type, description, callout, static_cast<i64>(destination_ring));
    delete[] callout;
    return result;
}

i64 instantiate_key_call(sched::Task& task, i64 key_id, u64 payload_address, u64 payload_size, i64 ring_id) {
    if (payload_size > fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
        return MINIOS_PROC_LINUX_EMSGSIZE_CODE;
    }
    if (payload_size && !payload_address) {
        return MINIOS_PROC_LINUX_EFAULT_CODE;
    }
    u8* payload = nullptr;
    if (payload_size) {
        payload = new u8[static_cast<usize>(payload_size)]();
        if (!payload) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        if (!copy_from_user(payload, payload_address, static_cast<usize>(payload_size))) {
            delete[] payload;
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    const auto result = fs::keyring_instantiate(task, key_id, payload, static_cast<usize>(payload_size), ring_id);
    delete[] payload;
    return result;
}

i64 instantiate_iov_call(sched::Task& task, i64 key_id, u64 iovec_address, u64 count, i64 ring_id) {
    if (!iovec_address) {
        if (count) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return fs::keyring_instantiate(task, key_id, nullptr, 0, ring_id);
    }
    if (count > MINIOS_PROC_LINUX_KEY_MAX_IOV) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    LinuxIovec iovecs[MINIOS_PROC_LINUX_KEY_MAX_IOV]{};
    if (count) {
        if (!copy_from_user(iovecs, iovec_address, static_cast<usize>(count) * sizeof(LinuxIovec))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
    }
    usize total = 0;
    for (usize i = 0; i < static_cast<usize>(count); ++i) {
        if (iovecs[i].len > fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
            return MINIOS_PROC_LINUX_EMSGSIZE_CODE;
        }
        if (iovecs[i].len > fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES - total) {
            return MINIOS_PROC_LINUX_EMSGSIZE_CODE;
        }
        total += static_cast<usize>(iovecs[i].len);
    }
    u8* payload = nullptr;
    if (total) {
        payload = new u8[total]();
        if (!payload) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        usize offset = 0;
        for (usize i = 0; i < static_cast<usize>(count); ++i) {
            if (!iovecs[i].len) {
                continue;
            }
            if (!iovecs[i].base) {
                delete[] payload;
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            if (!copy_from_user(payload + offset, iovecs[i].base, static_cast<usize>(iovecs[i].len))) {
                delete[] payload;
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
            offset += static_cast<usize>(iovecs[i].len);
        }
    }
    const auto result = fs::keyring_instantiate(task, key_id, payload, total, ring_id);
    delete[] payload;
    return result;
}

i64 keyctl_call(sched::Task& task, u64 option, u64 arg2, u64 arg3, u64 arg4, u64 arg5) {
    if (option >= detail::MINIOS_PROC_KEYCTL_PKEY_QUERY && option <= detail::MINIOS_PROC_KEYCTL_PKEY_VERIFY) {
        return detail::pkey_call(task, option, arg2, arg3, arg4, arg5);
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_GET_KEYRING_ID) {
        return fs::keyring_get_keyring_id(task, static_cast<i64>(arg2), arg3 != 0);
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_JOIN_SESSION_KEYRING) {
        if (!arg2) {
            return fs::keyring_join_session(task, nullptr);
        }
        char name[MINIOS_PROC_LINUX_KEY_DESC_BYTES]{};
        const auto copied = copy_key_cstring(arg2, name, sizeof(name));
        if (copied) {
            return copied;
        }
        return fs::keyring_join_session(task, name);
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_UPDATE) {
        if (arg4 > fs::MINIOS_FS_KEYRING_PAYLOAD_MAX_BYTES) {
            return MINIOS_PROC_LINUX_EMSGSIZE_CODE;
        }
        if (arg4 && !arg3) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        auto* payload = static_cast<u8*>(nullptr);
        if (arg4) {
            payload = new u8[static_cast<usize>(arg4)]();
            if (!payload) {
                return MINIOS_PROC_LINUX_ENOMEM_CODE;
            }
            if (!copy_from_user(payload, arg3, static_cast<usize>(arg4))) {
                delete[] payload;
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        const auto result = fs::keyring_update(task, static_cast<i64>(arg2), payload, static_cast<usize>(arg4));
        delete[] payload;
        return result;
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_REVOKE) {
        return fs::keyring_revoke(task, static_cast<i64>(arg2));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_CHOWN) {
        return fs::keyring_chown(task, static_cast<i64>(arg2), static_cast<i64>(arg3), static_cast<i64>(arg4));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_SETPERM) {
        return fs::keyring_setperm(task, static_cast<i64>(arg2), static_cast<u32>(arg3));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_DESCRIBE) {
        char line[MINIOS_PROC_LINUX_KEY_DESCRIBE_LINE_BYTES]{};
        const auto length = fs::keyring_describe(task, static_cast<i64>(arg2), line, sizeof(line));
        if (length < 0) {
            return length;
        }
        if (!arg3) {
            return length;
        }
        if (arg4 < static_cast<u64>(length)) {
            return MINIOS_PROC_LINUX_ERANGE_CODE;
        }
        if (!copy_to_user(arg3, line, static_cast<usize>(length))) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return length;
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_CLEAR) {
        return fs::keyring_clear(task, static_cast<i64>(arg2));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_LINK) {
        return fs::keyring_link(task, static_cast<i64>(arg2), static_cast<i64>(arg3));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_UNLINK) {
        return fs::keyring_unlink(task, static_cast<i64>(arg2), static_cast<i64>(arg3));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_SEARCH) {
        char type[MINIOS_PROC_LINUX_KEY_TYPE_BYTES]{};
        auto copied = copy_key_cstring(arg3, type, sizeof(type));
        if (copied) {
            return copied;
        }
        char description[MINIOS_PROC_LINUX_KEY_DESC_BYTES]{};
        copied = copy_key_cstring(arg4, description, sizeof(description));
        if (copied) {
            return copied;
        }
        return fs::keyring_search(task, static_cast<i64>(arg2), type, description);
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_READ) {
        usize required = 0;
        auto status = fs::keyring_read(task, static_cast<i64>(arg2), nullptr, 0, required);
        if (status < 0) {
            return status;
        }
        if (!arg3) {
            return static_cast<i64>(required);
        }
        if (arg4 < required) {
            return MINIOS_PROC_LINUX_ERANGE_CODE;
        }
        if (!required) {
            return 0;
        }
        auto* const buffer = new u8[required]();
        if (!buffer) {
            return MINIOS_PROC_LINUX_ENOMEM_CODE;
        }
        status = fs::keyring_read(task, static_cast<i64>(arg2), buffer, required, required);
        if (status < 0) {
            delete[] buffer;
            return status;
        }
        const auto copied = copy_to_user(arg3, buffer, required);
        delete[] buffer;
        if (!copied) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return static_cast<i64>(required);
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_INSTANTIATE) {
        return instantiate_key_call(task, static_cast<i64>(arg2), arg3, arg4, static_cast<i64>(arg5));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_NEGATE) {
        return fs::keyring_reject(task, static_cast<i64>(arg2), static_cast<u32>(arg3),
                                  static_cast<u32>(-MINIOS_PROC_LINUX_ENOKEY_CODE), static_cast<i64>(arg4));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_SET_REQKEY_KEYRING) {
        return fs::keyring_set_reqkey_keyring(task, static_cast<i64>(arg2));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_SET_TIMEOUT) {
        return fs::keyring_set_timeout(task, static_cast<i64>(arg2), static_cast<i64>(arg3));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_ASSUME_AUTHORITY) {
        return fs::keyring_assume_authority(task, static_cast<i64>(arg2));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_REJECT) {
        return fs::keyring_reject(task, static_cast<i64>(arg2), static_cast<u32>(arg3), static_cast<u32>(arg4),
                                  static_cast<i64>(arg5));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_INSTANTIATE_IOV) {
        return instantiate_iov_call(task, static_cast<i64>(arg2), arg3, arg4, static_cast<i64>(arg5));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_GET_SECURITY) {
        const auto status = fs::keyring_get_security(task, static_cast<i64>(arg2));
        if (status < 0) {
            return status;
        }
        if (arg3 && arg4 > 0) {
            const char empty = 0;
            if (!copy_to_user(arg3, &empty, sizeof(empty))) {
                return MINIOS_PROC_LINUX_EFAULT_CODE;
            }
        }
        return 1;
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_SESSION_TO_PARENT) {
        return fs::keyring_session_to_parent(task);
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_INVALIDATE) {
        return fs::keyring_invalidate(task, static_cast<i64>(arg2));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_GET_PERSISTENT) {
        return fs::keyring_get_persistent(task, static_cast<u32>(arg2), static_cast<i64>(arg3));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_RESTRICT_KEYRING) {
        if (arg3) {
            char type[MINIOS_PROC_LINUX_KEY_TYPE_BYTES]{};
            const auto copied = copy_key_cstring(arg3, type, sizeof(type));
            if (copied) {
                return copied;
            }
            if (type[0] && strcmp(type, MINIOS_PROC_LINUX_KEY_TYPE_ASYMMETRIC) != 0) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
        }
        if (arg4) {
            char restriction[MINIOS_PROC_LINUX_KEY_RESTRICTION_BYTES]{};
            const auto copied = copy_key_cstring(arg4, restriction, sizeof(restriction));
            if (copied) {
                return copied;
            }
        }
        (void)arg5;
        return fs::keyring_restrict(task, static_cast<i64>(arg2));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_MOVE) {
        return fs::keyring_move(task, static_cast<i64>(arg2), static_cast<i64>(arg3), static_cast<i64>(arg4),
                                static_cast<u32>(arg5));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_WATCH_KEY) {
        const auto file = detail::lookup(arg3);
        if (!file) {
            return MINIOS_PROC_LINUX_EBADF_CODE;
        }
        auto* const queue = fs::pipe_watch_queue(*file);
        if (!queue) {
            return MINIOS_PROC_LINUX_ENODEV_CODE;
        }
        return fs::keyring_watch(task, static_cast<i32>(arg2), *queue, static_cast<i32>(arg4));
    }
    if (option == MINIOS_PROC_LINUX_KEYCTL_CAPABILITIES) {
        u8 caps[MINIOS_PROC_LINUX_KEY_CAPABILITIES_BYTES]{};
        usize required = 0;
        (void)fs::keyring_capabilities(caps, sizeof(caps), required);
        if (!arg2) {
            return static_cast<i64>(required);
        }
        if (!arg3) {
            return static_cast<i64>(required);
        }
        const auto copy_count = arg3 < required ? static_cast<usize>(arg3) : required;
        if (!copy_to_user(arg2, caps, copy_count)) {
            return MINIOS_PROC_LINUX_EFAULT_CODE;
        }
        return static_cast<i64>(required);
    }
    return MINIOS_PROC_LINUX_EOPNOTSUPP_CODE;
}

namespace {
// Account after seccomp and descriptor checks, once per VFS call regardless
// of vector count, staging-buffer size or partial transfer.
i64 account_read(sched::Task& task, i64 result) {
    if (result != MINIOS_PROC_LINUX_EBADF_CODE) {
        task.account_io({.read_chars = result > 0 ? static_cast<u64>(result) : 0, .read_calls = 1});
    }
    return result;
}

i64 account_write(sched::Task& task, i64 result) {
    if (result != MINIOS_PROC_LINUX_EBADF_CODE) {
        task.account_io({.written_chars = result > 0 ? static_cast<u64>(result) : 0, .write_calls = 1});
    }
    return result;
}
}  // namespace

i64 dispatch_inner(arch::trap::TrapFrame& frame, bool trace_recheck);

i64 dispatch_inner(arch::trap::TrapFrame& frame, bool trace_recheck) {
    auto* const task = sched::current();
    if (!task || !task->process) {
        return MINIOS_PROC_LINUX_EINVAL_CODE;
    }
    const auto nr = frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER];
    const auto a = frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT];
    const auto b = frame.regs[arch::MINIOS_ARCH_ECALL_SECOND_ARGUMENT];
    const auto c = frame.regs[arch::MINIOS_ARCH_ECALL_THIRD_ARGUMENT];
    const auto d = frame.regs[arch::MINIOS_ARCH_ECALL_FOURTH_ARGUMENT];
    const auto e = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
    const auto f = frame.regs[arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT];
    proc::seccomp::Decision decision{};
    proc::seccomp::SeccompData seccomp_data{};
    proc::seccomp::Filter* seccomp_filter = nullptr;
    bool seccomp_active = false;
    const auto seccomp_suspended =
        task->ptrace_tracer && (task->ptrace_options & proc::ptrace::MINIOS_PROC_PTRACE_OPTION_SUSPEND_SECCOMP) != 0;
    if (!seccomp_suspended) {
        proc::seccomp::Snapshot snapshot{};
        proc::seccomp::snapshot(task->seccomp, snapshot);
        if (snapshot.mode != proc::seccomp::MINIOS_PROC_SECCOMP_MODE_DISABLED) {
            seccomp_data.nr = static_cast<i32>(nr);
            seccomp_data.arch = proc::seccomp::MINIOS_PROC_SECCOMP_AUDIT_ARCH_RISCV64;
            seccomp_data.instruction_pointer = frame.sepc;
            seccomp_data.args[0] = a;
            seccomp_data.args[1] = b;
            seccomp_data.args[2] = c;
            seccomp_data.args[3] = d;
            seccomp_data.args[4] = e;
            seccomp_data.args[5] = f;
            decision = proc::seccomp::evaluate(snapshot.mode, snapshot.filter, seccomp_data);
            seccomp_active = true;
        }
        seccomp_filter = snapshot.filter;
    }
    if (seccomp_active) {
        proc::seccomp::audit(seccomp_data, decision, task->pid, task->group_leader().pid);
        if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_USER_NOTIF) {
            proc::seccomp::NotificationOutcome outcome{};
            {
                lib::ScopedOwner<proc::seccomp::Filter, proc::seccomp::put> held(seccomp_filter);
                seccomp_filter = nullptr;
                outcome = proc::seccomp::handle_notification(*task, decision.matched, seccomp_data);
            }
            if (outcome.restart_syscall) {
                return MINIOS_PROC_LINUX_RESTART_NO_INTERRUPT_CODE;
            }
            if (!outcome.continue_syscall) {
                return outcome.value;
            }
        } else {
            if (seccomp_filter) {
                proc::seccomp::put(seccomp_filter);
                seccomp_filter = nullptr;
            }
            if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_ERRNO) {
                return -static_cast<i64>(decision.data);
            }
            if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_TRACE) {
                if (!trace_recheck) {
                    if (!sched::ptrace_seccomp_trace(*task, decision.data, frame)) {
                        return MINIOS_PROC_LINUX_ENOSYS_CODE;
                    }
                    if (static_cast<i64>(frame.regs[arch::MINIOS_ARCH_ECALL_NUMBER_REGISTER]) < 0) {
                        return static_cast<i64>(frame.regs[arch::MINIOS_ARCH_ECALL_FIRST_ARGUMENT]);
                    }
                    return dispatch_inner(frame, true);
                }
            }
            if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_STRICT_KILL) {
                sched::exit_current_thread(-static_cast<i32>(MINIOS_PROC_LINUX_SIGKILL_NUMBER));
            }
            if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_KILL_PROCESS) {
                proc::coredump::dump(*task, MINIOS_PROC_LINUX_SIGSYS_NUMBER, &frame);
                sched::exit_current(-static_cast<i32>(MINIOS_PROC_LINUX_SIGSYS_NUMBER));
            }
            if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_KILL_THREAD) {
                if (task->group_leader().active_members.load() == 1) {
                    proc::coredump::dump(*task, MINIOS_PROC_LINUX_SIGSYS_NUMBER, &frame);
                }
                sched::exit_current_thread(-static_cast<i32>(MINIOS_PROC_LINUX_SIGSYS_NUMBER));
            }
            if (decision.action == proc::seccomp::Action::MINIOS_PROC_SECCOMP_ACTION_TRAP) {
                const auto payload1 = (static_cast<u64>(proc::seccomp::MINIOS_PROC_SECCOMP_AUDIT_ARCH_RISCV64) << 32) |
                                      static_cast<u32>(nr);
                const auto queued =
                    sched::queue_synchronous_signal(*task, MINIOS_PROC_LINUX_SIGSYS_NUMBER,
                                                    MINIOS_PROC_LINUX_SECCOMP_SYS_CODE, static_cast<i32>(decision.data),
                                                    frame.sepc, payload1);
                if (!queued) {
                    sched::exit_current(-static_cast<i32>(MINIOS_PROC_LINUX_SIGSYS_NUMBER));
                }
                return static_cast<i64>(a);
            }
        }
    }
    if (seccomp_filter) {
        proc::seccomp::put(seccomp_filter);
    }
    const auto fd = static_cast<i32>(a);
    if (nr >= detail::MINIOS_PROC_LINUX_KILL_NUMBER && nr <= detail::MINIOS_PROC_LINUX_SIGRETURN_NUMBER) {
        return detail::signal_call(frame);
    }
    if (nr == detail::MINIOS_PROC_LINUX_TGSIGQUEUEINFO_NUMBER) {
        return detail::signal_call(frame);
    }
    if (nr >= sched::MINIOS_SCHED_JOB_SETPGID_NUMBER && nr <= sched::MINIOS_SCHED_JOB_SETSID_NUMBER) {
        return sched::group_operation(nr, static_cast<i32>(a), static_cast<i32>(b));
    }
    if (detail::is_socket_call(nr)) {
        return detail::socket_call(frame);
    }
    switch (nr) {
        case detail::MINIOS_PROC_LINUX_EPOLL_CREATE_NUMBER: {
            return detail::epoll_create(a);
        }
        case detail::MINIOS_PROC_LINUX_EPOLL_CTL_NUMBER: {
            return detail::epoll_ctl(a, static_cast<i32>(b), c, d);
        }
        case detail::MINIOS_PROC_LINUX_EPOLL_WAIT_NUMBER: {
            const auto mask = frame.regs[arch::MINIOS_ARCH_ECALL_FIFTH_ARGUMENT];
            const auto size = frame.regs[arch::MINIOS_ARCH_ECALL_SIXTH_ARGUMENT];
            return detail::epoll_wait(a, b, static_cast<i32>(c), static_cast<i32>(d), mask, size);
        }
        case MINIOS_PROC_LINUX_UMOUNT2_NUMBER: {
            return umount2_call(*task, a, static_cast<u32>(b));
        }
        case MINIOS_PROC_LINUX_MOUNT_NUMBER: {
            return mount_call(*task, a, b, c, d, e);
        }
        case MINIOS_PROC_LINUX_STATMOUNT_NUMBER: {
            return detail::statmount(a, b, c, static_cast<u32>(d));
        }
        case MINIOS_PROC_LINUX_LISTMOUNT_NUMBER: {
            return detail::listmount(a, b, c, static_cast<u32>(d));
        }
        case MINIOS_PROC_LINUX_SETXATTR_NUMBER: {
            return setxattr_path(*task, a, b, c, d, e, true);
        }
        case MINIOS_PROC_LINUX_LSETXATTR_NUMBER: {
            return setxattr_path(*task, a, b, c, d, e, false);
        }
        case MINIOS_PROC_LINUX_FSETXATTR_NUMBER: {
            return setxattr_fd(a, b, c, d, e);
        }
        case MINIOS_PROC_LINUX_GETXATTR_NUMBER: {
            return getxattr_path(*task, a, b, c, d, true);
        }
        case MINIOS_PROC_LINUX_LGETXATTR_NUMBER: {
            return getxattr_path(*task, a, b, c, d, false);
        }
        case MINIOS_PROC_LINUX_FGETXATTR_NUMBER: {
            return getxattr_fd(a, b, c, d);
        }
        case MINIOS_PROC_LINUX_LISTXATTR_NUMBER: {
            return listxattr_path(*task, a, b, c, true);
        }
        case MINIOS_PROC_LINUX_LLISTXATTR_NUMBER: {
            return listxattr_path(*task, a, b, c, false);
        }
        case MINIOS_PROC_LINUX_FLISTXATTR_NUMBER: {
            return listxattr_fd(a, b, c);
        }
        case MINIOS_PROC_LINUX_REMOVEXATTR_NUMBER: {
            return removexattr_path(*task, a, b, true);
        }
        case MINIOS_PROC_LINUX_LREMOVEXATTR_NUMBER: {
            return removexattr_path(*task, a, b, false);
        }
        case MINIOS_PROC_LINUX_FREMOVEXATTR_NUMBER: {
            return removexattr_fd(a, b);
        }
        case MINIOS_PROC_LINUX_PRCTL_NUMBER: {
            return prctl_call(*task, a, b, c, d, e);
        }
        case MINIOS_PROC_LINUX_SECCOMP_NUMBER: {
            return seccomp_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_PTRACE_NUMBER: {
            return ptrace_call(*task, a, b, c, d);
        }
        case MINIOS_PROC_LINUX_PIPE2_NUMBER: {
            return detail::create_pipe(*task->fd_table, a, b);
        }
        case MINIOS_PROC_LINUX_DUP_NUMBER: {
            return detail::control_fd(*task->fd_table, fd, MINIOS_PROC_LINUX_DUPFD_COMMAND, 0);
        }
        case MINIOS_PROC_LINUX_DUP3_NUMBER: {
            if (fd == static_cast<i32>(b) || (c & ~MINIOS_PROC_LINUX_CLOEXEC_FLAG)) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto source = detail::lookup(static_cast<u64>(fd));
            if (!source) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            const auto replaced = detail::lookup(b);
            if (replaced && task->process) {
                detail::release_file_locks(task->process, replaced->inode);
            }
            const auto dest = task->fd_table->dup2(fd, static_cast<i32>(b), c & MINIOS_PROC_LINUX_CLOEXEC_FLAG);
            return dest == -1 ? MINIOS_PROC_LINUX_EBADF_CODE : dest;
        }
        case MINIOS_PROC_LINUX_FCNTL_NUMBER: {
            return detail::control_fd(*task->fd_table, fd, b, c);
        }
        case MINIOS_PROC_LINUX_IOCTL_NUMBER: {
            const auto file = detail::lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            if (!file->fops || !file->fops->ioctl) {
                return MINIOS_PROC_LINUX_ENOTTY_CODE;
            }
            return file->fops->ioctl(file.get(), static_cast<u32>(b), c);
        }
        case MINIOS_PROC_LINUX_GETCWD_NUMBER: {
            return getcwd_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_MKDIRAT_NUMBER: {
            return mkdir_at(*task, static_cast<i32>(a), b, c);
        }
        case MINIOS_PROC_LINUX_UNLINKAT_NUMBER: {
            return unlink_at(*task, static_cast<i32>(a), b, c);
        }
        case MINIOS_PROC_LINUX_SYMLINKAT_NUMBER: {
            return symlink_at(*task, a, static_cast<i32>(b), c);
        }
        case MINIOS_PROC_LINUX_LINKAT_NUMBER: {
            return link_at(*task, static_cast<i32>(a), b, static_cast<i32>(c), d, e);
        }
        case MINIOS_PROC_LINUX_FACCESSAT_NUMBER: {
            return access_at(*task, static_cast<i32>(a), b, c, 0);
        }
        case MINIOS_PROC_LINUX_FACCESSAT2_NUMBER: {
            return access_at(*task, static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_CHDIR_NUMBER: {
            return chdir_call(*task, a);
        }
        case MINIOS_PROC_LINUX_FCHDIR_NUMBER: {
            return fchdir_call(*task, a);
        }
        case MINIOS_PROC_LINUX_FCHMOD_NUMBER: {
            return fchmod_call(a, b);
        }
        case MINIOS_PROC_LINUX_FCHMODAT_NUMBER: {
            return chmod_call(*task, static_cast<i32>(a), b, c, 0);
        }
        case MINIOS_PROC_LINUX_FCHMODAT2_NUMBER: {
            return chmod_call(*task, static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_FCHOWNAT_NUMBER: {
            return chown_call(*task, static_cast<i32>(a), b, c, d, e);
        }
        case MINIOS_PROC_LINUX_FCHOWN_NUMBER: {
            return fchown_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_RENAMEAT2_NUMBER: {
            return rename_paths(*task, static_cast<i32>(a), b, static_cast<i32>(c), d, e);
        }
        case MINIOS_PROC_LINUX_OPENAT_NUMBER: {
            return open_at(*task, static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_NAME_TO_HANDLE_AT_NUMBER: {
            return name_to_handle_at_call(*task, static_cast<i32>(a), b, c, d, e);
        }
        case MINIOS_PROC_LINUX_OPEN_BY_HANDLE_AT_NUMBER: {
            return open_by_handle_at_call(*task, static_cast<i32>(a), b, c);
        }
        case MINIOS_PROC_LINUX_CLOSE_NUMBER: {
            if (!task->fd_table) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            const auto file = detail::lookup(static_cast<u64>(fd));
            if (file && task->process) {
                detail::release_file_locks(task->process, file->inode);
            }
            const auto closed = task->fd_table->close(fd);
            return closed ? 0 : MINIOS_PROC_LINUX_EBADF_CODE;
        }
        case MINIOS_PROC_LINUX_TRUNCATE_NUMBER: {
            return truncate_path(*task, a, b);
        }
        case MINIOS_PROC_LINUX_FTRUNCATE_NUMBER: {
            return ftruncate_call(a, b);
        }
        case MINIOS_PROC_LINUX_FALLOCATE_NUMBER: {
            return fallocate_call(a, static_cast<u32>(b), c, d);
        }
        case MINIOS_PROC_LINUX_FSYNC_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_FDATASYNC_NUMBER: {
            return fsync_fd(a);
        }
        case MINIOS_PROC_LINUX_SYNCFS_NUMBER: {
            const auto file = detail::lookup(a);
            return file ? static_cast<i64>(fs::syncfs(*file)) : MINIOS_PROC_LINUX_EBADF_CODE;
        }
        case MINIOS_PROC_LINUX_PREAD64_NUMBER: {
            const auto file = detail::lookup(a);
            return account_read(*task, detail::file_read_at(file.get(), b, c, d));
        }
        case MINIOS_PROC_LINUX_PWRITE64_NUMBER: {
            const auto file = detail::lookup(a);
            return account_write(*task, detail::file_write_at(file.get(), b, c, d));
        }
        // RV64 pos_l already holds all 64 bits. The extra pos_h word is
        // only significant on architectures with 32-bit syscall arguments.
        case MINIOS_PROC_LINUX_PREADV_NUMBER: {
            const auto file = detail::lookup(a);
            return account_read(*task, detail::vector_io(file.get(), b, c, false, &d));
        }
        case MINIOS_PROC_LINUX_PWRITEV_NUMBER: {
            const auto file = detail::lookup(a);
            return account_write(*task, detail::vector_io(file.get(), b, c, true, &d));
        }
        case MINIOS_PROC_LINUX_PREADV2_NUMBER: {
            [[fallthrough]];
        }
        case MINIOS_PROC_LINUX_PWRITEV2_NUMBER: {
            const auto file = detail::lookup(a);
            const auto write = nr == MINIOS_PROC_LINUX_PWRITEV2_NUMBER;
            const auto* const offset = d == UINT64_MAX ? nullptr : &d;
            const auto result = detail::vector_io(file.get(), b, c, write, offset, static_cast<u32>(f));
            return write ? account_write(*task, result) : account_read(*task, result);
        }
        case MINIOS_PROC_LINUX_TIMERFD_CREATE_NUMBER: {
            return detail::timerfd_create_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_TIMERFD_SETTIME_NUMBER: {
            return detail::timerfd_settime_call(*task, a, b, c, d);
        }
        case MINIOS_PROC_LINUX_TIMERFD_GETTIME_NUMBER: {
            return detail::timerfd_gettime_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_NANOSLEEP_NUMBER: {
            return detail::nanosleep_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_TIMER_CREATE_NUMBER: {
            return detail::timer_create_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_TIMER_GETTIME_NUMBER: {
            return detail::timer_gettime_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_TIMER_GETOVERRUN_NUMBER: {
            return detail::timer_getoverrun_call(*task, a);
        }
        case MINIOS_PROC_LINUX_TIMER_SETTIME_NUMBER: {
            return detail::timer_settime_call(*task, a, b, c, d);
        }
        case MINIOS_PROC_LINUX_TIMER_DELETE_NUMBER: {
            return detail::timer_delete_call(*task, a);
        }
        case MINIOS_PROC_LINUX_CLOCK_NANOSLEEP_NUMBER: {
            return detail::clock_nanosleep_call(*task, a, b, c, d);
        }
        case MINIOS_PROC_LINUX_CLOCK_SETTIME_NUMBER: {
            return detail::clock_settime_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_CLOCK_GETTIME_NUMBER: {
            return clock_gettime_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_TIMES_NUMBER: {
            return times_call(a);
        }
        case MINIOS_PROC_LINUX_GETRUSAGE_NUMBER: {
            return getrusage_call(static_cast<i32>(a), b);
        }
        case MINIOS_PROC_LINUX_GETTIMEOFDAY_NUMBER: {
            return gettimeofday_call(a, b);
        }
        case MINIOS_PROC_LINUX_GETRANDOM_NUMBER: {
            return getrandom_call(a, b, c);
        }
        case MINIOS_PROC_LINUX_LSEEK_NUMBER: {
            const auto file = detail::lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            if (file->inode->type == fs::InodeType::MINIOS_FS_INODE_PIPE_TYPE) {
                return MINIOS_PROC_LINUX_ESPIPE_CODE;
            }
            const auto offset = fs::seek(file.get(), static_cast<i64>(b), static_cast<i32>(c));
            return offset < 0 ? MINIOS_PROC_LINUX_EINVAL_CODE : offset;
        }
        case MINIOS_PROC_LINUX_GETDENTS64_NUMBER: {
            return read_directory(detail::lookup(a).get(), b, c);
        }
        case MINIOS_PROC_LINUX_READ_NUMBER: {
            return account_read(*task, detail::file_read(detail::lookup(a).get(), b, c, nullptr));
        }
        case MINIOS_PROC_LINUX_WRITE_NUMBER: {
            return account_write(*task, detail::output(fd, b, c));
        }
        case MINIOS_PROC_LINUX_READV_NUMBER: {
            const auto file = detail::lookup(a);
            return account_read(*task, detail::vector_io(file.get(), b, c, false));
        }
        case MINIOS_PROC_LINUX_WRITEV_NUMBER: {
            const auto file = detail::lookup(a);
            return account_write(*task, detail::vector_io(file.get(), b, c, true));
        }
        case MINIOS_PROC_LINUX_SENDFILE_NUMBER: {
            const auto sink = detail::lookup(a);
            if (!sink) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            // 普通文件锁内不能等待管道。其他目的地让调用者退回 read/write。
            if (c || sink->inode->type != fs::InodeType::MINIOS_FS_INODE_CHAR_DEV_TYPE) {
                return MINIOS_PROC_LINUX_EINVAL_CODE;
            }
            const auto result = detail::file_read(detail::lookup(b).get(), 0, d, sink.get());
            if (result >= 0) {
                const auto bytes = static_cast<u64>(result);
                task->account_io({.read_chars = bytes, .written_chars = bytes, .read_calls = 1, .write_calls = 1});
            }
            return result;
        }
        case MINIOS_PROC_LINUX_READLINKAT_NUMBER: {
            return readlink_at(*task, static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_NEWFSTATAT_NUMBER: {
            return stat_at(*task, static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_CAPGET_NUMBER: {
            return task->process ? capget_call(*task, a, b) : MINIOS_PROC_LINUX_ESRCH_CODE;
        }
        case MINIOS_PROC_LINUX_CAPSET_NUMBER: {
            return task->process ? capset_call(*task, a, b) : MINIOS_PROC_LINUX_ESRCH_CODE;
        }
        case MINIOS_PROC_LINUX_PERSONALITY_NUMBER: {
            const auto value = static_cast<u32>(a);
            return value == UINT32_MAX ? task->personality.load() : task->personality.exchange(value);
        }
        case MINIOS_PROC_LINUX_UTIMENSAT_NUMBER: {
            return utimensat_call(*task, static_cast<i32>(a), b, c, d);
        }
        case MINIOS_PROC_LINUX_STATX_NUMBER: {
            return statx_at(*task, static_cast<i32>(a), b, c, d, e);
        }
        case MINIOS_PROC_LINUX_STATFS_NUMBER: {
            return statfs_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_FSTATFS_NUMBER: {
            const auto file = detail::lookup(static_cast<u32>(a));
            return describe_filesystem(file ? file->inode : nullptr, b);
        }
        case MINIOS_PROC_LINUX_FSTAT_NUMBER: {
            const auto file = detail::lookup(a);
            return describe(file ? file->inode : nullptr, b);
        }
        case MINIOS_PROC_LINUX_EXIT_NUMBER: {
            sched::exit_current(static_cast<i32>(a & MINIOS_PROC_LINUX_EXIT_MASK));
        }
        case MINIOS_PROC_LINUX_EXIT_GROUP_NUMBER: {
            const auto status = static_cast<i32>(a & MINIOS_PROC_LINUX_EXIT_MASK);
            sched::terminate_group(status);
            sched::exit_current(status);
        }
        case MINIOS_PROC_LINUX_FUTEX_NUMBER: {
            return detail::futex(a, b, static_cast<u32>(c), d);
        }
        case MINIOS_PROC_LINUX_CLONE3_NUMBER: {
            return clone3_call(*task, frame, a, b);
        }
        case MINIOS_PROC_LINUX_PIDFD_SEND_SIGNAL_NUMBER: {
            const auto file = detail::lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            return proc::pidfd::send_signal_call(*file, static_cast<i32>(b), c, d);
        }
        case MINIOS_PROC_LINUX_PIDFD_OPEN_NUMBER: {
            return proc::pidfd::open_call(static_cast<i32>(a), b);
        }
        case MINIOS_PROC_LINUX_PIDFD_GETFD_NUMBER: {
            const auto file = detail::lookup(a);
            if (!file) {
                return MINIOS_PROC_LINUX_EBADF_CODE;
            }
            return proc::pidfd::getfd_call(*file, static_cast<i32>(b), c);
        }
        case MINIOS_PROC_LINUX_CLONE_NUMBER: {
            const auto signal = a & MINIOS_PROC_LINUX_CLONE_SIGNAL_MASK;
            const auto non_signal = a & ~MINIOS_PROC_LINUX_CLONE_SIGNAL_MASK;
            const auto vm_share = (non_signal & MINIOS_PROC_LINUX_CLONE_VM_FLAG) != 0;
            const auto files_share = (non_signal & MINIOS_PROC_LINUX_CLONE_FILES_FLAG) != 0;
            const auto fs_share = (non_signal & MINIOS_PROC_LINUX_CLONE_FS_FLAG) != 0;
            const auto sighand_share = (non_signal & MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG) != 0;
            const auto io_share = (non_signal & MINIOS_PROC_LINUX_CLONE_IO_FLAG) != 0;
            const auto sysvsem_share = (non_signal & MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG) != 0;
            const auto fork_allowed = MINIOS_PROC_LINUX_CLONE_NAMESPACE_MASK |
                                      MINIOS_PROC_LINUX_CLONE_FORK_OPTIONAL_MASK | MINIOS_PROC_LINUX_CLONE_VM_FLAG |
                                      MINIOS_PROC_LINUX_CLONE_FILES_FLAG | MINIOS_PROC_LINUX_CLONE_FS_FLAG |
                                      MINIOS_PROC_LINUX_CLONE_SIGHAND_FLAG | MINIOS_PROC_LINUX_CLONE_IO_FLAG |
                                      MINIOS_PROC_LINUX_CLONE_SYSVSEM_FLAG;
            if ((non_signal & ~fork_allowed) == 0) {
                if (signal > MINIOS_PROC_LINUX_CLONE_SIGNAL_LIMIT) {
                    return MINIOS_PROC_LINUX_EINVAL_CODE;
                }
                if (sighand_share && !vm_share) {
                    return MINIOS_PROC_LINUX_EINVAL_CODE;
                }
                if (non_signal == 0) {
                    if (b) {
                        return MINIOS_PROC_LINUX_EINVAL_CODE;
                    }
                } else if (!vm_share) {
                    if (b || c) {
                        return MINIOS_PROC_LINUX_EINVAL_CODE;
                    }
                    if (d || e) {
                        return MINIOS_PROC_LINUX_EINVAL_CODE;
                    }
                } else {
                    if (c || d) {
                        return MINIOS_PROC_LINUX_EINVAL_CODE;
                    }
                    if (e) {
                        return MINIOS_PROC_LINUX_EINVAL_CODE;
                    }
                }
                if (fs_share) {
                    const auto namespace_with_fs =
                        MINIOS_PROC_LINUX_CLONE_NEWUSER_FLAG | MINIOS_PROC_LINUX_CLONE_NEWNS_FLAG;
                    if ((non_signal & namespace_with_fs) != 0) {
                        return MINIOS_PROC_LINUX_EINVAL_CODE;
                    }
                }
                const auto namespace_flags = non_signal & MINIOS_PROC_LINUX_CLONE_NAMESPACE_MASK;
                const auto fork_flags = non_signal & MINIOS_PROC_LINUX_CLONE_FORK_OPTIONAL_MASK;
                if (!validate_clone_parent(*task, fork_flags)) {
                    return MINIOS_PROC_LINUX_EINVAL_CODE;
                }
                auto options = clone_fork_options(fork_flags, signal);
                options.share_vm = vm_share;
                options.share_files = files_share;
                options.share_fs = fs_share;
                options.share_sighand = sighand_share;
                options.share_io = io_share;
                options.share_sysvsem = sysvsem_share;
                options.user_stack = vm_share ? b : 0;
                const auto event = fork_ptrace_event(options);
                if (namespace_flags == 0) {
                    return sched::fork_current_task(&frame, false, nullptr, nullptr, event, options);
                }
                const auto validation = validate_namespace_creation(task->credentials, namespace_flags);
                if (validation) {
                    return validation;
                }
                proc::container::CloneNamespaces namespaces{};
                const auto created = create_clone_namespaces(*task, namespace_flags, namespaces);
                if (created) {
                    return created;
                }
                const auto child =
                    sched::fork_current_task_with_namespaces(&frame, namespaces, nullptr, nullptr, event, options);
                if (child < 0) {
                    proc::container::release_clone_namespaces(namespaces);
                }
                return child;
            }
            return detail::clone_thread(frame);
        }
        case MINIOS_PROC_LINUX_EXECVE_NUMBER: {
            return syscall::detail::exec_linux(*task, frame, a, b, c);
        }
        case MINIOS_PROC_LINUX_WAIT4_NUMBER: {
            return wait_process(static_cast<i32>(a), b, static_cast<u32>(c), d);
        }
        case MINIOS_PROC_LINUX_WAITID_NUMBER: {
            return waitid_call(static_cast<i32>(a), static_cast<i32>(b), c, static_cast<u32>(d), e);
        }
        case MINIOS_PROC_LINUX_SETAFFINITY_NUMBER: {
            return affinity_call(*task, static_cast<i32>(a), b, c, true);
        }
        case MINIOS_PROC_LINUX_GETAFFINITY_NUMBER: {
            return affinity_call(*task, static_cast<i32>(a), b, c, false);
        }
        case MINIOS_PROC_LINUX_GETCPU_NUMBER: {
            return get_cpu(a, b);
        }
        case MINIOS_PROC_LINUX_YIELD_NUMBER: {
            sched::yield();
            return 0;
        }
        case MINIOS_PROC_LINUX_GETTID_NUMBER: {
            return task->visible_pid();
        }
        case MINIOS_PROC_LINUX_SET_TID_ADDRESS_NUMBER: {
            task->clear_child_tid = a;
            return task->visible_pid();
        }
        case MINIOS_PROC_LINUX_UNSHARE_NUMBER: {
            return unshare_call(*task, a);
        }
        case MINIOS_PROC_LINUX_SETNS_NUMBER: {
            return setns_call(*task, fd, b);
        }
        case MINIOS_PROC_LINUX_UNAME_NUMBER: {
            return uname_call(*task, a);
        }
        case MINIOS_PROC_LINUX_SETHOSTNAME_NUMBER: {
            return set_uts_name_call(*task, a, b, false);
        }
        case MINIOS_PROC_LINUX_SETDOMAINNAME_NUMBER: {
            return set_uts_name_call(*task, a, b, true);
        }
        case MINIOS_PROC_LINUX_MSG_GET_NUMBER: {
            return detail::ipc_msgget(*task, static_cast<i32>(a), static_cast<i32>(b));
        }
        case MINIOS_PROC_LINUX_MSG_CTL_NUMBER: {
            return detail::ipc_msgctl(*task, static_cast<i32>(a), static_cast<i32>(b), c);
        }
        case MINIOS_PROC_LINUX_MSG_RCV_NUMBER: {
            return detail::ipc_msgrcv(*task, static_cast<i32>(a), b, c, static_cast<i64>(d), static_cast<i32>(e));
        }
        case MINIOS_PROC_LINUX_MSG_SND_NUMBER: {
            return detail::ipc_msgsnd(*task, static_cast<i32>(a), b, c, static_cast<i32>(d));
        }
        case MINIOS_PROC_LINUX_SEM_GET_NUMBER: {
            return detail::ipc_semget(*task, static_cast<i32>(a), static_cast<i32>(b), static_cast<i32>(c));
        }
        case MINIOS_PROC_LINUX_SEM_CTL_NUMBER: {
            return detail::ipc_semctl(*task, static_cast<i32>(a), static_cast<i32>(b), static_cast<i32>(c), d);
        }
        case MINIOS_PROC_LINUX_SEM_TIMEDOP_NUMBER: {
            return detail::ipc_semop(*task, static_cast<i32>(a), b, static_cast<usize>(c), d);
        }
        case MINIOS_PROC_LINUX_SEM_OP_NUMBER: {
            return detail::ipc_semop(*task, static_cast<i32>(a), b, static_cast<usize>(c), 0);
        }
        case MINIOS_PROC_LINUX_SHM_GET_NUMBER: {
            return detail::ipc_shmget(*task, static_cast<i32>(a), static_cast<usize>(b), static_cast<i32>(c));
        }
        case MINIOS_PROC_LINUX_SHM_CTL_NUMBER: {
            return detail::ipc_shmctl(*task, static_cast<i32>(a), static_cast<i32>(b), c);
        }
        case MINIOS_PROC_LINUX_SHM_AT_NUMBER: {
            return detail::ipc_shmat(*task, static_cast<i32>(a), b, static_cast<i32>(c));
        }
        case MINIOS_PROC_LINUX_SHM_DT_NUMBER: {
            return detail::ipc_shmdt(*task, a);
        }
        case MINIOS_PROC_LINUX_GETPID_NUMBER: {
            return task->group_leader().visible_pid();
        }
        case MINIOS_PROC_LINUX_GETPPID_NUMBER: {
            return sched::parent_id();
        }
        case MINIOS_PROC_LINUX_SETREGID_NUMBER: {
            return setregid_call(*task, static_cast<u32>(a), static_cast<u32>(b));
        }
        case MINIOS_PROC_LINUX_SETGID_NUMBER: {
            return set_gid_call(*task, static_cast<u32>(a));
        }
        case MINIOS_PROC_LINUX_SETREUID_NUMBER: {
            return setreuid_call(*task, static_cast<u32>(a), static_cast<u32>(b));
        }
        case MINIOS_PROC_LINUX_SETUID_NUMBER: {
            return set_uid_call(*task, static_cast<u32>(a));
        }
        case MINIOS_PROC_LINUX_SETRESUID_NUMBER: {
            return setresuid_call(*task, static_cast<u32>(a), static_cast<u32>(b), static_cast<u32>(c));
        }
        case MINIOS_PROC_LINUX_SETFSUID_NUMBER: {
            return setfsuid_call(*task, static_cast<u32>(a));
        }
        case MINIOS_PROC_LINUX_SETFSGID_NUMBER: {
            return setfsgid_call(*task, static_cast<u32>(a));
        }
        case MINIOS_PROC_LINUX_GETRESUID_NUMBER: {
            return getresuid_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_SETRESGID_NUMBER: {
            return setresgid_call(*task, static_cast<u32>(a), static_cast<u32>(b), static_cast<u32>(c));
        }
        case MINIOS_PROC_LINUX_GETRESGID_NUMBER: {
            return getresgid_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_GETGROUPS_NUMBER: {
            return task->process ? getgroups_call(*task, a, b) : 0;
        }
        case MINIOS_PROC_LINUX_SETGROUPS_NUMBER: {
            return task->process ? setgroups_call(*task, a, b) : MINIOS_PROC_LINUX_EPERM_CODE;
        }
        case MINIOS_PROC_LINUX_UMASK_NUMBER: {
            return umask_call(*task, a);
        }
        case MINIOS_PROC_LINUX_GETUID_NUMBER: {
            return task->process ? namespace_uid(task->credentials, task->credentials.uid) : 0;
        }
        case MINIOS_PROC_LINUX_GETEUID_NUMBER: {
            return task->process ? namespace_uid(task->credentials, task->credentials.euid) : 0;
        }
        case MINIOS_PROC_LINUX_GETGID_NUMBER: {
            return task->process ? namespace_gid(task->credentials, task->credentials.gid) : 0;
        }
        case MINIOS_PROC_LINUX_GETEGID_NUMBER: {
            return task->process ? namespace_gid(task->credentials, task->credentials.egid) : 0;
        }
        case MINIOS_PROC_LINUX_BRK_NUMBER: {
            return static_cast<i64>(mm::mm_brk(task->mm, a));
        }
        case MINIOS_PROC_LINUX_MUNMAP_NUMBER: {
            return munmap_call(*task, a, b);
        }
        case MINIOS_PROC_LINUX_MADVISE_NUMBER: {
            return madvise_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_MPROTECT_NUMBER: {
            return mprotect_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_MMAP_NUMBER: {
            return mmap_call(*task, a, b, c, d, static_cast<i64>(e), f);
        }
        case MINIOS_PROC_LINUX_MSYNC_NUMBER: {
            return msync_call(*task, a, b, c);
        }
        case MINIOS_PROC_LINUX_PRLIMIT64_NUMBER: {
            return update_limit(*task, a, b, c, d);
        }
        case MINIOS_PROC_LINUX_ADD_KEY_NUMBER: {
            return add_key_call(*task, a, b, c, d, e);
        }
        case MINIOS_PROC_LINUX_REQUEST_KEY_NUMBER: {
            return request_key_call(*task, a, b, c, d);
        }
        case MINIOS_PROC_LINUX_KEYCTL_NUMBER: {
            return keyctl_call(*task, a, b, c, d, e);
        }
        default: {
            return MINIOS_PROC_LINUX_ENOSYS_CODE;
        }
    }
}

i64 dispatch(arch::trap::TrapFrame& frame) {
    auto* const task = sched::current();
    if (task && task->process) {
        fs::keyring_apply_pending_session(*task->process);
    }
    const auto result = dispatch_inner(frame, false);
    if (task && task->process) {
        fs::keyring_apply_pending_session(*task->process);
    }
    return result;
}

}  // namespace proc::linux_abi
